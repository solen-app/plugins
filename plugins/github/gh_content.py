"""GitHub 仓库分支/标签引用切分、目录文件树展开、单文件直链与 Git LFS Batch 兑换模块。"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, NoReturn, cast

import solen_plugin
from gh_checksum import MAX_LFS_POINTER_BYTES, parse_git_lfs_pointer, safe_ref_filename
from gh_http import (
    HTTP_FORBIDDEN,
    HTTP_NOT_FOUND,
    HTTP_OK,
    HTTP_UNAUTHORIZED,
    GhTransport,
    HttpRequest,
    HttpResponse,
    build_safe_redirect,
)
from gh_views import MAX_LABEL_BYTES, single_line

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

GITHUB_API_BASE = "https://api.github.com"
GITHUB_WEB_BASE = "https://github.com"
GITHUB_RAW_BASE = "https://raw.githubusercontent.com"
GITHUB_API_VERSION = "2022-11-28"
USER_AGENT = "Solen-GitHub-Plugin/0.1.0"

COMMIT_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
TAGS_PAGE_SIZE = 30
MIN_REFS_PREFIX_PARTS = 3


def _as_dict(value: object) -> dict[str, object]:
    if isinstance(value, dict):
        return {str(k): v for k, v in cast("dict[object, object]", value).items()}
    return {}


def _as_list(value: object) -> list[object]:
    if isinstance(value, list):
        return cast("list[object]", value)
    if isinstance(value, tuple):
        return list(cast("tuple[object, ...]", value))
    return []


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    return default


def fail_account_required(
    message: str,
    *,
    reason: str = "missing",
    account_id: str | None = None,
    cause: BaseException | None = None,
) -> NoReturn:
    """抛出 `AccountRequiredError` 原生账号鉴权错误。"""
    err = solen_plugin.AccountRequiredError(message, reason=reason, account_id=account_id)
    if cause is not None:
        raise err from cause
    raise err


def quote_seg(seg: str) -> str:
    """对单个 URL 路径段做完全百分号编码。"""
    return urllib.parse.quote(seg, safe="")


def quote_ref_path(path: str) -> str:
    """按斜杠切分路径并逐段做百分号编码。"""
    return "/".join(quote_seg(seg) for seg in path.split("/") if seg)


@dataclass(frozen=True)
class ContentClientHooks:
    """由主服务注入的带统一鉴权与错误映射的 API 调用回调集合。"""

    token: str
    account_id: str | None
    auth_source: str
    proxy: str
    ctx: solen_plugin.Context
    transport_factory: Callable[[], GhTransport]
    api_json: Callable[[str], tuple[object, HttpResponse]]
    api_contents: Callable[[str], tuple[object, HttpResponse]]
    raise_repo_or_missing: Callable[[str, str], None]
    sanitize_ext: Callable[[str], str | None]


def split_ref_and_path(
    hooks: ContentClientHooks,
    owner: str,
    repo: str,
    raw_segments: Sequence[str],
    *,
    require_subpath: bool,
) -> tuple[str, str]:
    """将 `/tree/<tail>`、`/blob/<tail>` 或 `/raw/<tail>` 中的路径段精确拆分为 `(ref, subpath)`。

    通过 GitHub `/git/matching-refs/` 前缀接口匹配含斜杠的分支或标签名（如 `feature/foo`、`gopls/v0.16.0`），
    避免把多段分支名误拆为目录路径。
    """
    segments = list(raw_segments)
    ref_namespace: str | None = None
    if len(segments) >= MIN_REFS_PREFIX_PARTS and segments[0] == "refs" and segments[1] in {"heads", "tags"}:
        ref_namespace = segments[1]
        segments = segments[2:]

    min_len = 2 if require_subpath else 1
    if len(segments) < min_len:
        solen_plugin.fail("unsupported", "GitHub 文件链接缺少分支或文件路径")

    if len(segments) == 1:
        return segments[0], ""
    if COMMIT_SHA40_RE.match(segments[0]):
        return segments[0], "/".join(segments[1:])

    max_ref_segs = len(segments) - 1 if require_subpath else len(segments)
    candidate_refs = _fetch_matching_ref_names(hooks, owner, repo, segments[0], ref_namespace)

    best_len = 0
    for ref_name in candidate_refs:
        ref_segs = [s for s in ref_name.split("/") if s]
        if 1 <= len(ref_segs) <= max_ref_segs and segments[: len(ref_segs)] == ref_segs and len(ref_segs) > best_len:
            best_len = len(ref_segs)

    split_at = best_len if best_len > 0 else 1
    ref = "/".join(segments[:split_at])
    subpath = "/".join(segments[split_at:])
    return ref, subpath


def _fetch_matching_ref_names(
    hooks: ContentClientHooks,
    owner: str,
    repo: str,
    first_seg: str,
    only_namespace: str | None,
) -> list[str]:
    q_owner = quote_seg(owner)
    q_repo = quote_seg(repo)
    q_prefix = quote_seg(first_seg)
    namespaces = (only_namespace,) if only_namespace in {"heads", "tags"} else ("heads", "tags")
    names: list[str] = []
    for ns in namespaces:
        prefix_strip = f"refs/{ns}/"
        with contextlib.suppress(solen_plugin.PluginError):
            raw, _ = hooks.api_json(f"/repos/{q_owner}/{q_repo}/git/matching-refs/{ns}/{q_prefix}")
            for item in _as_list(raw):
                full_ref = _as_str(_as_dict(item).get("ref")).strip()
                if full_ref.startswith(prefix_strip):
                    names.append(full_ref[len(prefix_strip) :])
    return names


def resolve_tags_list(hooks: ContentClientHooks, owner: str, repo: str) -> dict[str, object]:
    """解析 `https://github.com/<owner>/<repo>/tags`，返回最近标签的源码 `.zip` 批量条目。"""
    q_owner = quote_seg(owner)
    q_repo = quote_seg(repo)
    try:
        raw, _ = hooks.api_json(f"/repos/{q_owner}/{q_repo}/tags?per_page={TAGS_PAGE_SIZE}&page=1")
    except solen_plugin.PluginError as err:
        if err.kind == "unavailable":
            hooks.raise_repo_or_missing(owner, repo)
        raise

    entries: list[dict[str, object]] = []
    for item in _as_list(raw):
        tag_obj = _as_dict(item)
        tag_name = _as_str(tag_obj.get("name")).strip()
        if not tag_name:
            continue
        entries.append(
            {
                "id": single_line(f"{owner}/{repo}:tag:{tag_name}:zip", MAX_LABEL_BYTES),
                "title": single_line(f"{repo}-{safe_ref_filename(tag_name)}.zip", MAX_LABEL_BYTES),
                "url": f"{GITHUB_WEB_BASE}/{owner}/{repo}/archive/refs/tags/{quote_ref_path(tag_name)}.zip",
            }
        )
    if not entries:
        solen_plugin.fail("unavailable", f"仓库 {owner}/{repo} 暂无已发布的 Git 标签")
    return {"entries": entries}


def resolve_directory_contents(
    hooks: ContentClientHooks,
    owner: str,
    repo: str,
    ref: str,
    subpath: str,
) -> dict[str, object]:
    """调用 Contents API 展开仓库子目录下的文件列表为宿主批量预览 `entries`。"""
    q_owner = quote_seg(owner)
    q_repo = quote_seg(repo)
    api_path = f"/repos/{q_owner}/{q_repo}/contents/{quote_ref_path(subpath)}?ref={quote_seg(ref)}"
    try:
        raw, _ = hooks.api_contents(api_path)
    except solen_plugin.PluginError as err:
        if err.kind == "unavailable":
            hooks.raise_repo_or_missing(owner, repo)
        raise

    single_map = solen_plugin.as_mapping(raw)
    if single_map is not None and _as_str(single_map.get("type")).strip() != "dir":
        return resolve_file_object(hooks, owner, repo, ref, single_map)

    raw_items = single_map.get("entries") if single_map is not None else raw
    items = [dict(m) for x in solen_plugin.as_list(raw_items) if (m := solen_plugin.as_mapping(x)) is not None]
    file_entries: list[dict[str, object]] = []
    subdir_entries: list[dict[str, object]] = []
    q_ref = quote_ref_path(ref)
    for item in items:
        itype = _as_str(item.get("type")).strip()
        name = _as_str(item.get("name")).strip()
        rel_path = _as_str(item.get("path")).strip()
        size = _as_int(item.get("size"))
        if not name or not rel_path:
            continue
        if itype == "file":
            entry: dict[str, object] = {
                "id": single_line(f"{owner}/{repo}:blob:{ref}:{rel_path}", MAX_LABEL_BYTES),
                "title": single_line(name, MAX_LABEL_BYTES),
                "url": f"{GITHUB_WEB_BASE}/{owner}/{repo}/blob/{q_ref}/{quote_ref_path(rel_path)}",
            }
            if size > 0:
                entry["size"] = size
            file_entries.append(entry)
        elif itype == "dir":
            subdir_entries.append(
                {
                    "id": single_line(f"{owner}/{repo}:tree:{ref}:{rel_path}", MAX_LABEL_BYTES),
                    "title": single_line(name, MAX_LABEL_BYTES),
                    "url": f"{GITHUB_WEB_BASE}/{owner}/{repo}/tree/{q_ref}/{quote_ref_path(rel_path)}",
                }
            )

    chosen = file_entries or subdir_entries
    if not chosen:
        solen_plugin.fail("unavailable", f"目录 {owner}/{repo}:{subpath} 为空")
    return {"entries": chosen}


def resolve_blob_or_raw(
    hooks: ContentClientHooks,
    owner: str,
    repo: str,
    raw_segments: Sequence[str],
) -> dict[str, object]:
    """解析 `/blob/<ref>/<path>` 或 `/raw/<ref>/<path>`，自动穿透 Git LFS 指针并避免下回 HTML 网页。"""
    ref, filepath = split_ref_and_path(hooks, owner, repo, raw_segments, require_subpath=True)
    q_owner = quote_seg(owner)
    q_repo = quote_seg(repo)
    api_path = f"/repos/{q_owner}/{q_repo}/contents/{quote_ref_path(filepath)}?ref={quote_seg(ref)}"
    try:
        raw, _ = hooks.api_contents(api_path)
    except solen_plugin.PluginError as err:
        if err.kind == "unavailable":
            hooks.raise_repo_or_missing(owner, repo)
        raise

    single_map = solen_plugin.as_mapping(raw)
    if isinstance(raw, list) or (single_map is not None and _as_str(single_map.get("type")).strip() == "dir"):
        return resolve_directory_contents(hooks, owner, repo, ref, filepath)
    return resolve_file_object(hooks, owner, repo, ref, _as_dict(raw))


def resolve_file_object(
    hooks: ContentClientHooks,
    owner: str,
    repo: str,
    ref: str,
    file_obj: Mapping[str, object],
) -> dict[str, object]:
    """根据 Contents API 返回的文件对象识别 Git LFS 指针或普通文件并构造零令牌泄漏的解析结果。"""
    filepath = _as_str(file_obj.get("path")).strip()
    filename = _as_str(file_obj.get("name")).strip() or PurePosixPath(filepath).name or "download.bin"
    file_size = _as_int(file_obj.get("size"))
    decoded_bytes = _extract_inline_or_small_raw_bytes(hooks, owner, repo, ref, file_obj)

    if decoded_bytes is not None:
        lfs_ptr = parse_git_lfs_pointer(decoded_bytes)
        if lfs_ptr is not None:
            oid_hex, lfs_size = lfs_ptr
            coords = _FileCoords(owner=owner, repo=repo, ref=ref, filepath=filepath, filename=filename)
            return _resolve_git_lfs_download(hooks, coords, oid_hex, lfs_size)

    sha_checksum: str | None = None
    if decoded_bytes is not None and (file_size <= 0 or len(decoded_bytes) == file_size):
        sha_checksum = f"sha256:{hashlib.sha256(decoded_bytes).hexdigest()}"

    download_url = _as_str(file_obj.get("download_url")).strip()
    dl_query_lower = urllib.parse.urlsplit(download_url).query.lower() if download_url else ""
    has_query_token = "token=" in dl_query_lower
    is_public_raw = not hooks.token or (bool(download_url) and not has_query_token)

    if is_public_raw:
        fallback_raw = (
            f"{GITHUB_RAW_BASE}/{quote_seg(owner)}/{quote_seg(repo)}/{quote_ref_path(ref)}/{quote_ref_path(filepath)}"
        )
        clean_raw_url = download_url if (download_url and not has_query_token) else fallback_raw
        return build_safe_redirect(
            clean_raw_url,
            expected_checksum=sha_checksum,
            secret_token=hooks.token,
        )

    coords = _FileCoords(owner=owner, repo=repo, ref=ref, filepath=filepath, filename=filename)
    return _build_plugin_managed_file_media(hooks, coords, size=file_size, checksum=sha_checksum)


def _extract_inline_or_small_raw_bytes(
    hooks: ContentClientHooks,
    owner: str,
    repo: str,
    ref: str,
    file_obj: Mapping[str, object],
) -> bytes | None:
    encoding = _as_str(file_obj.get("encoding")).strip().lower()
    b64_content = _as_str(file_obj.get("content")).strip()
    if encoding == "base64" and b64_content:
        with contextlib.suppress(ValueError):
            return base64.b64decode(b64_content)

    file_size = _as_int(file_obj.get("size"))
    filepath = _as_str(file_obj.get("path")).strip()
    if 0 < file_size <= MAX_LFS_POINTER_BYTES and filepath:
        api_url = (
            f"{GITHUB_API_BASE}/repos/{quote_seg(owner)}/{quote_seg(repo)}"
            f"/contents/{quote_ref_path(filepath)}?ref={quote_seg(ref)}"
        )
        headers = {
            "Accept": "application/vnd.github.raw+json",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
        }
        if hooks.token:
            headers["Authorization"] = f"Bearer {hooks.token}"
        transport = hooks.transport_factory()
        with contextlib.suppress(solen_plugin.PluginError):
            resp = transport.request(
                HttpRequest(
                    url=api_url,
                    headers=headers,
                    proxy=hooks.proxy,
                    max_bytes=MAX_LFS_POINTER_BYTES,
                    secrets=(hooks.token,) if hooks.token else (),
                ),
                ctx=hooks.ctx,
            )
            if resp.status == HTTP_OK:
                return resp.body
    return None


@dataclass(frozen=True)
class LfsActionResult:
    """经 Git LFS Batch API 兑换得到的真实对象下载地址与请求头。"""

    href: str
    headers: dict[str, str]
    size: int
    expected_checksum: str


def exchange_lfs_batch_object(
    hooks: ContentClientHooks,
    owner: str,
    repo: str,
    oid_hex: str,
    lfs_size: int,
) -> LfsActionResult:
    """请求 `https://github.com/<owner>/<repo>.git/info/lfs/objects/batch` 获取真实对象存储直链。"""
    batch_url = f"{GITHUB_WEB_BASE}/{quote_seg(owner)}/{quote_seg(repo)}.git/info/lfs/objects/batch"
    headers = {
        "Accept": "application/vnd.git-lfs+json",
        "Content-Type": "application/vnd.git-lfs+json",
        "User-Agent": USER_AGENT,
    }
    if hooks.token:
        basic_raw = f"x-access-token:{hooks.token}".encode()
        headers["Authorization"] = f"Basic {base64.b64encode(basic_raw).decode('ascii')}"

    payload = json.dumps(
        {
            "operation": "download",
            "transfers": ["basic"],
            "objects": [{"oid": oid_hex, "size": lfs_size}],
        }
    ).encode("utf-8")

    transport = hooks.transport_factory()
    resp = transport.request(
        HttpRequest(
            url=batch_url,
            method="POST",
            headers=headers,
            body=payload,
            proxy=hooks.proxy,
            secrets=(hooks.token,) if hooks.token else (),
        ),
        ctx=hooks.ctx,
    )
    if resp.status == HTTP_UNAUTHORIZED:
        if hooks.auth_source == "account":
            fail_account_required(
                "GitHub 账号令牌已失效，无法拉取 Git LFS 对象",
                reason="expired",
                account_id=hooks.account_id,
            )
        fail_account_required("访问此仓库的 Git LFS 对象需要登录账号", reason="missing")
    if resp.status == HTTP_FORBIDDEN:
        reason = "forbidden" if hooks.auth_source == "account" else "missing"
        fail_account_required(
            "无权访问该 Git LFS 对象（或仓库 LFS 带宽配额已耗尽）",
            reason=reason,
            account_id=hooks.account_id if reason == "forbidden" else None,
        )
    if resp.status == HTTP_NOT_FOUND:
        hooks.raise_repo_or_missing(owner, repo)
    if resp.status != HTTP_OK:
        solen_plugin.fail("network", f"Git LFS Batch 接口请求失败（HTTP {resp.status}）")

    data = _as_dict(resp.json_obj())
    objs = [dict(m) for o in solen_plugin.as_list(data.get("objects")) if (m := solen_plugin.as_mapping(o)) is not None]
    if not objs:
        solen_plugin.fail("unavailable", "Git LFS 服务未返回目标对象信息")
    first = objs[0]
    obj_err = _as_dict(first.get("error"))
    if obj_err:
        err_msg = _as_str(obj_err.get("message")).strip() or "LFS object error"
        solen_plugin.fail("unavailable", f"无法获取 Git LFS 对象：{err_msg}")

    dl_action = _as_dict(_as_dict(first.get("actions")).get("download"))
    href = _as_str(dl_action.get("href")).strip()
    if not href:
        solen_plugin.fail("unavailable", "Git LFS 对象未提供可用的下载地址")
    raw_hdrs = _as_dict(dl_action.get("header"))
    dl_headers = {str(k): str(v) for k, v in raw_hdrs.items() if isinstance(v, str)}
    resolved_size = _as_int(first.get("size"), lfs_size)
    return LfsActionResult(
        href=href,
        headers=dl_headers,
        size=resolved_size if resolved_size >= 0 else lfs_size,
        expected_checksum=f"sha256:{oid_hex}",
    )


@dataclass(frozen=True)
class _FileCoords:
    owner: str
    repo: str
    ref: str
    filepath: str
    filename: str


def _resolve_git_lfs_download(
    hooks: ContentClientHooks,
    coords: _FileCoords,
    oid_hex: str,
    lfs_size: int,
) -> dict[str, object]:
    action = exchange_lfs_batch_object(hooks, coords.owner, coords.repo, oid_hex, lfs_size)
    quoted_tok = urllib.parse.quote(hooks.token, safe="") if hooks.token else ""
    href_has_tok = bool(hooks.token) and (
        hooks.token in action.href or (bool(quoted_tok) and quoted_tok in action.href)
    )
    has_sensitive_hdr = href_has_tok or any(
        k.lower() in {"authorization", "cookie"}
        or (hooks.token and (hooks.token in v or (bool(quoted_tok) and quoted_tok in v)))
        for k, v in action.headers.items()
    )
    if not has_sensitive_hdr and action.href.lower().startswith("https://"):
        return build_safe_redirect(
            action.href,
            headers=action.headers,
            expected_checksum=action.expected_checksum,
            secret_token=hooks.token,
        )
    return _build_plugin_managed_file_media(hooks, coords, size=action.size, checksum=action.expected_checksum)


def _build_plugin_managed_file_media(
    hooks: ContentClientHooks,
    coords: _FileCoords,
    *,
    size: int,
    checksum: str | None,
) -> dict[str, object]:
    canonical_url = (
        f"{GITHUB_WEB_BASE}/{coords.owner}/{coords.repo}/blob/"
        f"{quote_ref_path(coords.ref)}/{quote_ref_path(coords.filepath)}"
    )
    ext = hooks.sanitize_ext(coords.filename)
    title = (
        coords.filename[: -(len(ext) + 1)] if (ext and coords.filename.lower().endswith(f".{ext}")) else coords.filename
    )
    fmt: dict[str, object] = {
        "id": "raw",
        "url": canonical_url,
        "protocol": "http",
        "video": "none",
        "audio": "none",
        "download": "plugin",
    }
    if ext is not None:
        fmt["ext"] = ext
    if size > 0:
        fmt["size"] = {"bytes": size, "exact": True}
    media: dict[str, object] = {
        "id": f"{coords.owner}/{coords.repo}:blob:{coords.ref}:{coords.filepath}",
        "title": title or coords.filename,
        "page_url": canonical_url,
        "formats": [fmt],
    }
    if checksum:
        media["expected_checksum"] = checksum
    return {"media": media}


def prepare_blob_plugin_stream(
    hooks: ContentClientHooks,
    owner: str,
    repo: str,
    raw_segments: Sequence[str],
) -> tuple[str, dict[str, str], int | None, str | None]:
    """为沙盒内 `download` 操作准备私有仓 `/blob/` 或 `/raw/` 单文件（含 Git LFS）的流式下载地址与校验值。"""
    ref, filepath = split_ref_and_path(hooks, owner, repo, raw_segments, require_subpath=True)
    q_owner = quote_seg(owner)
    q_repo = quote_seg(repo)
    meta_path = f"/repos/{q_owner}/{q_repo}/contents/{quote_ref_path(filepath)}?ref={quote_seg(ref)}"
    raw, _ = hooks.api_contents(meta_path)
    file_obj = _as_dict(raw)
    file_size = _as_int(file_obj.get("size"))
    decoded_bytes = _extract_inline_or_small_raw_bytes(hooks, owner, repo, ref, file_obj)

    if decoded_bytes is not None:
        lfs_ptr = parse_git_lfs_pointer(decoded_bytes)
        if lfs_ptr is not None:
            oid_hex, lfs_size = lfs_ptr
            action = exchange_lfs_batch_object(hooks, owner, repo, oid_hex, lfs_size)
            hdrs = {"User-Agent": USER_AGENT, **action.headers}
            return action.href, hdrs, action.size if action.size > 0 else None, action.expected_checksum

    sha_checksum: str | None = None
    if decoded_bytes is not None and (file_size <= 0 or len(decoded_bytes) == file_size):
        sha_checksum = f"sha256:{hashlib.sha256(decoded_bytes).hexdigest()}"

    raw_api_url = f"{GITHUB_API_BASE}{meta_path}"
    headers = {
        "Accept": "application/vnd.github.raw+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
    }
    if hooks.token:
        headers["Authorization"] = f"Bearer {hooks.token}"
    return raw_api_url, headers, (file_size if file_size > 0 else None), sha_checksum

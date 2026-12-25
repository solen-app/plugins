"""GitHub 插件协议第 3 版（`generic` + `claims`）页面与契约响应构造器。"""

from __future__ import annotations

import contextlib
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

import solen_plugin
from gh_checksum import (
    AssetFilter,
    extract_asset_digest,
    format_platform_badge,
    matches_platform_filter,
    safe_ref_filename,
)
from gh_content import quote_ref_path, quote_seg
from gh_views import single_line

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

GITHUB_WEB_BASE = "https://github.com"
PAGE_SIZE = 30
MAX_HEADER_DESC_CHARS = 600
MAX_BADGE_CHARS = 12
MAX_BADGES = 3
REPO_PARTS_LEN = 2


class GenericRepoHooks(Protocol):
    """`gh_generic` 依赖的 GitHubService 只读查询回调。"""

    def api_json(self, path_or_url: str) -> tuple[object, Mapping[str, str]]:
        """发送带可选认证的 GitHub REST API GET 请求。"""
        ...

    def require_account_token(self) -> None:
        """要求已登录账号（未登录时抛出 `AccountRequiredError`）。"""
        ...

    def lookup_release_checksum(
        self,
        full_repo: str,
        release_id: int,
        raw_assets: Sequence[Mapping[str, object]],
        asset_name: str,
    ) -> str | None:
        """查询 Release 资产的 SHA-256 校验摘要。"""
        ...

    def has_token(self) -> bool:
        """当前会话是否配置了鉴权 Token。"""
        ...


def _as_dict(value: object) -> dict[str, object]:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else {}


def _as_dict_list(value: object) -> list[dict[str, object]]:
    return [dict(m) for item in solen_plugin.as_list(value) if (m := solen_plugin.as_mapping(item)) is not None]


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return default


def _parse_page_cursor(raw_cursor: object) -> int:
    text = _as_str(raw_cursor).strip()
    if not text:
        return 1
    if not text.isascii() or not text.isdigit() or int(text) < 1:
        solen_plugin.fail("other", f"无效的分页游标：{raw_cursor!r}")
    return int(text)


def _has_next_link(headers: Mapping[str, str]) -> bool:
    link = headers.get("link") or headers.get("Link") or ""
    return 'rel="next"' in link


def _clean_badge(raw: str) -> str:
    text = single_line(raw, 48).strip()
    return text[:MAX_BADGE_CHARS] if text else ""


def _repo_attrs(repo: Mapping[str, object]) -> dict[str, object]:
    attrs: dict[str, object] = {}
    stars = _as_int(repo.get("stargazers_count"), -1)
    if stars >= 0:
        attrs["stars"] = stars
    updated = _as_str(repo.get("pushed_at") or repo.get("updated_at")).strip()
    if updated:
        attrs["updated_at"] = single_line(updated, 64)
    lic = _as_dict(repo.get("license"))
    spdx = _as_str(lic.get("spdx_id")).strip()
    if spdx and spdx.upper() != "NOASSERTION":
        attrs["license"] = single_line(spdx, 64)
    return attrs


def _repo_to_generic_item(repo: Mapping[str, object]) -> dict[str, object]:
    full_name = _as_str(repo.get("full_name")).strip()
    if not full_name:
        owner = _as_str(_as_dict(repo.get("owner")).get("login")).strip()
        name = _as_str(repo.get("name")).strip()
        full_name = f"{owner}/{name}" if owner and name else "unknown/repo"
    desc = single_line(_as_str(repo.get("description")).strip(), 200)
    badges: list[str] = []
    lang = _clean_badge(_as_str(repo.get("language")))
    if lang:
        badges.append(lang)
    if bool(repo.get("private", False)):
        badges.append("Private")
    item: dict[str, object] = {
        "id": single_line(f"repo:{full_name}", 256),
        "title": single_line(full_name, 256),
        "open": {"kind": "page", "target": f"repo:{full_name}"},
    }
    if desc:
        item["subtitle"] = desc
    if badges:
        item["badges"] = badges[:MAX_BADGES]
    attrs = _repo_attrs(repo)
    if attrs:
        item["attrs"] = attrs
    avatar = _as_str(_as_dict(repo.get("owner")).get("avatar_url")).strip()
    if avatar.startswith("https://"):
        item["image"] = {"url": avatar, "aspect": "icon"}
    return item


_EXACT_REPO_QUERY_RE = re.compile(r"^(?:https?://github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


def _try_fetch_exact_repo(hooks: GenericRepoHooks, query: str) -> dict[str, object] | None:
    """当输入形如 `owner/repo` 时先调 `/repos/{owner}/{repo}`（走核心配额桶，避免打爆 10 次/分钟的匿名搜索配额）。"""
    matched = _EXACT_REPO_QUERY_RE.fullmatch(query.strip())
    if matched is None:
        return None
    owner, repo_name = matched.group(1), matched.group(2)
    if owner in {".", ".."} or repo_name in {".", ".."}:
        return None
    with contextlib.suppress(solen_plugin.PluginError):
        raw_repo, _ = hooks.api_json(f"/repos/{quote_seg(owner)}/{quote_seg(repo_name)}")
        mapped = _as_dict(raw_repo)
        if _as_str(mapped.get("full_name")).strip():
            return mapped
    return None


def build_search_page(
    hooks: GenericRepoHooks,
    query: str,
    filters: Mapping[str, object],
    cursor: object,
) -> dict[str, object]:
    """执行 GitHub 仓库搜索并返回协议第 3 版 `Page`。"""
    q = query.strip()
    if not q:
        return {
            "title": "GitHub 搜索",
            "view": "rows",
            "columns": ["stars", "updated_at", "license"],
            "sections": [{"title": "搜索结果", "items": []}],
        }
    page_num = _parse_page_cursor(cursor)
    sort_val = _as_str(filters.get("sort")).strip() or "stars"
    if sort_val not in {"stars", "updated"}:
        sort_val = "stars"

    exact_repo = _try_fetch_exact_repo(hooks, q) if page_num == 1 else None
    repos: list[dict[str, object]] = []
    resp_headers: Mapping[str, str] = {}
    total = 0

    if exact_repo is not None and not hooks.has_token():
        # 未鉴权时 `/search/repositories` 每分钟仅 10 次：已精确命中 `owner/repo` 时直接返回，零消耗匿名搜索配额
        repos = [exact_repo]
        total = 1
    else:
        params = urllib.parse.urlencode({"q": q, "sort": sort_val, "per_page": PAGE_SIZE, "page": page_num})
        try:
            raw_data, resp_headers = hooks.api_json(f"/search/repositories?{params}")
            payload = _as_dict(raw_data)
            repos = _as_dict_list(payload.get("items"))
            total = _as_int(payload.get("total_count"), len(repos))
            if exact_repo is not None:
                exact_full = _as_str(exact_repo.get("full_name")).strip().lower()
                deduped = [r for r in repos if _as_str(r.get("full_name")).strip().lower() != exact_full]
                repos = [exact_repo, *deduped]
                total = max(total, len(repos))
        except solen_plugin.PluginError:
            if exact_repo is None:
                raise
            repos = [exact_repo]
            total = 1
    page: dict[str, object] = {
        "title": single_line(f"搜索：{q}", 256),
        "view": "rows",
        "columns": ["stars", "updated_at", "license"],
        "filters": [
            {
                "id": "sort",
                "label": "排序",
                "label_i18n": {"zh-Hans": "排序", "zh-Hant": "排序", "en": "Sort"},
                "type": "select",
                "options": [
                    {
                        "id": "stars",
                        "label": "星标最多",
                        "label_i18n": {"zh-Hans": "星标最多", "zh-Hant": "星標最多", "en": "Most stars"},
                    },
                    {
                        "id": "updated",
                        "label": "最近更新",
                        "label_i18n": {"zh-Hans": "最近更新", "zh-Hant": "最近更新", "en": "Recently updated"},
                    },
                ],
                "value": sort_val,
            }
        ],
        "sections": [
            {
                "title": "仓库",
                "count": total,
                "items": [_repo_to_generic_item(repo) for repo in repos],
            }
        ],
    }
    if _has_next_link(resp_headers) or (len(repos) == PAGE_SIZE and page_num * PAGE_SIZE < total):
        page["next_cursor"] = str(page_num + 1)
    return page


def build_account_list_page(hooks: GenericRepoHooks, list_id: str, cursor: object) -> dict[str, object]:
    """返回已登录用户的「我的星标」或「我的仓库」列表 `Page`。"""
    hooks.require_account_token()
    page_num = _parse_page_cursor(cursor)
    if list_id == "starred":
        endpoint = f"/user/starred?per_page={PAGE_SIZE}&page={page_num}"
        title = "我的星标"
    elif list_id == "repos":
        endpoint = f"/user/repos?sort=updated&per_page={PAGE_SIZE}&page={page_num}"
        title = "我的仓库"
    else:
        solen_plugin.fail("unavailable", f"未知的 GitHub 账户列表：{list_id}")
    raw_data, resp_headers = hooks.api_json(endpoint)
    repos = _as_dict_list(raw_data)
    page: dict[str, object] = {
        "title": title,
        "view": "rows",
        "columns": ["stars", "updated_at", "license"],
        "sections": [{"title": title, "items": [_repo_to_generic_item(repo) for repo in repos]}],
    }
    if _has_next_link(resp_headers) or len(repos) == PAGE_SIZE:
        page["next_cursor"] = str(page_num + 1)
    return page


def _clean_multiline(raw: str, max_chars: int = MAX_HEADER_DESC_CHARS, max_bytes: int = 2400) -> str:
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = "".join(ch for ch in normalized if ch in {"\n", "\t"} or unicodedata.category(ch) != "Cc").strip()
    if not cleaned:
        return ""
    clipped = cleaned[:max_chars]
    while len(clipped.encode("utf-8")) > max_bytes:
        clipped = clipped[:-1]
    return clipped.strip()


def _build_repo_header(repo_meta: Mapping[str, object], full_repo: str) -> dict[str, object]:
    header: dict[str, object] = {"title": single_line(full_repo, 256)}
    default_branch = _as_str(repo_meta.get("default_branch")).strip()
    if default_branch:
        header["subtitle"] = single_line(f"默认分支：{default_branch}", 256)
    desc = _clean_multiline(_as_str(repo_meta.get("description")))
    if desc:
        header["description"] = desc
    avatar = _as_str(_as_dict(repo_meta.get("owner")).get("avatar_url")).strip()
    if avatar.startswith("https://"):
        header["image"] = {"url": avatar, "aspect": "icon"}
    attrs = _repo_attrs(repo_meta)
    if attrs:
        header["attrs"] = attrs
    return header


def _build_repo_tabs(active_tab: str) -> dict[str, object]:
    return {
        "label": "内容",
        "value": active_tab,
        "options": [
            {"id": "releases", "label": "发行版"},
            {"id": "branches", "label": "分支"},
            {"id": "tags", "label": "标签"},
            {"id": "tree", "label": "目录树"},
        ],
    }


def _release_filters(os_filter: str, arch_filter: str) -> list[dict[str, object]]:
    return [
        {
            "id": "os",
            "label": "系统",
            "label_i18n": {"zh-Hans": "系统", "zh-Hant": "系統", "en": "OS"},
            "type": "select",
            "options": [
                {"id": "all", "label": "全部"},
                {"id": "macos", "label": "macOS"},
                {"id": "windows", "label": "Windows"},
                {"id": "linux", "label": "Linux"},
            ],
            "value": os_filter,
        },
        {
            "id": "arch",
            "label": "架构",
            "label_i18n": {"zh-Hans": "架构", "zh-Hant": "架構", "en": "Arch"},
            "type": "select",
            "options": [
                {"id": "all", "label": "全部"},
                {"id": "arm64", "label": "ARM64"},
                {"id": "x64", "label": "x64"},
            ],
            "value": arch_filter,
        },
    ]


@dataclass(frozen=True)
class _RepoContext:
    hooks: GenericRepoHooks
    owner: str
    repo: str
    meta: Mapping[str, object]

    @property
    def full_repo(self) -> str:
        return f"{self.owner}/{self.repo}"


def _build_asset_item(
    ctx: _RepoContext,
    rel_id: int,
    raw_assets: Sequence[Mapping[str, object]],
    asset: Mapping[str, object],
    asset_filter: AssetFilter,
) -> dict[str, object] | None:
    name = _as_str(asset.get("name")).strip()
    if not name:
        return None
    if not matches_platform_filter(name, asset_filter):
        return None
    asset_id = _as_int(asset.get("id"))
    size = _as_int(asset.get("size"), 0)
    browser_url = _as_str(asset.get("browser_download_url")).strip()
    is_private = bool(ctx.meta.get("private", False))
    # 绝不向宿主写入个人 Token；私有仓仅使用无凭据规范 URL，走宿主 -> 插件 resolve/download。
    dl_url = (
        f"{GITHUB_WEB_BASE}/{ctx.full_repo}/releases/assets/{asset_id}"
        if (is_private or not browser_url)
        else browser_url
    )
    checksum = extract_asset_digest(asset) or ctx.hooks.lookup_release_checksum(ctx.full_repo, rel_id, raw_assets, name)
    open_obj: dict[str, object] = {"kind": "download", "url": dl_url}
    if checksum:
        open_obj["expected_checksum"] = checksum
    item: dict[str, object] = {
        "id": single_line(f"asset:{rel_id}:{asset_id or name}", 256),
        "title": single_line(name, 256),
        "open": open_obj,
    }
    badge = _clean_badge(format_platform_badge(name))
    if badge:
        item["badges"] = [badge]
    attrs: dict[str, object] = {}
    if size > 0:
        attrs["size"] = size
    updated = _as_str(asset.get("updated_at")).strip()
    if updated:
        attrs["updated_at"] = single_line(updated, 64)
    downloads = _as_int(asset.get("download_count"), -1)
    if downloads >= 0:
        attrs["downloads"] = downloads
    if attrs:
        item["attrs"] = attrs
    if checksum and checksum.startswith("sha256:"):
        item["identities"] = {"sha256": checksum.removeprefix("sha256:")}
    return item


def _build_release_section(
    ctx: _RepoContext,
    rel: Mapping[str, object],
    asset_filter: AssetFilter,
) -> dict[str, object] | None:
    tag = _as_str(rel.get("tag_name")).strip() or str(_as_int(rel.get("id")))
    rel_name = _as_str(rel.get("name")).strip() or tag
    rel_id = _as_int(rel.get("id"))
    raw_assets = _as_dict_list(rel.get("assets"))
    items = [
        item
        for asset in raw_assets
        if (item := _build_asset_item(ctx, rel_id, raw_assets, asset, asset_filter)) is not None
    ]
    if not items:
        return None
    return {"title": single_line(rel_name, 256), "caption": single_line(tag, 128), "items": items}


def _build_releases_tab(
    ctx: _RepoContext,
    *,
    tag_filter: str,
    filters: Mapping[str, object],
    cursor: object,
) -> dict[str, object]:
    q_owner, q_repo = quote_seg(ctx.owner), quote_seg(ctx.repo)
    page_num = _parse_page_cursor(cursor)
    os_val = _as_str(filters.get("os")).strip() or "all"
    arch_val = _as_str(filters.get("arch")).strip() or "all"
    if os_val not in {"all", "macos", "windows", "linux"}:
        os_val = "all"
    if arch_val not in {"all", "arm64", "x64"}:
        arch_val = "all"
    asset_filter = AssetFilter(os_filter=os_val, arch_filter=arch_val)

    if tag_filter == "latest":
        raw_one, resp_headers = ctx.hooks.api_json(f"/repos/{q_owner}/{q_repo}/releases/latest")
        releases = [_as_dict(raw_one)]
    elif tag_filter:
        raw_one, resp_headers = ctx.hooks.api_json(
            f"/repos/{q_owner}/{q_repo}/releases/tags/{quote_ref_path(tag_filter)}"
        )
        releases = [_as_dict(raw_one)]
    else:
        raw_list, resp_headers = ctx.hooks.api_json(
            f"/repos/{q_owner}/{q_repo}/releases?per_page={PAGE_SIZE}&page={page_num}"
        )
        releases = _as_dict_list(raw_list)

    sections = [sec for rel in releases if (sec := _build_release_section(ctx, rel, asset_filter)) is not None]
    page: dict[str, object] = {
        "title": single_line(ctx.full_repo, 256),
        "header": _build_repo_header(ctx.meta, ctx.full_repo),
        "tabs": _build_repo_tabs("releases"),
        "filters": _release_filters(os_val, arch_val),
        "view": "rows",
        "columns": ["size", "downloads", "updated_at"],
        "select": "multi",
        "sections": sections or [{"title": "发行版", "items": []}],
    }
    if not tag_filter and _has_next_link(resp_headers):
        page["next_cursor"] = str(page_num + 1)
    return page


def _build_refs_tab(ctx: _RepoContext, *, tab: str, cursor: object) -> dict[str, object]:
    q_owner, q_repo = quote_seg(ctx.owner), quote_seg(ctx.repo)
    page_num = _parse_page_cursor(cursor)
    endpoint = "branches" if tab == "branches" else "tags"
    api_url = f"/repos/{q_owner}/{q_repo}/{endpoint}?per_page={PAGE_SIZE}&page={page_num}"
    raw_list, resp_headers = ctx.hooks.api_json(api_url)
    refs = _as_dict_list(raw_list)
    ref_prefix = "refs/heads" if tab == "branches" else "refs/tags"
    items: list[dict[str, object]] = []
    for ref_obj in refs:
        name = _as_str(ref_obj.get("name")).strip()
        if not name:
            continue
        zip_name = f"{ctx.repo}-{safe_ref_filename(name)}.zip"
        dl_url = f"{GITHUB_WEB_BASE}/{ctx.full_repo}/archive/{ref_prefix}/{quote_ref_path(name)}.zip"
        items.append(
            {
                "id": single_line(f"{tab}:{name}:zip", 256),
                "title": single_line(zip_name, 256),
                "subtitle": single_line(name, 256),
                "open": {"kind": "download", "url": dl_url},
            }
        )
        items.append(
            {
                "id": single_line(f"{tab}:{name}:tree", 256),
                "title": single_line(f"{name}（浏览目录）", 256),
                "open": {"kind": "page", "target": f"repo:{ctx.full_repo}:tree:{name}"},
            }
        )
    page: dict[str, object] = {
        "title": single_line(ctx.full_repo, 256),
        "header": _build_repo_header(ctx.meta, ctx.full_repo),
        "tabs": _build_repo_tabs(tab),
        "view": "rows",
        "select": "multi",
        "sections": [{"title": "分支" if tab == "branches" else "标签", "items": items}],
    }
    if _has_next_link(resp_headers):
        page["next_cursor"] = str(page_num + 1)
    return page


def _build_tree_breadcrumbs(full_repo: str, ref: str, subpath: str) -> list[dict[str, str]]:
    crumbs = [{"label": single_line(full_repo, 128), "target": f"repo:{full_repo}:tree:{ref}"}]
    if not subpath:
        return crumbs
    acc: list[str] = []
    for seg in subpath.split("/"):
        acc.append(seg)
        crumbs.append({"label": single_line(seg, 128), "target": f"repo:{full_repo}:tree:{ref}:{'/'.join(acc)}"})
    return crumbs


def _build_tree_tab(ctx: _RepoContext, *, ref: str, subpath: str) -> dict[str, object]:
    q_owner, q_repo = quote_seg(ctx.owner), quote_seg(ctx.repo)
    effective_ref = ref or _as_str(ctx.meta.get("default_branch")).strip() or "main"
    clean_sub = subpath.strip("/")
    api_path = f"/repos/{q_owner}/{q_repo}/contents"
    if clean_sub:
        api_path += "/" + quote_ref_path(clean_sub)
    api_path += "?" + urllib.parse.urlencode({"ref": effective_ref})
    raw_data, _ = ctx.hooks.api_json(api_path)
    nodes = _as_dict_list(raw_data)
    nodes.sort(key=lambda n: (_as_str(n.get("type")) != "dir", _as_str(n.get("name")).lower()))

    items: list[dict[str, object]] = []
    for node in nodes:
        name = _as_str(node.get("name")).strip()
        path = _as_str(node.get("path")).strip()
        ntype = _as_str(node.get("type")).strip()
        if not name or not path:
            continue
        if ntype == "dir":
            items.append(
                {
                    "id": single_line(f"dir:{path}", 256),
                    "title": single_line(name, 256),
                    "badges": ["DIR"],
                    "open": {"kind": "page", "target": f"repo:{ctx.full_repo}:tree:{effective_ref}:{path}"},
                }
            )
            continue
        blob_url = f"{GITHUB_WEB_BASE}/{ctx.full_repo}/blob/{quote_ref_path(effective_ref)}/{quote_ref_path(path)}"
        entry: dict[str, object] = {
            "id": single_line(f"file:{path}", 256),
            "title": single_line(name, 256),
            "open": {"kind": "download", "url": blob_url},
        }
        size = _as_int(node.get("size"), 0)
        if size > 0:
            entry["attrs"] = {"size": size}
        items.append(entry)

    return {
        "title": single_line(f"{ctx.full_repo}/{clean_sub}" if clean_sub else ctx.full_repo, 256),
        "header": _build_repo_header(ctx.meta, ctx.full_repo),
        "path": _build_tree_breadcrumbs(ctx.full_repo, effective_ref, clean_sub),
        "tabs": _build_repo_tabs("tree"),
        "view": "rows",
        "columns": ["size"],
        "select": "multi",
        "sections": [{"title": single_line(clean_sub or effective_ref, 256), "items": items}],
    }


def build_repo_page(
    hooks: GenericRepoHooks,
    target: str,
    *,
    tab_override: str,
    filters: Mapping[str, object],
    cursor: object,
) -> dict[str, object]:
    """根据 `repo:{owner}/{repo}[:section[:detail]]` 目标渲染仓库 `Page`。"""
    rest = target.removeprefix("repo:")
    parts = rest.split(":", 2)
    repo_slug = parts[0]
    if "/" not in repo_slug:
        solen_plugin.fail("unsupported", f"无效的 GitHub 仓库目标：{target}")
    owner, repo = repo_slug.split("/", 1)
    section = tab_override or (parts[1] if len(parts) >= REPO_PARTS_LEN and parts[1] else "releases")
    switched_section = bool(tab_override and len(parts) >= REPO_PARTS_LEN and tab_override != parts[1])
    detail = "" if switched_section else (parts[2] if len(parts) > REPO_PARTS_LEN else "")

    q_owner, q_repo = quote_seg(owner), quote_seg(repo)
    raw_meta, _ = hooks.api_json(f"/repos/{q_owner}/{q_repo}")
    ctx = _RepoContext(hooks=hooks, owner=owner, repo=repo, meta=_as_dict(raw_meta))

    if section == "releases":
        return _build_releases_tab(ctx, tag_filter=detail, filters=filters, cursor=cursor)
    if section in {"branches", "tags"}:
        return _build_refs_tab(ctx, tab=section, cursor=cursor)
    if section == "tree":
        ref, _, subpath = detail.partition(":")
        return _build_tree_tab(ctx, ref=ref, subpath=subpath)
    return solen_plugin.fail("unsupported", f"不支持的 GitHub 仓库页签：{section}")

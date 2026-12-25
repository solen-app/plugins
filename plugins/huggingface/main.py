"""Hugging Face Solen 协议第 2 版（`ui.version = 2`）官方插件。

覆盖公开模型、数据集、Space 及已获授权受限（Gated）仓库的浏览、量化筛选、提交锁定续传与 LFS 校验：
- 浏览面板支持切换分支/标签版本（自动锁定 40 位提交 SHA）、按子目录与 GGUF 量化精度筛选多选；
- 自动提取 Git LFS 64 位 SHA-256（`lfs.oid` / `X-Linked-Etag`）填入 `expected_checksum`，杜绝误用 40 位 Git SHA-1；
- 权重直链交宿主多连接引擎续传，直链过期或切换 `hf-mirror.com` 时经 `expected_id` 无损刷新，令牌零写入任务库。
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import threading
import urllib.parse
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NoReturn, cast

import solen_plugin
from hf_generic import (
    build_account_list_page,
    build_repo_page,
    build_search_page,
)
from hf_http import (
    HTTP_FORBIDDEN,
    HTTP_GONE,
    HTTP_NOT_FOUND,
    HTTP_OK,
    HTTP_PARTIAL_CONTENT,
    HTTP_SERVER_ERROR,
    HTTP_TOO_MANY_REQUESTS,
    HTTP_UNAUTHORIZED,
    MAX_REDIRECTS,
    REDIRECT_STATUSES,
    HfTransport,
    HttpRequest,
    HttpResponse,
    StdHttpTransport,
    StreamDownloadSpec,
    assert_url_has_no_secret,
    build_safe_redirect,
    is_same_origin,
    redact_secrets,
)
from hf_quant import (
    COMMIT_SHA40_RE,
    DEFAULT_HF_ENDPOINT,
    MAX_INT64,
    HfFileFilter,
    HfRepoCoord,
    ParsedHfUrl,
    RepoType,
    build_canonical_resolve_url,
    extract_lfs_sha256,
    extract_linked_etag_sha256,
    has_control_char,
    matches_hf_filter,
    parse_ascii_size,
    parse_hf_repo_input,
    parse_hf_url,
    quote_rel_path,
    quote_seg,
    validate_hf_endpoint,
    validate_repo_pair,
)
from hf_views import (
    ALL_FOLDERS_ID,
    EXTEND_BUDGET_BYTES,
    MAX_LABEL_BYTES,
    MAX_LIST_ITEMS,
    ROOT_FOLDER_ID,
    SHORT_SHA_LEN,
    HfFileRow,
    MyRepoScope,
    RepoFilesViewSpec,
    i18n,
    render_hf_login_view,
    render_my_repos_view,
    render_repo_files_view,
    render_repo_input_view,
    single_line,
    slice_file_batch,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

PLUGIN_ID = "huggingface"
MANIFEST_PATH = Path(__file__).resolve().parent / "plugin.json"
USER_AGENT = "Solen-HuggingFace-Plugin/0.1.0"

MAX_ACCOUNT_FIELD_BYTES = 128
ASCII_CONTROL_LIMIT = 32
MAX_EXT_LEN = 16
MAX_TREE_PAGES = 25
MY_REPOS_PER_PAGE = 30
MAX_MEDIA_BATCHES = 10_000
HTTP_METHOD_NOT_ALLOWED = 405
EXPECTED_ID_PARTS = 4
PAIR_LEN = 2

VALID_QUANT_FILTERS: frozenset[str] = frozenset(
    {
        "all",
        "gguf",
        "q4_k_m",
        "q4_k_s",
        "q5_k_m",
        "q6_k",
        "q8_0",
        "fp16",
        "safetensors",
        "parquet",
        "configs",
    }
)
UNSAFE_EXTENSIONS: frozenset[str] = frozenset(
    {
        "app",
        "bat",
        "cmd",
        "com",
        "cpl",
        "description",
        "dll",
        "dmg",
        "exe",
        "hta",
        "jar",
        "js",
        "jse",
        "json",
        "lnk",
        "meta",
        "msc",
        "msi",
        "msp",
        "orig",
        "part",
        "pif",
        "pkg",
        "ps1",
        "py",
        "pyc",
        "reg",
        "scr",
        "sh",
        "so",
        "sys",
        "temp",
        "tmp",
        "uncut",
        "unknown_video",
        "vb",
        "vbe",
        "vbs",
        "wsf",
        "wsh",
        "ytdl",
    }
)
LINK_NEXT_RE = re.compile(r'<([^>]+)>\s*;\s*rel="next"')


def fail_account_required(
    message: str,
    *,
    reason: Literal["missing", "expired", "forbidden"] = "missing",
    account_id: str | None = None,
    cause: BaseException | None = None,
) -> NoReturn:
    """抛出协议第 2 版 `account_required` 错误，触发宿主账号登录或切换引导。"""
    err = solen_plugin.AccountRequiredError(message, reason=reason, account_id=account_id)
    if cause is not None:
        raise err from cause
    raise err


def _as_dict(value: object) -> dict[str, object]:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else {}


def _as_dict_list(value: object) -> list[dict[str, object]]:
    return [dict(m) for item in solen_plugin.as_list(value) if (m := solen_plugin.as_mapping(item)) is not None]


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
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return default
    return default


def _as_bounded_size(value: object) -> int:
    raw = _as_int(value)
    return raw if 0 <= raw <= MAX_INT64 else 0


def _sanitize_ext(filename: str) -> str | None:
    if "." not in filename:
        return None
    ext = filename.rsplit(".", 1)[-1].strip().lower()
    if not ext or len(ext) > MAX_EXT_LEN or not ext.isascii() or not ext.isalnum() or ext in UNSAFE_EXTENSIONS:
        return None
    return ext


def _media_stem_title(rel_path: str, ext: str | None) -> str:
    if ext and rel_path.lower().endswith(f".{ext}") and len(rel_path) > len(ext) + 1:
        return rel_path[: -(len(ext) + 1)]
    return rel_path


def _canonical_claim_base(raw_url: str) -> str:
    host = (urllib.parse.urlsplit(raw_url).hostname or "").strip().lower().rstrip(".")
    if host == "hf-mirror.com":
        return "https://hf-mirror.com"
    return DEFAULT_HF_ENDPOINT


def _is_hf_mirror_hint(url_or_host: str) -> bool:
    trimmed = url_or_host.strip().lower()
    if not trimmed:
        return False
    if trimmed in {"hf-mirror.com", "https://hf-mirror.com", "http://hf-mirror.com"}:
        return True
    if trimmed.startswith("hf-mirror.com/"):
        return True
    host = (urllib.parse.urlsplit(trimmed).hostname or "").strip().lower().rstrip(".")
    return host == "hf-mirror.com"


def _normalize_tree_rel_path(raw_path: str) -> str | None:
    trimmed = raw_path.strip()
    if not trimmed or trimmed.startswith("/") or "\\" in trimmed or has_control_char(trimmed):
        return None
    segs = trimmed.split("/")
    if any(not s or s in {".", ".."} for s in segs):
        return None
    return "/".join(segs)


def extract_next_api_path(link_header: str, *, expected_prefix: str = "/api/") -> str | None:
    """提取 `Link: <...>; rel="next"` 中的相对 `/api/...` 路径与查询串，解码拦截 `%2e%2e` 穿越并锚定当前端点。"""
    if not link_header:
        return None
    matched = LINK_NEXT_RE.search(link_header)
    if matched is None:
        return None
    raw_url = matched.group(1).strip()
    parsed = urllib.parse.urlsplit(raw_url)
    path = parsed.path or ""
    if not path.startswith("/api/") or has_control_char(path) or "\\" in path:
        return None
    decoded_segs: list[str] = []
    for seg in path.split("/"):
        if not seg:
            continue
        unquoted = urllib.parse.unquote(seg).strip()
        if not unquoted or unquoted in {".", ".."} or "/" in unquoted or "\\" in unquoted or has_control_char(unquoted):
            return None
        decoded_segs.append(unquoted)
    normalized_check = "/" + "/".join(decoded_segs)
    if not normalized_check.startswith(expected_prefix.rstrip("/")):
        return None
    return f"{path}?{parsed.query}" if parsed.query else path


def validate_account_id_token(raw_id: str) -> str:
    """校验账号唯一标识非空、不超过 128 字节且不含斜杠或任何控制字符。"""
    trimmed = raw_id.strip()
    if (
        not trimmed
        or len(trimmed.encode("utf-8")) > MAX_ACCOUNT_FIELD_BYTES
        or "/" in trimmed
        or "\\" in trimmed
        or has_control_char(trimmed)
    ):
        solen_plugin.fail("other", "上游返回的账号标识格式不合法")
    return trimmed


@dataclass(frozen=True)
class AuthContext:
    """单次请求解析出的认证令牌、用户名及来源槽位类型。"""

    token: str
    source: Literal["account", "settings", "none"]
    username: str
    account_id: str | None


@dataclass(frozen=True)
class _ReqEnv:
    ctx: solen_plugin.Context
    auth: AuthContext
    endpoint: str
    proxy: str
    cookie_header: str = ""


@dataclass(frozen=True)
class _RevisionEntry:
    nav_id: str
    ref_name: str
    kind: Literal["branch", "tag", "commit"]
    commit_sha: str
    is_default: bool = False


@dataclass(frozen=True)
class _ExpectedFileIdentity:
    repo_type: RepoType
    owner: str
    repo: str
    pinned_sha: str
    rel_path: str


def _parse_expected_media_id(expected_id: str) -> _ExpectedFileIdentity:
    parts = expected_id.split(":", EXPECTED_ID_PARTS - 1)
    if len(parts) != EXPECTED_ID_PARTS:
        solen_plugin.fail("changed", "原任务文件标识格式不兼容，无法跨版本续传")
    raw_type, raw_repo, raw_sha, raw_path = parts
    if raw_type not in {"model", "dataset", "space"} or "/" not in raw_repo or not COMMIT_SHA40_RE.match(raw_sha):
        solen_plugin.fail("changed", "原任务仓库或提交哈希标识无效")
    norm_path = _normalize_tree_rel_path(raw_path)
    if norm_path is None:
        solen_plugin.fail("changed", "原任务相对路径不合法")
    owner, repo = raw_repo.split("/", 1)
    repo_type = cast("RepoType", raw_type)
    return _ExpectedFileIdentity(
        repo_type=repo_type,
        owner=owner,
        repo=repo,
        pinned_sha=raw_sha.lower(),
        rel_path=norm_path,
    )


@dataclass
class _LoginFlow:
    rev: int = 1


@dataclass
class _BrowseFlow:
    rev: int = 0
    entry: str = "browse_repo"
    screen: Literal["input", "my_repos", "repo"] = "input"
    from_my_repos: bool = False
    flow_endpoint: str = ""
    # 我的模型与数据集导航状态（使用 <= 16 字节紧凑短 ID）
    my_scope: MyRepoScope = "models"
    my_repo_items: list[dict[str, object]] = field(default_factory=list)
    my_repo_overflow: list[dict[str, object]] = field(default_factory=list)
    my_repo_next_path: str | None = None
    my_id_to_target: dict[str, tuple[RepoType, str, str]] = field(default_factory=dict)
    my_target_to_id: dict[tuple[RepoType, str, str], str] = field(default_factory=dict)
    # 当前浏览的目标仓库与版本状态
    repo_type: RepoType = "model"
    owner: str = ""
    repo: str = ""
    revisions: list[_RevisionEntry] = field(default_factory=list)
    rev_by_id: dict[str, _RevisionEntry] = field(default_factory=dict)
    selected_rev_id: str = ""
    pinned_sha: str = ""
    # 目录树导航与增量分页状态
    all_folder_items: list[dict[str, object]] = field(default_factory=list)
    emitted_folder_ids: list[str] = field(default_factory=list)
    folder_id_to_path: dict[str, str] = field(default_factory=dict)
    folder_path_to_id: dict[str, str] = field(default_factory=dict)
    folders_more: bool = False
    selected_folder_id: str = ALL_FOLDERS_ID
    # 文件树与量化精度筛选状态
    quant_filter: str = "all"
    keyword: str = ""
    all_files: list[HfFileRow] = field(default_factory=list)
    files_by_id: dict[str, HfFileRow] = field(default_factory=dict)
    filtered_files: list[HfFileRow] = field(default_factory=list)
    emitted_file_ids: list[str] = field(default_factory=list)
    file_progress: int = 0
    last_extend: tuple[str, int, int | None, dict[str, object]] | None = None

    @property
    def display_repo(self) -> str:
        prefix = "datasets/" if self.repo_type == "dataset" else ("spaces/" if self.repo_type == "space" else "")
        return f"{prefix}{self.owner}/{self.repo}"


class HuggingFaceService:
    """管理 Hugging Face Hub API 调用、Gated 账号凭据隔离、40 位提交锁定与全操作会话。"""

    def __init__(
        self,
        transport_factory: Callable[[], HfTransport] | None = None,
        *,
        allow_insecure_test_endpoint: bool = False,
    ) -> None:
        """初始化插件服务实例。"""
        self._transport_factory = transport_factory or StdHttpTransport
        self._allow_insecure_test_endpoint = allow_insecure_test_endpoint
        self._lock = threading.Lock()
        self._data_dir = ""
        self._cache_dir = ""
        self._settings: dict[str, object] = {}
        self._session_role = "worker"
        self._hello_account_id: str | None = None
        self._login_flows: dict[str, _LoginFlow] = {}
        self._browse_flows: dict[str, _BrowseFlow] = {}

    def on_hello(self, ctx: solen_plugin.Context) -> str | None:
        """握手自检并记录会话槽环境。"""
        with self._lock:
            self._data_dir = ctx.data_dir
            self._cache_dir = ctx.cache_dir
            self._settings = dict(ctx.settings)
            self._session_role = ctx.session_role
            self._hello_account_id = ctx.account_id
        return None

    def on_shutdown(self) -> None:
        """关停时清理内存会话字典。"""
        with self._lock:
            self._login_flows.clear()
            self._browse_flows.clear()

    def _auth_file(self, ctx: solen_plugin.Context) -> Path:
        base = ctx.data_dir or self._data_dir
        return Path(base) / "auth.json"

    def _save_account_token(
        self,
        ctx: solen_plugin.Context,
        account_id: str,
        username: str,
        token: str,
    ) -> None:
        auth_path = self._auth_file(ctx)
        auth_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = auth_path.with_name(f".auth.json.tmp-{os.getpid()}-{threading.get_ident()}")
        payload = json.dumps({"id": account_id, "name": username, "token": token}, ensure_ascii=True)
        try:
            fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as wf:
                wf.write(payload + "\n")
                wf.flush()
                os.fsync(wf.fileno())
            tmp_path.replace(auth_path)
        except OSError as err:
            with contextlib.suppress(OSError):
                tmp_path.unlink()
            solen_plugin.fail("disk", f"保存 Hugging Face 账号凭据失败：{err}", cause=err)

    def _resolve_auth(self, ctx: solen_plugin.Context) -> AuthContext:
        with self._lock:
            role = ctx.session_role or self._session_role
            bound_hello_acc = self._hello_account_id
            settings = dict(ctx.settings or self._settings)

        if role == "account" and bound_hello_acc and ctx.account_id and ctx.account_id != bound_hello_acc:
            fail_account_required(
                "请求账号与当前会话槽不匹配",
                reason="forbidden",
                account_id=ctx.account_id,
            )

        target_acc = ctx.account_id or (bound_hello_acc if role == "account" else None)
        if target_acc:
            auth_path = self._auth_file(ctx)
            if not auth_path.is_file():
                fail_account_required(
                    "当前 Hugging Face 账号登录状态已失效，请重新登录",
                    reason="expired",
                    account_id=target_acc,
                )
            try:
                stored = _as_dict(json.loads(auth_path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError) as err:
                fail_account_required(
                    "无法读取本地 Hugging Face 账号凭据，请重新登录",
                    reason="expired",
                    account_id=target_acc,
                    cause=err,
                )
            tok = _as_str(stored.get("token")).strip()
            stored_id = _as_str(stored.get("id")).strip()
            stored_name = _as_str(stored.get("name")).strip()
            if not tok or (stored_id and stored_id != target_acc):
                fail_account_required(
                    "当前 Hugging Face 账号凭据不完整或已失效，请重新登录",
                    reason="expired",
                    account_id=target_acc,
                )
            return AuthContext(token=tok, source="account", username=stored_name, account_id=target_acc)

        setting_token = _as_str(settings.get("token")).strip()
        if setting_token:
            return AuthContext(token=setting_token, source="settings", username="", account_id=None)
        return AuthContext(token="", source="none", username="", account_id=None)

    def _effective_endpoint(self, ctx: solen_plugin.Context, *, url_hint: str = "") -> str:
        settings = ctx.settings or self._settings
        raw_ep = _as_str(settings.get("endpoint")).strip()
        if self._allow_insecure_test_endpoint and raw_ep.startswith("http://127.0.0.1:"):
            return raw_ep.rstrip("/")
        configured = validate_hf_endpoint(raw_ep)
        if configured == DEFAULT_HF_ENDPOINT and _is_hf_mirror_hint(url_hint):
            return "https://hf-mirror.com"
        return configured

    def _effective_proxy(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> str:
        raw = req.get("proxy")
        if isinstance(raw, str):
            return raw
        return ctx.proxy

    @staticmethod
    def _build_cookie_header(raw_cookies: object, endpoint: str) -> str:
        host = (urllib.parse.urlsplit(endpoint).hostname or "").lower()
        if not host:
            return ""
        pairs: list[str] = []
        for item in _as_dict_list(raw_cookies):
            domain = _as_str(item.get("domain")).strip().lstrip(".").lower()
            name = _as_str(item.get("name")).strip()
            value = _as_str(item.get("value"))
            if not name or not domain or has_control_char(name) or has_control_char(value):
                continue
            if host == domain or host.endswith(f".{domain}"):
                pairs.append(f"{name}={value}")
        return "; ".join(pairs)

    def _make_env(
        self,
        ctx: solen_plugin.Context,
        req: Mapping[str, object],
        *,
        url_hint: str = "",
    ) -> _ReqEnv:
        endpoint = self._effective_endpoint(ctx, url_hint=url_hint)
        return _ReqEnv(
            ctx=ctx,
            auth=self._resolve_auth(ctx),
            endpoint=endpoint,
            proxy=self._effective_proxy(ctx, req),
            cookie_header=self._build_cookie_header(req.get("cookies"), endpoint),
        )

    @staticmethod
    def _api_headers(token: str, *, json_body: bool = False, cookie_header: str = "") -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if json_body:
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        elif cookie_header:
            headers["Cookie"] = cookie_header
        return headers

    def _api_json(
        self,
        api_path: str,
        env: _ReqEnv,
        *,
        method: str = "GET",
        json_payload: object | None = None,
    ) -> tuple[object, HttpResponse]:
        if not api_path.startswith("/"):
            solen_plugin.fail("other", f"内部 API 路径不合法：{api_path}")
        body = json.dumps(json_payload, ensure_ascii=True).encode("utf-8") if json_payload is not None else None
        transport = self._transport_factory()
        secrets = tuple(s for s in (env.auth.token, env.cookie_header) if s)
        resp = transport.request(
            HttpRequest(
                url=f"{env.endpoint}{api_path}",
                method=method,
                headers=self._api_headers(
                    env.auth.token,
                    json_body=body is not None,
                    cookie_header=env.cookie_header,
                ),
                body=body,
                proxy=env.proxy,
                secrets=secrets,
            ),
            ctx=env.ctx,
        )
        if resp.status == HTTP_OK:
            return resp.json_obj(), resp
        self._raise_for_hf_status(resp, env.auth)
        raise AssertionError

    def _raise_for_hf_status(self, resp: HttpResponse, auth: AuthContext) -> NoReturn:
        secrets = (auth.token,) if auth.token else ()
        msg = _extract_hf_error_message(resp, secrets)
        err_code = redact_secrets(resp.header("x-error-code").strip(), secrets).lower()
        is_gated = _looks_like_gated_restriction(err_code, msg)

        if resp.status == HTTP_TOO_MANY_REQUESTS:
            hint = "" if auth.token else "（可在插件登录 Hugging Face 账号或在设置中填写 Access Token 提升限额）"
            solen_plugin.fail("rate_limited", f"Hugging Face 请求过于频繁（HTTP 429）{hint}：{msg}")

        if resp.status == HTTP_UNAUTHORIZED:
            self._raise_unauthorized(auth, msg, is_gated=is_gated)

        if resp.status == HTTP_FORBIDDEN:
            self._raise_forbidden(auth, msg, is_gated=is_gated)

        if resp.status in {HTTP_NOT_FOUND, HTTP_GONE}:
            solen_plugin.fail("unavailable", f"未找到指定的 Hugging Face 仓库、分支或文件（HTTP {resp.status}）")
        if resp.status >= HTTP_SERVER_ERROR:
            solen_plugin.fail("network", f"Hugging Face 服务暂时不可用（HTTP {resp.status}）")
        solen_plugin.fail("other", f"Hugging Face 请求失败（HTTP {resp.status}）：{msg}")

    @staticmethod
    def _raise_unauthorized(auth: AuthContext, msg: str, *, is_gated: bool) -> NoReturn:
        if auth.source == "account":
            fail_account_required(
                "Hugging Face 账号访问令牌已失效或被吊销，请重新登录",
                reason="expired",
                account_id=auth.account_id,
            )
        if auth.source == "settings":
            solen_plugin.fail("other", "插件设置中的 Hugging Face Access Token 无效或已过期，请更新或清空该设置项")
        if is_gated:
            fail_account_required(
                f"该模型或数据集为受限（Gated）仓库，请登录已获授权的 Hugging Face 账号（{msg}）",
                reason="missing",
            )
        fail_account_required(f"访问此 Hugging Face 私有或受限仓库需要登录账号（{msg}）", reason="missing")

    @staticmethod
    def _raise_forbidden(auth: AuthContext, msg: str, *, is_gated: bool) -> NoReturn:
        if auth.source == "account":
            if is_gated:
                detail = (
                    "当前 Hugging Face 账号尚未获得该受限（Gated）仓库授权，"
                    f"请先在仓库主页同意许可协议并确认令牌具备读取权限（{msg}）"
                )
                fail_account_required(
                    detail,
                    reason="forbidden",
                    account_id=auth.account_id,
                )
            fail_account_required(
                f"当前 Hugging Face 账号无权访问目标仓库或文件（{msg}）",
                reason="forbidden",
                account_id=auth.account_id,
            )
        if is_gated:
            fail_account_required(
                f"访问此受限（Gated）仓库需要登录已同意许可协议的 Hugging Face 账号（{msg}）",
                reason="missing",
            )
        fail_account_required(
            f"访问此受限仓库需要登录有权限的 Hugging Face 账号（{msg}）",
            reason="missing",
        )

    # --- login & logout ---

    def handle_login(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """处理 Hugging Face User Access Token 交互式登录校验。"""
        flow_id = _as_str(req.get("flow")).strip()
        event = _as_str(req.get("event")).strip()
        if not flow_id:
            solen_plugin.fail("other", "login 请求缺少 flow")
        if event == "cancel":
            with self._lock:
                self._login_flows.pop(flow_id, None)
            return {"cancelled": True}
        if event == "open":
            with self._lock:
                self._login_flows[flow_id] = _LoginFlow(rev=1)
            return render_hf_login_view(1)
        if event == "submit":
            return self._login_submit(ctx, req, flow_id)
        return solen_plugin.fail("other", f"不支持的 login 事件：{event}")

    def _login_submit(
        self,
        ctx: solen_plugin.Context,
        req: Mapping[str, object],
        flow_id: str,
    ) -> dict[str, object]:
        with self._lock:
            flow = self._login_flows.get(flow_id)
        if flow is None:
            solen_plugin.fail("other", "登录会话不存在或已结束")
        rev = req.get("rev")
        if not isinstance(rev, int) or isinstance(rev, bool) or rev != flow.rev:
            solen_plugin.fail("other", "登录步骤版本已过期，请重新打开登录")
        action = _as_str(req.get("action")).strip()
        if action != "auth_token":
            solen_plugin.fail("other", f"未知的登录操作：{action}")

        values = _as_dict(req.get("values"))
        token = _as_str(values.get("token")).strip()
        if not token or has_control_char(token) or any(ch.isspace() for ch in token):
            flow.rev += 1
            return render_hf_login_view(
                flow.rev,
                error_msg=i18n(
                    "令牌格式无效，请粘贴不含空白字符的 Hugging Face Access Token（通常以 hf_ 开头）。",
                    "權杖格式無效，請貼上不含空白字元的 Hugging Face Access Token（通常以 hf_ 開頭）。",
                    "Invalid token format. Paste a Hugging Face Access Token without whitespace (typically hf_...).",
                ),
            )

        endpoint = self._effective_endpoint(ctx)
        proxy = self._effective_proxy(ctx, req)
        try:
            account = self._verify_and_persist_token(ctx, token, endpoint, proxy)
        except solen_plugin.AccountRequiredError:
            flow.rev += 1
            return render_hf_login_view(
                flow.rev,
                error_msg=i18n(
                    "Hugging Face 拒绝了此访问令牌，请确认令牌未过期且未被吊销。",
                    "Hugging Face 拒絕了此存取權杖，請確認權杖未過期且未被撤銷。",
                    "Hugging Face rejected this token. Verify that it is active and has not been revoked.",
                ),
            )
        with self._lock:
            self._login_flows.pop(flow_id, None)
        return {"account": account}

    def _verify_and_persist_token(
        self,
        ctx: solen_plugin.Context,
        token: str,
        endpoint: str,
        proxy: str,
    ) -> dict[str, object]:
        transport = self._transport_factory()
        resp = transport.request(
            HttpRequest(
                url=f"{endpoint}/api/whoami-v2",
                headers=self._api_headers(token),
                proxy=proxy,
                secrets=(token,),
            ),
            ctx=ctx,
        )
        if resp.status in {HTTP_UNAUTHORIZED, HTTP_FORBIDDEN}:
            fail_account_required("令牌无效或已过期", reason="expired")
        if resp.status != HTTP_OK:
            msg = _extract_hf_error_message(resp, (token,))
            kind = "network" if resp.status >= HTTP_SERVER_ERROR else "other"
            solen_plugin.fail(kind, f"校验 Hugging Face 账号身份失败：{msg}")

        user = _as_dict(resp.json_obj())
        username = _as_str(user.get("name")).strip()
        if not username:
            solen_plugin.fail("other", "Hugging Face 未返回有效的用户名")
        raw_id = _as_str(user.get("id")).strip() or username
        account_id = validate_account_id_token(raw_id)
        self._save_account_token(ctx, account_id, username, token)

        fullname = _as_str(user.get("fullname")).strip() or username
        role = _as_str(_as_dict(_as_dict(user.get("auth")).get("accessToken")).get("role")).strip()
        orgs = [
            _as_str(o.get("name")).strip() for o in _as_dict_list(user.get("orgs")) if _as_str(o.get("name")).strip()
        ]
        account: dict[str, object] = {
            "id": account_id,
            "name": single_line(fullname, MAX_ACCOUNT_FIELD_BYTES),
            "handle": single_line(f"@{username}", MAX_ACCOUNT_FIELD_BYTES),
        }
        detail_map = _build_account_detail_i18n(role, len(orgs))
        if detail_map is not None:
            account["detail"] = single_line(detail_map["zh-Hans"], MAX_ACCOUNT_FIELD_BYTES)
            account["detail_i18n"] = {k: single_line(v, MAX_ACCOUNT_FIELD_BYTES) for k, v in detail_map.items()}
        return account

    def handle_logout(self, ctx: solen_plugin.Context, _req: Mapping[str, object]) -> dict[str, object]:
        """清理当前账号槽的本地令牌文件。"""
        auth_path = self._auth_file(ctx)
        with contextlib.suppress(OSError):
            if auth_path.exists() or auth_path.is_symlink():
                auth_path.unlink()
        return {}

    # --- browse (ui.version = 2) ---

    def handle_browse(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """处理 `ui.version = 2` 模型/数据集文件树浏览、版本锁定、量化筛选与多选导入。"""
        flow_id = _as_str(req.get("flow")).strip()
        event = _as_str(req.get("event")).strip()
        if not flow_id:
            solen_plugin.fail("other", "browse 请求缺少 flow")
        if event == "cancel":
            with self._lock:
                self._browse_flows.pop(flow_id, None)
            return {"cancelled": True}

        env = self._make_env(ctx, req)
        if event == "open":
            entry = _as_str(req.get("entry")).strip() or "browse_repo"
            return self._browse_open(env, flow_id, entry)

        flow = self._get_browse_flow(flow_id, req.get("rev"))
        if flow.flow_endpoint:
            env = replace(env, endpoint=self._effective_endpoint(ctx, url_hint=flow.flow_endpoint))
        if event == "extend":
            return self._browse_extend(env, flow, req)
        if event == "submit":
            result = self._browse_submit(env, flow, req)
            if "entries" in result:
                with self._lock:
                    self._browse_flows.pop(flow_id, None)
            return result
        return solen_plugin.fail("other", f"不支持的 browse 事件：{event}")

    def _get_browse_flow(self, flow_id: str, rev: object) -> _BrowseFlow:
        with self._lock:
            flow = self._browse_flows.get(flow_id)
        if flow is None:
            solen_plugin.fail("other", "浏览会话不存在或已关闭")
        if not isinstance(rev, int) or isinstance(rev, bool) or rev != flow.rev:
            solen_plugin.fail("other", "浏览视图版本已过期，请刷新重试")
        return flow

    def _browse_open(self, env: _ReqEnv, flow_id: str, entry: str) -> dict[str, object]:
        flow = _BrowseFlow(rev=0, entry=entry)
        if entry == "my_repos":
            if env.auth.source != "account":
                fail_account_required("查看个人模型与数据集列表需要先登录 Hugging Face 账号", reason="missing")
            flow.from_my_repos = True
            view = self._open_my_repos_screen(env, flow, scope="models")
        elif entry == "browse_repo":
            flow.rev = 1
            flow.screen = "input"
            view = render_repo_input_view(1, repo_value="", repo_type="model")
        else:
            solen_plugin.fail("other", f"未知的浏览入口：{entry}")

        with self._lock:
            self._browse_flows[flow_id] = flow
        return view

    def _ensure_my_username(self, env: _ReqEnv) -> str:
        if env.auth.username:
            return env.auth.username
        raw, _ = self._api_json("/api/whoami-v2", env)
        name = _as_str(_as_dict(raw).get("name")).strip()
        if not name:
            solen_plugin.fail("other", "无法获取当前登录的 Hugging Face 用户名")
        return name

    def _open_my_repos_screen(self, env: _ReqEnv, flow: _BrowseFlow, *, scope: MyRepoScope) -> dict[str, object]:
        username = self._ensure_my_username(env)
        api_kind = "models" if scope == "models" else "datasets"
        repo_type: RepoType = "model" if scope == "models" else "dataset"
        init_path = f"/api/{api_kind}?author={quote_seg(username)}&limit={MY_REPOS_PER_PAGE}"
        page_items, next_path = self._fetch_my_repos_page(env, flow, init_path, repo_type=repo_type, seen_ids=set())
        initial_slice = page_items[:MAX_LIST_ITEMS]
        overflow = page_items[MAX_LIST_ITEMS:]
        flow.screen = "my_repos"
        flow.my_scope = scope
        flow.my_repo_items = initial_slice
        flow.my_repo_overflow = overflow
        flow.my_repo_next_path = next_path
        flow.last_extend = None
        flow.rev += 1
        has_more = bool(overflow) or next_path is not None
        return render_my_repos_view(flow.rev, initial_slice, scope=scope, has_more=has_more)

    def _fetch_my_repos_page(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        api_path: str,
        *,
        repo_type: RepoType,
        seen_ids: set[str],
    ) -> tuple[list[dict[str, object]], str | None]:
        raw, resp = self._api_json(api_path, env)
        rows = _as_dict_list(raw)
        items: list[dict[str, object]] = []
        expected_prefix = "/api/models" if repo_type == "model" else "/api/datasets"
        for obj in rows:
            repo_id = _as_str(obj.get("id") or obj.get("modelId")).strip()
            if repo_id.count("/") != 1:
                continue
            raw_owner, raw_repo = repo_id.split("/", 1)
            try:
                owner, repo = validate_repo_pair(raw_owner, raw_repo, repo_type=repo_type)
            except solen_plugin.PluginError:
                continue
            target = (repo_type, owner, repo)
            short_id = flow.my_target_to_id.get(target)
            if short_id is None:
                short_id = f"m{len(flow.my_target_to_id) + 1}"
                flow.my_target_to_id[target] = short_id
                flow.my_id_to_target[short_id] = target
            if short_id in seen_ids:
                continue
            seen_ids.add(short_id)

            badges = _build_my_repo_badges(obj)
            ui_item: dict[str, object] = {"id": short_id, "title": single_line(f"{owner}/{repo}", MAX_LABEL_BYTES)}
            if badges:
                ui_item["detail"] = single_line(" · ".join(badges), MAX_LABEL_BYTES)
            items.append(ui_item)

        return items, extract_next_api_path(resp.header("link"), expected_prefix=expected_prefix)

    def _browse_submit(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        req: Mapping[str, object],
    ) -> dict[str, object]:
        action = _as_str(req.get("action")).strip()
        values = _as_dict(req.get("values"))

        if action in {"switch_my_scope", "refresh_my_repos", "pick_my_repo", "back_my_repos"}:
            return self._submit_my_repos_action(env, flow, action, values)
        if action == "change_repo":
            flow.screen = "input"
            flow.last_extend = None
            flow.rev += 1
            cur_id = f"{flow.owner}/{flow.repo}" if (flow.owner and flow.repo) else ""
            return render_repo_input_view(
                flow.rev,
                repo_value=cur_id,
                repo_type=flow.repo_type,
                from_my_repos=flow.from_my_repos,
            )
        if action == "open_repo":
            return self._submit_open_repo(env, flow, values)
        return self._submit_repo_view_action(env, flow, action, values)

    def _submit_repo_view_action(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        action: str,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        if action == "refresh_repo":
            coord = HfRepoCoord(repo_type=flow.repo_type, owner=flow.owner, repo=flow.repo)
            return self._load_repo_into_flow(env, flow, coord)
        if action == "select_revision":
            return self._submit_select_revision(env, flow, _as_str(values.get("revision")).strip())
        if action == "select_folder":
            return self._submit_select_folder(env, flow, _as_str(values.get("folder")).strip())
        if action == "apply_filter":
            return self._submit_apply_filter(env, flow, values)
        if action == "import_files":
            return self._submit_import_files(flow, _as_list(values.get("files")))
        return solen_plugin.fail("other", f"未知的浏览操作：{action}")

    def _submit_my_repos_action(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        action: str,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        if action in {"back_my_repos", "refresh_my_repos"}:
            return self._open_my_repos_screen(env, flow, scope=flow.my_scope)
        if action == "switch_my_scope":
            chosen = _as_str(values.get("my_scope")).strip()
            if chosen == "manual":
                flow.screen = "input"
                flow.last_extend = None
                flow.rev += 1
                return render_repo_input_view(flow.rev, repo_value="", repo_type="model", from_my_repos=True)
            if chosen in {"models", "datasets"}:
                return self._open_my_repos_screen(env, flow, scope=cast("MyRepoScope", chosen))
            solen_plugin.fail("other", f"未知的仓库分类：{chosen}")

        picked_id = _as_str(values.get("my_repo")).strip()
        emitted_ids = {_as_str(it.get("id")) for it in flow.my_repo_items}
        target = flow.my_id_to_target.get(picked_id)
        if not picked_id or picked_id not in emitted_ids or target is None:
            solen_plugin.fail("other", "所选仓库不在当前列表中，请刷新重试")
        r_type, owner, repo = target
        return self._load_repo_into_flow(env, flow, HfRepoCoord(repo_type=r_type, owner=owner, repo=repo))

    def _submit_open_repo(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        raw_repo = _as_str(values.get("repo")).strip()
        raw_type = _as_str(values.get("repo_type")).strip() or "model"
        selected_type: RepoType = cast("RepoType", raw_type) if raw_type in {"model", "dataset", "space"} else "model"
        try:
            parsed_inp = parse_hf_repo_input(raw_repo, extra_endpoint=env.endpoint)
        except solen_plugin.PluginError as err:
            flow.rev += 1
            return render_repo_input_view(
                flow.rev,
                repo_value=raw_repo,
                repo_type=selected_type,
                from_my_repos=flow.from_my_repos,
                error_msg=i18n(err.detail, err.detail, err.detail),
            )

        effective_type = (
            parsed_inp.repo_type
            if (raw_repo.startswith(("http://", "https://", "datasets/", "spaces/")) or parsed_inp.repo_type != "model")
            else selected_type
        )
        resolved_ep = self._effective_endpoint(env.ctx, url_hint=parsed_inp.source_host)
        flow.flow_endpoint = resolved_ep
        active_env = replace(env, endpoint=resolved_ep)
        coord = HfRepoCoord(repo_type=effective_type, owner=parsed_inp.owner, repo=parsed_inp.repo)
        try:
            return self._load_repo_into_flow(
                active_env,
                flow,
                coord,
                raw_tail=parsed_inp.raw_tail,
                tail_is_file=parsed_inp.tail_is_file,
            )
        except solen_plugin.AccountRequiredError:
            raise
        except solen_plugin.PluginError as err:
            flow.rev += 1
            return render_repo_input_view(
                flow.rev,
                repo_value=raw_repo,
                repo_type=effective_type,
                from_my_repos=flow.from_my_repos,
                error_msg=i18n(err.detail, err.detail, err.detail),
            )

    def _load_repo_into_flow(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        coord: HfRepoCoord,
        *,
        raw_tail: tuple[str, ...] = (),
        tail_is_file: bool = False,
    ) -> dict[str, object]:
        revisions, selected_entry, folder_hint = self._load_repo_revisions(
            env,
            coord,
            raw_tail=raw_tail,
            tail_is_file=tail_is_file,
        )
        flow.screen = "repo"
        flow.repo_type = coord.repo_type
        flow.owner = coord.owner
        flow.repo = coord.repo
        flow.revisions = revisions
        flow.rev_by_id = {entry.nav_id: entry for entry in revisions}
        flow.selected_rev_id = selected_entry.nav_id
        flow.pinned_sha = selected_entry.commit_sha
        return self._load_revision_tree_and_render(env, flow, selected_entry.commit_sha, folder_hint=folder_hint)

    def _fetch_branches_and_tags(
        self,
        env: _ReqEnv,
        coord: HfRepoCoord,
    ) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
        q_owner, q_repo = quote_seg(coord.owner), quote_seg(coord.repo)
        branches: list[tuple[str, str]] = []
        tags: list[tuple[str, str]] = []
        with contextlib.suppress(solen_plugin.PluginError):
            refs_raw, _ = self._api_json(f"/api/{coord.api_type_plural}/{q_owner}/{q_repo}/refs", env)
            refs_obj = _as_dict(refs_raw)
            for group in ("branches", "converts"):
                for br in _as_dict_list(refs_obj.get(group)):
                    b_name = _as_str(br.get("name")).strip().strip("/")
                    b_sha = _as_str(br.get("targetCommit")).strip().lower()
                    if b_name and COMMIT_SHA40_RE.match(b_sha):
                        branches.append((b_name, b_sha))
            for tg in _as_dict_list(refs_obj.get("tags")):
                t_name = _as_str(tg.get("name")).strip().strip("/")
                t_sha = _as_str(tg.get("targetCommit")).strip().lower()
                if t_name and COMMIT_SHA40_RE.match(t_sha):
                    tags.append((t_name, t_sha))
        return branches, tags

    def _load_repo_revisions(
        self,
        env: _ReqEnv,
        coord: HfRepoCoord,
        *,
        raw_tail: tuple[str, ...],
        tail_is_file: bool,
    ) -> tuple[list[_RevisionEntry], _RevisionEntry, str]:
        q_owner, q_repo = quote_seg(coord.owner), quote_seg(coord.repo)
        meta_raw, _ = self._api_json(f"/api/{coord.api_type_plural}/{q_owner}/{q_repo}", env)
        head_sha = _as_str(_as_dict(meta_raw).get("sha")).strip().lower()
        branches, tags = self._fetch_branches_and_tags(env, coord)

        entries = _assemble_revision_entries(branches, tags, head_sha)
        if not entries:
            if not COMMIT_SHA40_RE.match(head_sha):
                head_sha = self._pin_revision_sha(env, coord, "main")
            entries.append(
                _RevisionEntry(nav_id="v1", ref_name="main", kind="branch", commit_sha=head_sha, is_default=True)
            )

        rev_hint, folder_hint = _split_browse_tail_against_entries(raw_tail, entries, tail_is_file=tail_is_file)
        chosen = self._match_or_fetch_revision_hint(env, coord, entries, rev_hint)
        return entries[:MAX_LIST_ITEMS], chosen, folder_hint

    def _match_or_fetch_revision_hint(
        self,
        env: _ReqEnv,
        coord: HfRepoCoord,
        entries: list[_RevisionEntry],
        revision_hint: str,
    ) -> _RevisionEntry:
        hint = revision_hint.strip()
        if not hint:
            return entries[0]
        for idx, existing in enumerate(entries):
            if existing.ref_name == hint or existing.commit_sha == hint.lower():
                if idx >= MAX_LIST_ITEMS:
                    entries.pop(idx)
                    entries.insert(1 if entries else 0, existing)
                return existing
        pinned = self._pin_revision_sha(env, coord, hint)
        kind: Literal["branch", "tag", "commit"] = "commit" if COMMIT_SHA40_RE.match(hint) else "branch"
        custom = _RevisionEntry(nav_id=f"v{len(entries) + 1}", ref_name=hint, kind=kind, commit_sha=pinned)
        entries.insert(0, custom)
        return custom

    def _load_revision_tree_and_render(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        pinned_sha: str,
        *,
        folder_hint: str = "",
    ) -> dict[str, object]:
        coord = HfRepoCoord(repo_type=flow.repo_type, owner=flow.owner, repo=flow.repo)
        raw_nodes = self._fetch_repo_tree_files(env, coord, pinned_sha)
        file_rows: list[HfFileRow] = []
        files_by_id: dict[str, HfFileRow] = {}
        folder_counts: dict[str, int] = {}
        root_count = 0

        for idx, (rel_path, size, lfs_sha) in enumerate(raw_nodes, start=1):
            item_id = f"f{idx}"
            row = HfFileRow(
                item_id=item_id,
                repo_type=flow.repo_type,
                owner=flow.owner,
                repo=flow.repo,
                pinned_sha=pinned_sha,
                rel_path=rel_path,
                size=size,
                lfs_sha256=lfs_sha,
            )
            file_rows.append(row)
            files_by_id[item_id] = row
            if "/" not in rel_path:
                root_count += 1
            else:
                parts = rel_path.split("/")[:-1]
                for depth in range(1, len(parts) + 1):
                    prefix = "/".join(parts[:depth])
                    folder_counts[prefix] = folder_counts.get(prefix, 0) + 1

        flow.pinned_sha = pinned_sha
        flow.all_files = file_rows
        flow.files_by_id = files_by_id
        self._populate_folder_nav(flow, len(file_rows), root_count, folder_counts, folder_hint=folder_hint)
        return self._rebuild_and_render_files(env, flow, reuse_folders=False)

    @staticmethod
    def _populate_folder_nav(
        flow: _BrowseFlow,
        total_count: int,
        root_count: int,
        folder_counts: Mapping[str, int],
        *,
        folder_hint: str,
    ) -> None:
        all_t = i18n("全部文件（含子目录）", "全部檔案（含子目錄）", "All files (recursive)")
        all_d = i18n(f"共 {total_count} 个文件", f"共 {total_count} 個檔案", f"{total_count} files")
        root_t = i18n("根目录 (/)", "根目錄 (/)", "Root (/)")
        root_d = i18n(f"{root_count} 个顶层文件", f"{root_count} 個頂層檔案", f"{root_count} root files")

        folder_items: list[dict[str, object]] = [
            {
                "id": ALL_FOLDERS_ID,
                "title": all_t["zh-Hans"],
                "title_i18n": all_t,
                "detail": all_d["zh-Hans"],
                "detail_i18n": all_d,
            },
            {
                "id": ROOT_FOLDER_ID,
                "title": root_t["zh-Hans"],
                "title_i18n": root_t,
                "detail": root_d["zh-Hans"],
                "detail_i18n": root_d,
            },
        ]
        id_to_path: dict[str, str] = {}
        path_to_id: dict[str, str] = {}
        for idx, folder_path in enumerate(sorted(folder_counts), start=1):
            fid = f"d{idx}"
            cnt = folder_counts[folder_path]
            det = i18n(f"{cnt} 个文件", f"{cnt} 個檔案", f"{cnt} files")
            id_to_path[fid] = folder_path
            path_to_id[folder_path] = fid
            folder_items.append(
                {
                    "id": fid,
                    "title": single_line(folder_path, MAX_LABEL_BYTES),
                    "detail": det["zh-Hans"],
                    "detail_i18n": det,
                }
            )

        selected_folder = ALL_FOLDERS_ID
        if folder_hint and folder_hint in path_to_id:
            hint_id = path_to_id[folder_hint]
            selected_folder = hint_id
            for pos, item in enumerate(folder_items):
                if item.get("id") == hint_id and pos >= MAX_LIST_ITEMS:
                    picked_item = folder_items.pop(pos)
                    folder_items.insert(PAIR_LEN, picked_item)
                    break

        first_batch = folder_items[:MAX_LIST_ITEMS]
        flow.all_folder_items = folder_items
        flow.emitted_folder_ids = [_as_str(it.get("id")) for it in first_batch]
        flow.folder_id_to_path = id_to_path
        flow.folder_path_to_id = path_to_id
        flow.folders_more = len(folder_items) > len(first_batch)
        flow.selected_folder_id = selected_folder

    def _submit_select_revision(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        selected_rev_id: str,
    ) -> dict[str, object]:
        entry = flow.rev_by_id.get(selected_rev_id)
        if flow.screen != "repo" or entry is None:
            solen_plugin.fail("other", "所选版本不在当前仓库版本列表中")
        flow.selected_rev_id = entry.nav_id
        prev_folder_path = flow.folder_id_to_path.get(flow.selected_folder_id, "")
        return self._load_revision_tree_and_render(env, flow, entry.commit_sha, folder_hint=prev_folder_path)

    def _submit_select_folder(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        selected_folder_id: str,
    ) -> dict[str, object]:
        if flow.screen != "repo" or selected_folder_id not in flow.emitted_folder_ids:
            solen_plugin.fail("other", "所选目录不在当前目录导航列表中")
        flow.selected_folder_id = selected_folder_id
        return self._rebuild_and_render_files(env, flow, reuse_folders=True)

    def _submit_apply_filter(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        if flow.screen != "repo":
            solen_plugin.fail("other", "当前未打开仓库浏览视图")
        quant_val = _as_str(values.get("quant")).strip() or "all"
        if quant_val not in VALID_QUANT_FILTERS:
            solen_plugin.fail("other", f"不支持的量化精度或格式筛选值：{quant_val}")
        flow.quant_filter = quant_val
        flow.keyword = _as_str(values.get("keyword")).strip()
        return self._rebuild_and_render_files(env, flow, reuse_folders=True)

    def _rebuild_and_render_files(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        *,
        reuse_folders: bool,
    ) -> dict[str, object]:
        folder_prefix = flow.folder_id_to_path.get(flow.selected_folder_id, "")
        candidates = self._collect_matching_files(flow, folder_prefix)
        flow.filtered_files = candidates
        flow.emitted_file_ids = []
        flow.file_progress = 0
        flow.last_extend = None
        flow.rev += 1

        rev_items = [self._revision_to_ui_item(r) for r in flow.revisions[:MAX_LIST_ITEMS]]
        folder_slice = [] if reuse_folders else flow.all_folder_items[: len(flow.emitted_folder_ids)]

        notice: Mapping[str, str] | None = None
        if not flow.all_files:
            notice = i18n(
                "该仓库当前提交下没有任何文件。",
                "該儲存庫目前提交下沒有任何檔案。",
                "This repository revision does not contain any files.",
            )
        elif not candidates:
            notice = i18n(
                "当前目录与量化筛选条件下没有匹配文件，可切换为「全部文件」或选择「全部文件（含子目录）」。",
                "目前目錄與量化篩選條件下沒有符合檔案，可切換為「全部檔案」或選擇「全部檔案（含子目錄）」。",
                "No files match the current folder and quantization filter. Try 'All files' or recursive view.",
            )

        emitted: list[str] = []
        view = render_repo_files_view(
            RepoFilesViewSpec(
                req_id=env.ctx.req_id,
                rev=flow.rev,
                display_repo=flow.display_repo,
                pinned_sha=flow.pinned_sha,
                from_my_repos=flow.from_my_repos,
                revision_items=rev_items,
                selected_revision=flow.selected_rev_id,
                folder_items=folder_slice,
                selected_folder=flow.selected_folder_id,
                folders_more=flow.folders_more,
                reuse_folders=reuse_folders,
                quant_filter=flow.quant_filter,
                keyword=flow.keyword,
                active_folder_prefix=folder_prefix,
                candidate_rows=candidates,
                notice=notice,
                emitted_ids=emitted,
            )
        )
        flow.emitted_file_ids = emitted
        return view

    @staticmethod
    def _revision_to_ui_item(entry: _RevisionEntry) -> dict[str, object]:
        short_sha = entry.commit_sha[:SHORT_SHA_LEN]
        badges: list[str] = []
        if entry.is_default:
            badges.append("default")
        elif entry.kind == "tag":
            badges.append("tag")
        badges.append(short_sha)
        return {
            "id": entry.nav_id,
            "title": single_line(entry.ref_name, MAX_LABEL_BYTES),
            "detail": single_line(" · ".join(badges), MAX_LABEL_BYTES),
        }

    @staticmethod
    def _collect_matching_files(flow: _BrowseFlow, folder_prefix: str) -> list[HfFileRow]:
        flt = HfFileFilter(quant_filter=flow.quant_filter, keyword=flow.keyword)
        out: list[HfFileRow] = []
        for row in flow.all_files:
            if flow.selected_folder_id == ROOT_FOLDER_ID and "/" in row.rel_path:
                continue
            if folder_prefix and not row.rel_path.startswith(f"{folder_prefix}/"):
                continue
            if matches_hf_filter(row.rel_path, flt):
                out.append(row)
        return out

    def _browse_extend(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        req: Mapping[str, object],
    ) -> dict[str, object]:
        key = _as_str(req.get("key")).strip()
        offset = req.get("offset")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            solen_plugin.fail("other", "列表加载偏移无效")
        progress = req.get("progress")
        if key == "files":
            if not isinstance(progress, int) or isinstance(progress, bool) or progress < 0:
                solen_plugin.fail("other", "文件列表加载进度无效")
        elif progress is not None:
            solen_plugin.fail("other", "导航栏分页不应携带 progress 参数")

        if flow.last_extend is not None and flow.last_extend[:3] == (key, offset, progress):
            return flow.last_extend[3]

        if key == "my_repo":
            batch = self._extend_my_repos_nav(env, flow, offset)
        elif key == "folder":
            batch = self._extend_folder_nav(flow, offset)
        elif key == "files":
            batch = self._extend_files_multi_list(flow, offset, cast("int", progress))
        else:
            solen_plugin.fail("other", f"不支持增量加载的列表键：{key}")

        flow.last_extend = (key, offset, progress, batch)
        return batch

    def _extend_my_repos_nav(self, env: _ReqEnv, flow: _BrowseFlow, offset: int) -> dict[str, object]:
        has_pending = bool(flow.my_repo_overflow) or flow.my_repo_next_path is not None
        if flow.screen != "my_repos" or not has_pending or len(flow.my_repo_items) != offset:
            solen_plugin.fail("other", "个人仓库列表位置已变更，请刷新")
        repo_type: RepoType = "model" if flow.my_scope == "models" else "dataset"
        seen_ids = {_as_str(it.get("id")) for it in flow.my_repo_items}
        seen_ids.update(_as_str(it.get("id")) for it in flow.my_repo_overflow)

        items: list[dict[str, object]] = list(flow.my_repo_overflow[:MAX_LIST_ITEMS])
        flow.my_repo_overflow = list(flow.my_repo_overflow[MAX_LIST_ITEMS:])
        while not items and flow.my_repo_next_path is not None:
            page_items, next_path = self._fetch_my_repos_page(
                env,
                flow,
                flow.my_repo_next_path,
                repo_type=repo_type,
                seen_ids=seen_ids,
            )
            flow.my_repo_next_path = next_path
            items = page_items[:MAX_LIST_ITEMS]
            flow.my_repo_overflow = page_items[MAX_LIST_ITEMS:]

        flow.my_repo_items.extend(items)
        has_more = (bool(flow.my_repo_overflow) or flow.my_repo_next_path is not None) and bool(items)
        if not has_more:
            flow.my_repo_overflow.clear()
            flow.my_repo_next_path = None
        return {"items": items, "more": has_more}

    @staticmethod
    def _extend_folder_nav(flow: _BrowseFlow, offset: int) -> dict[str, object]:
        if flow.screen != "repo" or not flow.folders_more or len(flow.emitted_folder_ids) != offset:
            solen_plugin.fail("other", "目录导航位置已变更，请刷新")
        next_slice = flow.all_folder_items[offset : offset + MAX_LIST_ITEMS]
        flow.emitted_folder_ids.extend(_as_str(it.get("id")) for it in next_slice)
        has_more = len(flow.emitted_folder_ids) < len(flow.all_folder_items) and bool(next_slice)
        flow.folders_more = has_more
        return {"items": next_slice, "more": has_more}

    @staticmethod
    def _extend_files_multi_list(flow: _BrowseFlow, offset: int, progress: int) -> dict[str, object]:
        if flow.screen != "repo" or progress != flow.file_progress or len(flow.emitted_file_ids) != offset:
            solen_plugin.fail("other", "文件筛选列表已更新，请重新筛选")
        folder_prefix = flow.folder_id_to_path.get(flow.selected_folder_id, "")
        remaining = flow.filtered_files[offset:]
        items, consumed = slice_file_batch(remaining, budget=EXTEND_BUDGET_BYTES, folder_prefix=folder_prefix)
        flow.emitted_file_ids.extend(row.item_id for row in remaining[:consumed])
        has_more = offset + consumed < len(flow.filtered_files)
        flow.file_progress += 1
        if flow.file_progress >= MAX_MEDIA_BATCHES and has_more:
            solen_plugin.fail("changed", "文件列表批次过多，请选择子目录或输入关键词缩小范围")
        return {"items": items, "more": has_more}

    @staticmethod
    def _submit_import_files(flow: _BrowseFlow, picked_raw: Sequence[object]) -> dict[str, object]:
        emitted_set = set(flow.emitted_file_ids)
        picked_ids = _validate_picked_ids(picked_raw, emitted_set)
        claim_base = "https://hf-mirror.com" if flow.flow_endpoint == "https://hf-mirror.com" else DEFAULT_HF_ENDPOINT
        entries: list[dict[str, object]] = []
        for item_id in picked_ids:
            row = flow.files_by_id.get(item_id)
            if row is None:
                solen_plugin.fail("changed", "所选文件元数据已变更，请刷新后重试")
            entries.append(_build_file_entry(row, claim_base=claim_base))
        return {"entries": entries}

    # --- resolve / download / cleanup ---

    def handle_resolve(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """解析 Hugging Face 模型/数据集主页、`tree/` 目录或 `blob/`/`resolve/`/`raw/` 单文件直链。"""
        raw_url = _as_str(req.get("url")).strip()
        env = self._make_env(ctx, req, url_hint=raw_url)
        parsed = parse_hf_url(raw_url, extra_endpoint=env.endpoint)
        claim_base = _canonical_claim_base(raw_url)
        ctx.stage("extracting")

        if parsed.kind == "repo_root":
            return self._resolve_repo_or_tree(parsed, env, claim_base=claim_base, target_rev=("", "", ""))
        if parsed.kind == "tree":
            target_rev = self._disambiguate_tail(parsed, env, require_file=False)
            return self._resolve_repo_or_tree(parsed, env, claim_base=claim_base, target_rev=target_rev)
        return self._resolve_single_file(parsed, req, env, claim_base=claim_base)

    def _resolve_repo_or_tree(
        self,
        parsed: ParsedHfUrl,
        env: _ReqEnv,
        *,
        claim_base: str,
        target_rev: tuple[str, str, str],
    ) -> dict[str, object]:
        revision, subpath, known_sha = target_rev
        pinned_sha = known_sha if COMMIT_SHA40_RE.match(known_sha) else ""
        if not pinned_sha:
            pinned_sha = self._pin_revision_sha(env, parsed.coord, revision)
        files = self._fetch_repo_tree_files(env, parsed.coord, pinned_sha, subpath=subpath)
        if not files:
            solen_plugin.fail("unavailable", f"仓库 {parsed.display_repo} 目标路径下没有可下载文件")

        entries: list[dict[str, object]] = []
        for idx, (rel_path, size, lfs_sha) in enumerate(files, start=1):
            row = HfFileRow(
                item_id=f"f{idx}",
                repo_type=parsed.repo_type,
                owner=parsed.owner,
                repo=parsed.repo,
                pinned_sha=pinned_sha,
                rel_path=rel_path,
                size=size,
                lfs_sha256=lfs_sha,
            )
            entries.append(_build_file_entry(row, claim_base=claim_base))
        return {"entries": entries}

    def _pin_revision_sha(
        self,
        env: _ReqEnv,
        coord: HfRepoCoord,
        revision: str,
    ) -> str:
        if COMMIT_SHA40_RE.match(revision):
            return revision.lower()
        q_owner, q_repo = quote_seg(coord.owner), quote_seg(coord.repo)
        path = (
            f"/api/{coord.api_type_plural}/{q_owner}/{q_repo}/revision/{quote_rel_path(revision)}"
            if revision
            else f"/api/{coord.api_type_plural}/{q_owner}/{q_repo}"
        )
        raw, _ = self._api_json(path, env)
        sha = _as_str(_as_dict(raw).get("sha")).strip().lower()
        if not COMMIT_SHA40_RE.match(sha):
            solen_plugin.fail("other", f"上游未返回仓库 {coord.owner}/{coord.repo} 的有效 40 位提交哈希")
        return sha

    def _disambiguate_tail(
        self,
        parsed: ParsedHfUrl,
        env: _ReqEnv,
        *,
        require_file: bool,
    ) -> tuple[str, str, str]:
        tail = parsed.raw_tail
        if COMMIT_SHA40_RE.match(tail[0]):
            sha = tail[0].lower()
            subpath = "/".join(tail[1:])
            if require_file and not subpath:
                solen_plugin.fail("unsupported", "单文件链接缺少仓库内文件路径")
            return sha, subpath, sha

        api_plural = parsed.api_type_plural
        q_owner, q_repo = quote_seg(parsed.owner), quote_seg(parsed.repo)
        ref_candidates: list[tuple[tuple[str, ...], str, str]] = []
        with contextlib.suppress(solen_plugin.PluginError):
            refs_raw, _ = self._api_json(f"/api/{api_plural}/{q_owner}/{q_repo}/refs", env)
            refs_obj = _as_dict(refs_raw)
            for group in ("branches", "tags", "converts"):
                for item in _as_dict_list(refs_obj.get(group)):
                    r_name = _as_str(item.get("name")).strip().strip("/")
                    r_sha = _as_str(item.get("targetCommit")).strip().lower()
                    if r_name:
                        segs = tuple(s for s in r_name.split("/") if s)
                        ref_candidates.append((segs, r_name, r_sha))

        ref_candidates.sort(key=lambda entry: len(entry[0]), reverse=True)
        for segs, r_name, r_sha in ref_candidates:
            n_ref = len(segs)
            if tail[:n_ref] != segs:
                continue
            rem = tail[n_ref:]
            if require_file and not rem:
                continue
            return r_name, "/".join(rem), (r_sha if COMMIT_SHA40_RE.match(r_sha) else "")

        return tail[0], "/".join(tail[1:]), ""

    def _fetch_repo_tree_files(
        self,
        env: _ReqEnv,
        coord: HfRepoCoord,
        pinned_sha: str,
        *,
        subpath: str = "",
    ) -> list[tuple[str, int, str | None]]:
        q_owner, q_repo = quote_seg(coord.owner), quote_seg(coord.repo)
        tree_prefix = f"/api/{coord.api_type_plural}/{q_owner}/{q_repo}/tree/"
        sub_suffix = f"/{quote_rel_path(subpath)}" if subpath else ""
        next_path: str | None = f"{tree_prefix}{quote_seg(pinned_sha)}{sub_suffix}?recursive=true"

        collected: list[tuple[str, int, str | None]] = []
        seen_paths: set[str] = set()
        pages = 0
        while next_path is not None and pages < MAX_TREE_PAGES:
            pages += 1
            raw, resp = self._api_json(next_path, env)
            for node in _as_dict_list(raw):
                if _as_str(node.get("type")).strip() != "file":
                    continue
                norm_path = _normalize_tree_rel_path(_as_str(node.get("path")))
                if norm_path is None or norm_path in seen_paths:
                    continue
                if subpath and norm_path != subpath and not norm_path.startswith(f"{subpath}/"):
                    continue
                seen_paths.add(norm_path)
                lfs_map = _as_dict(node.get("lfs"))
                raw_size = lfs_map.get("size") if "size" in lfs_map else node.get("size")
                collected.append((norm_path, _as_bounded_size(raw_size), extract_lfs_sha256(node)))
            next_path = extract_next_api_path(resp.header("link"), expected_prefix=tree_prefix)
        return collected

    def _resolve_single_file(
        self,
        parsed: ParsedHfUrl,
        req: Mapping[str, object],
        env: _ReqEnv,
        *,
        claim_base: str,
    ) -> dict[str, object]:
        expected_id = _as_str(req.get("expected_id")).strip()
        if expected_id:
            exp = _parse_expected_media_id(expected_id)
            if (exp.repo_type, exp.owner, exp.repo) != (parsed.repo_type, parsed.owner, parsed.repo):
                solen_plugin.fail("changed", "目标链接所属仓库与原续传任务不一致")
            pinned_sha = exp.pinned_sha
            rel_path = exp.rel_path
        else:
            rev_name, rel_path, known_sha = self._disambiguate_tail(parsed, env, require_file=True)
            pinned_sha = known_sha or ""
            probe_rev = pinned_sha or rev_name
            probe = self._probe_resolve_endpoint(parsed, probe_rev, rel_path, env)
            pinned_sha = pinned_sha or probe.commit_sha or self._pin_revision_sha(env, parsed.coord, rev_name)
            return self._finalize_single_file_output(
                _SingleFileTarget(
                    parsed=parsed,
                    pinned_sha=pinned_sha,
                    rel_path=rel_path,
                    expected_id="",
                    claim_base=claim_base,
                ),
                probe,
                env,
            )

        probe = self._probe_resolve_endpoint(parsed, pinned_sha, rel_path, env)
        return self._finalize_single_file_output(
            _SingleFileTarget(
                parsed=parsed,
                pinned_sha=pinned_sha,
                rel_path=rel_path,
                expected_id=expected_id,
                claim_base=claim_base,
            ),
            probe,
            env,
        )

    def _probe_resolve_endpoint(
        self,
        parsed: ParsedHfUrl,
        revision: str,
        rel_path: str,
        env: _ReqEnv,
    ) -> _ResolveProbeResult:
        cur_url = build_canonical_resolve_url(
            parsed.coord,
            revision,
            rel_path,
            endpoint=env.endpoint,
        )
        headers: dict[str, str] = {"User-Agent": USER_AGENT}
        if env.auth.token:
            headers["Authorization"] = f"Bearer {env.auth.token}"
        transport = self._transport_factory()
        commit_sha = ""
        checksum: str | None = None
        size = 0

        for _ in range(MAX_REDIRECTS + 1):
            resp = self._send_single_probe_hop(transport, cur_url, headers, env)
            if resp.status not in REDIRECT_STATUSES and resp.status not in {HTTP_OK, HTTP_PARTIAL_CONTENT}:
                self._raise_for_hf_status(resp, env.auth)

            raw_commit = resp.header("x-repo-commit").strip().lower()
            if COMMIT_SHA40_RE.match(raw_commit):
                commit_sha = raw_commit
            hop_sha = extract_linked_etag_sha256(resp.header("x-linked-etag"))
            if hop_sha is not None:
                checksum = hop_sha
            hop_size = _extract_probed_file_size(resp)
            if hop_size > 0:
                size = hop_size

            if resp.status in REDIRECT_STATUSES:
                loc = resp.header("location").strip()
                if not loc:
                    solen_plugin.fail("network", "上游重定向响应缺少 Location 地址")
                next_url = urllib.parse.urljoin(cur_url, loc)
                if not is_same_origin(cur_url, next_url):
                    return _ResolveProbeResult(
                        terminal_url=cur_url,
                        cdn_redirect_url=self._validate_cross_origin_cdn_url(next_url, env.auth.token),
                        commit_sha=commit_sha,
                        size=size,
                        checksum=checksum,
                    )
                cur_url = next_url
                continue

            return _ResolveProbeResult(
                terminal_url=cur_url,
                cdn_redirect_url="",
                commit_sha=commit_sha,
                size=size,
                checksum=checksum,
            )

        return solen_plugin.fail("network", "探测 Hugging Face 文件直链时同源重定向次数超出上限")

    def _validate_cross_origin_cdn_url(self, url: str, token: str) -> str:
        if self._allow_insecure_test_endpoint and url.startswith("http://127.0.0.1:"):
            return url
        return assert_url_has_no_secret(url, token)

    @staticmethod
    def _send_single_probe_hop(
        transport: HfTransport,
        url: str,
        headers: Mapping[str, str],
        env: _ReqEnv,
    ) -> HttpResponse:
        secrets = (env.auth.token,) if env.auth.token else ()
        resp = transport.request(
            HttpRequest(
                url=url,
                method="HEAD",
                headers=headers,
                proxy=env.proxy,
                follow_redirects=False,
                max_bytes=65536,
                secrets=secrets,
            ),
            ctx=env.ctx,
        )
        if resp.status == HTTP_METHOD_NOT_ALLOWED:
            resp = transport.request(
                HttpRequest(
                    url=url,
                    method="GET",
                    headers={**headers, "Range": "bytes=0-0"},
                    proxy=env.proxy,
                    follow_redirects=False,
                    max_bytes=65536,
                    secrets=secrets,
                ),
                ctx=env.ctx,
            )
        return resp

    def _lookup_paths_info(
        self,
        parsed: ParsedHfUrl,
        pinned_sha: str,
        rel_path: str,
        env: _ReqEnv,
    ) -> tuple[int, str | None]:
        q_owner, q_repo = quote_seg(parsed.owner), quote_seg(parsed.repo)
        path = f"/api/{parsed.api_type_plural}/{q_owner}/{q_repo}/paths-info/{quote_seg(pinned_sha)}"
        with contextlib.suppress(solen_plugin.PluginError):
            raw, _ = self._api_json(path, env, method="POST", json_payload={"paths": [rel_path]})
            for item in _as_dict_list(raw):
                if _normalize_tree_rel_path(_as_str(item.get("path"))) == rel_path:
                    lfs_map = _as_dict(item.get("lfs"))
                    raw_sz = lfs_map.get("size") if "size" in lfs_map else item.get("size")
                    return _as_bounded_size(raw_sz), extract_lfs_sha256(item)
        return 0, None

    def _finalize_single_file_output(
        self,
        target: _SingleFileTarget,
        probe: _ResolveProbeResult,
        env: _ReqEnv,
    ) -> dict[str, object]:
        parsed = target.parsed
        size, checksum = self._resolve_size_and_sha(parsed, target.pinned_sha, target.rel_path, probe, env)
        canonical_page_url = build_canonical_resolve_url(
            parsed.coord,
            target.pinned_sha,
            target.rel_path,
            endpoint=target.claim_base,
        )
        media_id = f"{parsed.repo_type}:{parsed.owner}/{parsed.repo}:{target.pinned_sha}:{target.rel_path}"
        if target.expected_id and target.expected_id != media_id:
            solen_plugin.fail("changed", "远端文件版本标识不匹配，拒绝跨文件续传")

        ext = _sanitize_ext(target.rel_path.rsplit("/", 1)[-1])
        if ext is None:
            redir = _try_build_unsafe_ext_redirect(target, probe, checksum, env.auth.token)
            if redir is not None:
                return redir

        format_url, dl_by = _choose_format_delivery(ext, canonical_page_url, probe, env.auth.token)
        fmt: dict[str, object] = {
            "id": "raw",
            "url": format_url,
            "protocol": "http",
            "video": "none",
            "audio": "none",
            "download": dl_by,
        }
        if ext is not None:
            fmt["ext"] = ext
        if size > 0:
            fmt["size"] = {"bytes": size, "exact": True}

        media: dict[str, object] = {
            "id": media_id,
            "title": _media_stem_title(target.rel_path, ext),
            "page_url": canonical_page_url,
            "path": target.rel_path,
            "formats": [fmt],
        }
        if checksum:
            media["expected_checksum"] = checksum
        return {"media": media}

    def _resolve_size_and_sha(
        self,
        parsed: ParsedHfUrl,
        pinned_sha: str,
        rel_path: str,
        probe: _ResolveProbeResult,
        env: _ReqEnv,
    ) -> tuple[int, str | None]:
        size = probe.size
        checksum = probe.checksum
        if size <= 0 or checksum is None:
            fb_size, fb_sha = self._lookup_paths_info(parsed, pinned_sha, rel_path, env)
            if size <= 0 and fb_size > 0:
                size = fb_size
            if checksum is None and fb_sha is not None:
                checksum = fb_sha
        return size, checksum

    def handle_download(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """在插件沙盒内执行带 `.part` 续传、限速、取消与 SHA-256 终验的流式下载。"""
        out_dir_raw = _as_str(req.get("dir")).strip()
        out_name = _as_str(req.get("name")).strip()
        raw_url = _as_str(req.get("url")).strip()
        if not out_dir_raw or not out_name:
            solen_plugin.fail("other", "download 请求缺少输出目录或文件名")

        env = self._make_env(ctx, req, url_hint=raw_url)
        parsed = parse_hf_url(raw_url, extra_endpoint=env.endpoint)
        if parsed.kind != "file":
            solen_plugin.fail("unsupported", "download 仅支持单个 Hugging Face 仓库文件链接")

        pinned_sha, rel_path = self._resolve_download_identity(parsed, req, env)
        probe = self._probe_resolve_endpoint(parsed, pinned_sha, rel_path, env)
        size, checksum = self._resolve_size_and_sha(parsed, pinned_sha, rel_path, probe, env)

        headers: dict[str, str] = {"User-Agent": USER_AGENT}
        dl_url = probe.cdn_redirect_url or probe.terminal_url
        if not probe.cdn_redirect_url and env.auth.token:
            headers["Authorization"] = f"Bearer {env.auth.token}"

        ctx.stage("downloading")
        transport = self._transport_factory()
        transport.download_to_file(
            StreamDownloadSpec(
                url=dl_url,
                dest_dir=Path(out_dir_raw),
                dest_name=out_name,
                headers=headers,
                proxy=env.proxy,
                expected_size=size if size > 0 else None,
                expected_sha256=checksum,
                secrets=(env.auth.token,) if env.auth.token else (),
            ),
            ctx=ctx,
        )
        return {}

    def _resolve_download_identity(
        self,
        parsed: ParsedHfUrl,
        req: Mapping[str, object],
        env: _ReqEnv,
    ) -> tuple[str, str]:
        media_id = _as_str(req.get("media_id")).strip()
        if media_id:
            exp = _parse_expected_media_id(media_id)
            if (exp.repo_type, exp.owner, exp.repo) != (parsed.repo_type, parsed.owner, parsed.repo):
                solen_plugin.fail("changed", "download 媒体标识与目标仓库不一致")
            return exp.pinned_sha, exp.rel_path
        rev_name, rel_path, known_sha = self._disambiguate_tail(parsed, env, require_file=True)
        pinned_sha = known_sha or self._pin_revision_sha(env, parsed.coord, rev_name)
        return pinned_sha, rel_path

    def handle_cleanup(self, ctx: solen_plugin.Context, _req: Mapping[str, object]) -> dict[str, object]:
        """清理插件专属缓存目录下的临时文件（任务暂存目录由宿主统一回收）。"""
        cache_root = Path(ctx.cache_dir or self._cache_dir)
        if cache_root.is_dir():
            for tmp_file in cache_root.glob("*.tmp"):
                with contextlib.suppress(OSError):
                    tmp_file.unlink()
        return {}

    # --- 协议第 3 版：generic / claims ---

    def _make_generic_hooks(self, env: _ReqEnv) -> _HfGenericHooks:
        def _api_call(path_or_url: str) -> tuple[object, Mapping[str, str]]:
            data, resp = self._api_json(path_or_url, env)
            return data, resp.headers

        def _require_user() -> str:
            return self._ensure_my_username(env)

        return _HfGenericHooks(_api_call, _require_user, env.endpoint)

    def handle_generic_search(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """执行协议第 3 版 `generic.search`，搜索模型或数据集。"""
        env = self._make_env(ctx, req)
        return build_search_page(
            self._make_generic_hooks(env),
            _as_str(req.get("q")),
            _as_dict(req.get("filters")),
        )

    def handle_generic_list(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """执行协议第 3 版 `generic.list`，支持账户列表与仓库文件树逐层浏览。"""
        env = self._make_env(ctx, req)
        target = _as_str(req.get("target")).strip()
        if not target:
            solen_plugin.fail("other", "generic.list 缺少 target")
        hooks = self._make_generic_hooks(env)
        if target in {"my_models", "my_datasets", "liked"}:
            return build_account_list_page(hooks, target)
        if target.startswith("repo:"):
            return build_repo_page(hooks, target, filters=_as_dict(req.get("filters")))
        return solen_plugin.fail("unsupported", f"不支持的 Hugging Face generic target：{target}")

    def handle_claims_resolve_url(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """执行协议第 3 版 `claims.resolve_url`：仓库/目录返回 `open.generic`，单文件返回 `download`。"""
        raw_url = _as_str(req.get("url")).strip()
        parsed = parse_hf_url(raw_url)
        if parsed.kind == "repo_root":
            return {"open": {"generic": {"target": f"repo:{parsed.repo_type}:{parsed.repo_id}"}}}
        if parsed.kind == "tree":
            rev = parsed.raw_tail[0] if parsed.raw_tail else "main"
            sub = "/".join(parsed.raw_tail[1:]).strip("/")
            target = (
                f"repo:{parsed.repo_type}:{parsed.repo_id}:{rev}:{sub}"
                if sub
                else f"repo:{parsed.repo_type}:{parsed.repo_id}:{rev}"
            )
            return {"open": {"generic": {"target": target}}}

        tail_path = "/".join(parsed.raw_tail[1:]) if len(parsed.raw_tail) > 1 else parsed.repo
        fallback_name = parsed.raw_tail[-1] if parsed.raw_tail else parsed.repo
        env = self._make_env(ctx, req, url_hint=raw_url)
        resolved = self.handle_resolve(ctx, req)
        redirect = _as_dict(resolved.get("redirect"))
        if redirect:
            dl_url = _as_str(redirect.get("url")).strip()
            dl_item: dict[str, object] = {
                "id": single_line(f"{parsed.repo_id}:{tail_path}", 256),
                "title": single_line(_as_str(redirect.get("filename")) or fallback_name, 256),
                "url": dl_url,
            }
            size_val = _as_int(redirect.get("size"), 0)
            if size_val > 0:
                dl_item["size"] = size_val
            checksum = _as_str(redirect.get("expected_checksum")).strip()
            if checksum:
                dl_item["expected_checksum"] = checksum
            self._attach_hf_browser_cookie(dl_item, env)
            return {"download": [dl_item]}

        media = _as_dict(resolved.get("media"))
        formats = _as_dict_list(media.get("formats"))
        if not formats:
            solen_plugin.fail("unavailable", "未能解析出可下载的 Hugging Face 文件")
        fmt = formats[0]
        dl_media: dict[str, object] = {
            "id": single_line(_as_str(media.get("id")) or tail_path, 256),
            "title": single_line(_as_str(media.get("title")) or fallback_name, 256),
            "url": _as_str(fmt.get("url")).strip(),
        }
        size_bytes = _as_int(_as_dict(fmt.get("size")).get("bytes"), 0)
        if size_bytes > 0:
            dl_media["size"] = size_bytes
        checksum_m = _as_str(fmt.get("expected_checksum")).strip()
        if checksum_m:
            dl_media["expected_checksum"] = checksum_m
        safe_headers = {
            k: v
            for k, v in (_as_dict(fmt.get("headers"))).items()
            if isinstance(v, str) and k.lower() != "authorization"
        }
        if safe_headers:
            dl_media["headers"] = safe_headers
        return {"download": [dl_media]}

    @staticmethod
    def _attach_hf_browser_cookie(item: dict[str, object], env: _ReqEnv) -> None:
        if env.auth.token or not env.cookie_header:
            return
        if is_same_origin(_as_str(item.get("url")), env.endpoint):
            headers = dict(_as_dict(item.get("headers")))
            headers["Cookie"] = env.cookie_header
            item["headers"] = headers


class _HfGenericHooks:
    def __init__(
        self,
        api_call: Callable[[str], tuple[object, Mapping[str, str]]],
        require_user: Callable[[], str],
        endpoint_url: str,
    ) -> None:
        self._api_call = api_call
        self._require_user = require_user
        self._endpoint_url = endpoint_url

    def api_json(self, path_or_url: str) -> tuple[object, Mapping[str, str]]:
        return self._api_call(path_or_url)

    def require_username(self) -> str:
        return self._require_user()

    def endpoint(self) -> str:
        return self._endpoint_url


@dataclass(frozen=True)
class _SingleFileTarget:
    parsed: ParsedHfUrl
    pinned_sha: str
    rel_path: str
    expected_id: str
    claim_base: str


@dataclass(frozen=True)
class _ResolveProbeResult:
    terminal_url: str
    cdn_redirect_url: str
    commit_sha: str
    size: int
    checksum: str | None


def _build_my_repo_badges(obj: Mapping[str, object]) -> list[str]:
    badges: list[str] = []
    if bool(obj.get("private", False)):
        badges.append("private")
    if obj.get("gated") not in {None, False}:
        badges.append("gated")
    downloads = _as_int(obj.get("downloads"))
    if downloads > 0:
        badges.append(f"↓{downloads}")
    pipeline = _as_str(obj.get("pipeline_tag")).strip()
    if pipeline:
        badges.append(pipeline)
    return badges


def _assemble_revision_entries(
    branches: Sequence[tuple[str, str]],
    tags: Sequence[tuple[str, str]],
    head_sha: str,
) -> list[_RevisionEntry]:
    entries: list[_RevisionEntry] = []
    seen_names: set[str] = set()
    default_added = False
    for b_name, b_sha in branches:
        if b_name in seen_names:
            continue
        seen_names.add(b_name)
        is_def = not default_added and (b_sha == head_sha or b_name == "main")
        default_added = default_added or is_def
        entry = _RevisionEntry(
            nav_id=f"v{len(entries) + 1}",
            ref_name=b_name,
            kind="branch",
            commit_sha=b_sha,
            is_default=is_def,
        )
        entries.insert(0, entry) if is_def else entries.append(entry)

    for t_name, t_sha in tags:
        if t_name in seen_names:
            continue
        seen_names.add(t_name)
        entries.append(_RevisionEntry(nav_id=f"v{len(entries) + 1}", ref_name=t_name, kind="tag", commit_sha=t_sha))
    return entries


def _split_browse_tail_against_entries(
    raw_tail: tuple[str, ...],
    entries: Sequence[_RevisionEntry],
    *,
    tail_is_file: bool,
) -> tuple[str, str]:
    if not raw_tail:
        return "", ""
    if COMMIT_SHA40_RE.match(raw_tail[0]):
        rem = raw_tail[1:-1] if tail_is_file else raw_tail[1:]
        return raw_tail[0].lower(), "/".join(rem)

    candidates = sorted(
        ((tuple(s for s in e.ref_name.split("/") if s), e.ref_name) for e in entries if e.ref_name),
        key=lambda pair: len(pair[0]),
        reverse=True,
    )
    for segs, ref_name in candidates:
        n_ref = len(segs)
        if raw_tail[:n_ref] != segs:
            continue
        after = raw_tail[n_ref:]
        if tail_is_file and not after:
            continue
        folder_segs = after[:-1] if tail_is_file else after
        return ref_name, "/".join(folder_segs)

    fallback_rest = raw_tail[1:-1] if tail_is_file else raw_tail[1:]
    return raw_tail[0], "/".join(fallback_rest)


def _try_build_unsafe_ext_redirect(
    target: _SingleFileTarget,
    probe: _ResolveProbeResult,
    checksum: str | None,
    token: str,
) -> dict[str, object] | None:
    if target.expected_id or "/" in target.rel_path:
        return None
    if probe.cdn_redirect_url.lower().startswith("https://"):
        return build_safe_redirect(probe.cdn_redirect_url, expected_checksum=checksum, secret_token=token)
    if not token and probe.terminal_url.lower().startswith("https://"):
        return build_safe_redirect(probe.terminal_url, expected_checksum=checksum)
    return None


def _choose_format_delivery(
    ext: str | None,
    canonical_page_url: str,
    probe: _ResolveProbeResult,
    token: str,
) -> tuple[str, Literal["auto", "plugin"]]:
    if ext is None:
        return canonical_page_url, "plugin"
    if probe.cdn_redirect_url.lower().startswith("https://"):
        return assert_url_has_no_secret(probe.cdn_redirect_url, token), "auto"
    if not token and probe.terminal_url.lower().startswith("https://"):
        return assert_url_has_no_secret(probe.terminal_url), "auto"
    return canonical_page_url, "plugin"


def _extract_probed_file_size(resp: HttpResponse) -> int:
    linked_sz = parse_ascii_size(resp.header("x-linked-size"))
    if linked_sz is not None:
        return linked_sz
    if resp.status in REDIRECT_STATUSES:
        return 0
    content_range = resp.header("content-range").strip()
    if "/" in content_range:
        total_val = parse_ascii_size(content_range.rsplit("/", 1)[-1])
        if total_val is not None:
            return total_val
    cl_val = parse_ascii_size(resp.header("content-length"))
    if cl_val is not None:
        return cl_val
    return 0


def _build_file_entry(row: HfFileRow, *, claim_base: str) -> dict[str, object]:
    url = build_canonical_resolve_url(
        HfRepoCoord(repo_type=row.repo_type, owner=row.owner, repo=row.repo),
        row.pinned_sha,
        row.rel_path,
        endpoint=claim_base,
    )
    entry: dict[str, object] = {
        "id": single_line(
            f"{row.repo_type}:{row.owner}/{row.repo}:{row.pinned_sha[:12]}:{row.rel_path}",
            MAX_LABEL_BYTES,
        ),
        "title": single_line(row.rel_path, MAX_LABEL_BYTES),
        "url": url,
        "path": row.rel_path,
    }
    if row.size > 0:
        entry["size"] = row.size
    if row.lfs_sha256:
        entry["expected_checksum"] = row.lfs_sha256
    return entry


def _validate_picked_ids(picked_raw: Sequence[object], emitted_set: set[str]) -> list[str]:
    picked_ids: list[str] = []
    seen: set[str] = set()
    for raw in picked_raw:
        if not isinstance(raw, str) or raw not in emitted_set or raw in seen:
            solen_plugin.fail("other", "请选择 1 到 100 项当前列表中的有效文件")
        seen.add(raw)
        picked_ids.append(raw)
    if not (1 <= len(picked_ids) <= MAX_LIST_ITEMS):
        solen_plugin.fail("other", "单次最多选择 1 到 100 项文件加入下载预览")
    return picked_ids


def _extract_hf_error_message(resp: HttpResponse, secrets: Sequence[str]) -> str:
    raw_msg = resp.header("x-error-message").strip()
    if not raw_msg and resp.body:
        with contextlib.suppress(UnicodeDecodeError, json.JSONDecodeError):
            mapped = solen_plugin.as_mapping(json.loads(resp.body.decode("utf-8")))
            if mapped is not None:
                for key in ("error", "message"):
                    val = mapped.get(key)
                    if isinstance(val, str) and val.strip():
                        raw_msg = val.strip()
                        break
    if not raw_msg and resp.body:
        raw_msg = resp.body[:256].decode("utf-8", errors="replace")
    redacted = redact_secrets(raw_msg, secrets)
    return single_line(redacted, 240, fallback=f"HTTP {resp.status}")


def _looks_like_gated_restriction(err_code: str, redacted_msg: str) -> bool:
    if err_code in {"gatedrepo", "gatedrepolists", "gated"}:
        return True
    lower = redacted_msg.lower()
    return any(
        kw in lower
        for kw in (
            "gated",
            "restricted",
            "accept the conditions",
            "access to model",
            "access to dataset",
            "authorized list",
        )
    )


def _build_account_detail_i18n(role: str, org_count: int) -> dict[str, str] | None:
    parts_zh: list[str] = []
    parts_tw: list[str] = []
    parts_en: list[str] = []
    if role:
        parts_zh.append(f"令牌权限：{role}")
        parts_tw.append(f"權杖權限：{role}")
        parts_en.append(f"Token: {role}")
    if org_count > 0:
        parts_zh.append(f"{org_count} 个组织")
        parts_tw.append(f"{org_count} 個組織")
        parts_en.append(f"{org_count} orgs")
    if not parts_zh:
        return None
    return i18n(" · ".join(parts_zh), " · ".join(parts_tw), " · ".join(parts_en))


def create_plugin(
    transport_factory: Callable[[], HfTransport] | None = None,
    *,
    allow_insecure_test_endpoint: bool = False,
) -> tuple[solen_plugin.Plugin, HuggingFaceService]:
    """构造绑定到指定传输层工厂的 `huggingface` 协议 3 插件实例与服务对象。"""
    app = solen_plugin.Plugin.from_manifest(MANIFEST_PATH)
    svc = HuggingFaceService(
        transport_factory,
        allow_insecure_test_endpoint=allow_insecure_test_endpoint,
    )
    app.on_hello(svc.on_hello)
    app.on_shutdown(svc.on_shutdown)
    app.register("login", svc.handle_login)
    app.register("logout", svc.handle_logout)
    app.register("resolve", svc.handle_resolve)
    app.register("download", svc.handle_download)
    app.register("cleanup", svc.handle_cleanup)
    app.register("claims.resolve_url", svc.handle_claims_resolve_url)
    app.register("generic.search", svc.handle_generic_search)
    app.register("generic.list", svc.handle_generic_list)
    return app, svc


plugin, service = create_plugin()
PLUGIN_VERSION = plugin.version


if __name__ == "__main__":
    plugin.run()

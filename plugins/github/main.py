"""GitHub Solen 协议第 2 版（`ui.version = 2`）官方插件。

覆盖公开与授权仓库的 Release 发行版、分支源码、标签源码、子目录批量列出、`/blob/` 单文件及 Git LFS 对象直下：
- 浏览面板支持切换「发行版 / 分支源码 / 标签源码」三类内容源，按系统与架构跨版本筛选多选；
- 自动提取官方 Release Asset `digest`、同版本 `SHA256SUMS`/`.sha256`、Git LFS `oid sha256` 与小文件内容校验值；
- 私有资产与 LFS 对象在沙盒内换取无令牌短期预签名直链或流式落盘，保证个人令牌零写入宿主任务数据库与日志。
"""

from __future__ import annotations

import collections
import contextlib
import copy
import json
import os
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal, cast

import solen_plugin
from gh_checksum import (
    AssetFilter,
    companion_target_for,
    extract_asset_digest,
    find_checksum_candidates,
    is_sidecar_or_checksum_asset,
    matches_platform_filter,
    parse_checksum_text,
    safe_ref_filename,
)
from gh_content import (
    GITHUB_API_BASE,
    GITHUB_API_VERSION,
    GITHUB_WEB_BASE,
    USER_AGENT,
    ContentClientHooks,
    fail_account_required,
    prepare_blob_plugin_stream,
    quote_ref_path,
    quote_seg,
    resolve_blob_or_raw,
    resolve_directory_contents,
    resolve_tags_list,
    split_ref_and_path,
)
from gh_generic import (
    build_account_list_page,
    build_repo_page,
    build_search_page,
)
from gh_http import (
    HTTP_FORBIDDEN,
    HTTP_GONE,
    HTTP_NOT_FOUND,
    HTTP_OK,
    HTTP_SERVER_ERROR,
    HTTP_TOO_MANY_REQUESTS,
    HTTP_UNAUTHORIZED,
    REDIRECT_STATUSES,
    GhTransport,
    HttpRequest,
    HttpResponse,
    StdHttpTransport,
    StreamDownloadSpec,
    build_safe_redirect,
    redact_secrets,
)
from gh_views import (
    ALL_RELEASES_ID,
    EXTEND_BUDGET_BYTES,
    MAX_LABEL_BYTES,
    MAX_LIST_ITEMS,
    AssetRow,
    BrowseTab,
    DeviceQrViewSpec,
    RefArchiveRow,
    RefBrowseViewSpec,
    ReleaseBrowseViewSpec,
    build_release_nav_items,
    extract_asset_rows_from_release,
    i18n,
    render_device_client_id_view,
    render_device_qr_view,
    render_pat_login_view,
    render_ref_archives_view,
    render_release_assets_view,
    render_repo_input_view,
    render_starred_repos_view,
    single_line,
    slice_asset_batch,
    slice_ref_batch,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

PLUGIN_ID = "github"
MANIFEST_PATH = Path(__file__).resolve().parent / "plugin.json"

MAX_ACCOUNT_FIELD_BYTES = 128
MAX_CHECKSUM_CACHE_ENTRIES = 64
MAX_CHECKSUM_BYTES = 1024 * 1024
MAX_CHECKSUM_FETCHES_PER_RELEASE = 4
RELEASES_PER_PAGE = 30
REFS_PER_PAGE = 30
STARRED_PER_PAGE = 30
MAX_EMPTY_FILTER_PAGES = 3
MAX_MEDIA_BATCHES = 10_000
DEFAULT_DEVICE_EXPIRES = 900
DEFAULT_DEVICE_INTERVAL = 5
SLOW_DOWN_EXTRA_SECONDS = 5
ASCII_CONTROL_LIMIT = 32
MAX_EXT_LEN = 16
SHORT_SHA_LEN = 7
PAIR_LEN = 2
MIN_DOWNLOAD_TAIL_LEN = 3
MIN_API_PARTS = 3
MIN_WEB_TAG_PARTS = 5
MIN_WEB_DL_PARTS = 6
GIT_SUFFIX = ".git"

RESERVED_GITHUB_OWNERS: frozenset[str] = frozenset(
    {
        "about",
        "advisories",
        "apps",
        "cli",
        "codespaces",
        "collections",
        "copilot",
        "customer-stories",
        "dashboard",
        "desktop",
        "enterprise",
        "events",
        "explore",
        "features",
        "gist",
        "gists",
        "import",
        "issues",
        "join",
        "login",
        "marketplace",
        "mobile",
        "new",
        "notifications",
        "organizations",
        "orgs",
        "pricing",
        "pulls",
        "readme",
        "search",
        "security",
        "settings",
        "site",
        "sponsors",
        "team",
        "topics",
        "trending",
        "users",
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
REPO_SEG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
DIGITS_RE = re.compile(r"^[1-9][0-9]{0,18}$")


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


def _validate_repo_pair(raw_owner: str, raw_repo: str) -> tuple[str, str]:
    owner = urllib.parse.unquote(raw_owner).strip()
    repo = urllib.parse.unquote(raw_repo).strip()
    if repo.endswith(GIT_SUFFIX) and len(repo) > len(GIT_SUFFIX):
        repo = repo[: -len(GIT_SUFFIX)]
    if (
        not REPO_SEG_RE.match(owner)
        or not REPO_SEG_RE.match(repo)
        or owner in {".", ".."}
        or repo in {".", ".."}
        or owner.lower() in RESERVED_GITHUB_OWNERS
    ):
        solen_plugin.fail("unsupported", f"无效的 GitHub 仓库标识：{owner}/{repo}")
    return owner, repo


def _clean_path_token(raw: str, what: str, *, allow_slash: bool = False) -> str:
    decoded = urllib.parse.unquote(raw).strip()
    if not decoded or "\\" in decoded or "\x00" in decoded or any(ord(ch) < ASCII_CONTROL_LIMIT for ch in decoded):
        solen_plugin.fail("unsupported", f"无效的 {what} 参数")
    segments = decoded.split("/")
    if not allow_slash and len(segments) != 1:
        solen_plugin.fail("unsupported", f"{what} 不允许包含路径分隔符")
    if any(not seg or seg in {".", ".."} for seg in segments):
        solen_plugin.fail("unsupported", f"{what} 包含非法相对路径段")
    return decoded


def _clean_segment_list(raw_tail: Sequence[str], what: str, *, min_len: int = 1) -> tuple[str, ...]:
    cleaned: list[str] = []
    for raw_seg in raw_tail:
        token = _clean_path_token(raw_seg, what, allow_slash=True)
        cleaned.extend(s for s in token.split("/") if s)
    if len(cleaned) < min_len:
        solen_plugin.fail("unsupported", f"缺少有效的 {what} 路径段")
    return tuple(cleaned)


type UrlKind = Literal[
    "repo_root",
    "release_download",
    "release_asset",
    "source_archive",
    "release_latest",
    "release_tag",
    "release_id",
    "release_list",
    "tags_list",
    "tree_path",
    "blob_or_raw",
]


@dataclass(frozen=True)
class ParsedGitHubUrl:
    """结构化解析并完成路径防穿越校验的 GitHub 仓库、发行版、源码归档或文件链接。"""

    kind: UrlKind
    owner: str
    repo: str
    tag: str = ""
    asset_name: str = ""
    asset_id: int = 0
    release_id: int = 0
    archive_format: Literal["tarball", "zipball"] = "zipball"
    archive_ref: str = ""
    raw_segments: tuple[str, ...] = ()

    @property
    def full_repo(self) -> str:
        """返回 `owner/repo` 标准仓库全名。"""
        return f"{self.owner}/{self.repo}"


def parse_github_url(raw_url: str) -> ParsedGitHubUrl:
    """解析 `github.com` 或 `api.github.com` 上的仓库、Release、分支/Tag 源码与单文件链接。"""
    parsed = urllib.parse.urlsplit(raw_url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in {"http", "https"}:
        solen_plugin.fail("unsupported", "仅支持 http 或 https 协议的 GitHub 链接")

    raw_parts = [seg for seg in parsed.path.split("/") if seg]
    if host == "api.github.com":
        return _parse_api_github_path(raw_parts)
    if host == "github.com":
        return _parse_web_github_path(raw_parts)
    return solen_plugin.fail("unsupported", f"不支持的 GitHub 主机：{host}")


def _parse_api_github_path(parts: list[str]) -> ParsedGitHubUrl:
    if len(parts) < MIN_API_PARTS + 1 or parts[0] != "repos":
        solen_plugin.fail("unsupported", "不支持的 GitHub API 路径")
    owner, repo = _validate_repo_pair(parts[1], parts[2])
    section = parts[3]
    tail = parts[4:]

    if section in {"tarball", "zipball"}:
        fmt: Literal["tarball", "zipball"] = "tarball" if section == "tarball" else "zipball"
        ref = _clean_path_token("/".join(tail), "ref", allow_slash=True) if tail else ""
        return ParsedGitHubUrl(kind="source_archive", owner=owner, repo=repo, archive_format=fmt, archive_ref=ref)
    if section != "releases":
        solen_plugin.fail("unsupported", "不支持的 GitHub API 资源类型")
    return _parse_api_releases_tail(owner, repo, tail)


def _parse_api_releases_tail(owner: str, repo: str, tail: list[str]) -> ParsedGitHubUrl:
    if not tail:
        return ParsedGitHubUrl(kind="release_list", owner=owner, repo=repo)
    if tail == ["latest"]:
        return ParsedGitHubUrl(kind="release_latest", owner=owner, repo=repo)
    if len(tail) == 1 and DIGITS_RE.match(tail[0]):
        return ParsedGitHubUrl(kind="release_id", owner=owner, repo=repo, release_id=int(tail[0]))
    if len(tail) >= PAIR_LEN and tail[0] == "tags":
        tag = _clean_path_token("/".join(tail[1:]), "tag", allow_slash=True)
        return ParsedGitHubUrl(kind="release_tag", owner=owner, repo=repo, tag=tag)
    if len(tail) == PAIR_LEN and tail[0] == "assets" and DIGITS_RE.match(tail[1]):
        return ParsedGitHubUrl(kind="release_asset", owner=owner, repo=repo, asset_id=int(tail[1]))
    return solen_plugin.fail("unsupported", "不支持的 GitHub Release API 路径")


def _parse_web_github_path(parts: list[str]) -> ParsedGitHubUrl:
    if len(parts) < PAIR_LEN:
        solen_plugin.fail("unsupported", "不支持的 GitHub 页面路径")
    owner, repo = _validate_repo_pair(parts[0], parts[1])
    if len(parts) == PAIR_LEN:
        return ParsedGitHubUrl(kind="repo_root", owner=owner, repo=repo)

    section = parts[2]
    tail = parts[3:]
    if section == "releases":
        return _parse_web_releases_tail(owner, repo, tail)
    if section in {"tarball", "zipball", "archive"} and tail:
        return _parse_web_archive_tail(owner, repo, section, tail)
    return _parse_web_content_section(owner, repo, section, tail)


def _parse_web_content_section(owner: str, repo: str, section: str, tail: list[str]) -> ParsedGitHubUrl:
    if section == "tags" and not tail:
        return ParsedGitHubUrl(kind="tags_list", owner=owner, repo=repo)
    if section == "tree" and tail:
        segs = _clean_segment_list(tail, "tree path", min_len=1)
        return ParsedGitHubUrl(kind="tree_path", owner=owner, repo=repo, raw_segments=segs)
    if section in {"blob", "raw"} and tail:
        segs = _clean_segment_list(tail, "file path", min_len=PAIR_LEN)
        return ParsedGitHubUrl(kind="blob_or_raw", owner=owner, repo=repo, raw_segments=segs)
    return solen_plugin.fail("unsupported", "不支持的 GitHub 链接类型")


def _parse_web_archive_tail(owner: str, repo: str, section: str, tail: list[str]) -> ParsedGitHubUrl:
    if section in {"tarball", "zipball"}:
        ref = _clean_path_token("/".join(tail), "ref", allow_slash=True)
        fmt: Literal["tarball", "zipball"] = "tarball" if section == "tarball" else "zipball"
        return ParsedGitHubUrl(kind="source_archive", owner=owner, repo=repo, archive_format=fmt, archive_ref=ref)

    joined = "/".join(tail)
    if joined.endswith(".tar.gz") and len(joined) > len(".tar.gz"):
        raw_ref = joined[: -len(".tar.gz")]
        fmt = "tarball"
    elif joined.endswith(".zip") and len(joined) > len(".zip"):
        raw_ref = joined[: -len(".zip")]
        fmt = "zipball"
    else:
        solen_plugin.fail("unsupported", "仅支持 .tar.gz 或 .zip 格式的 GitHub 源码归档")
    for prefix in ("refs/tags/", "refs/heads/"):
        if raw_ref.startswith(prefix) and len(raw_ref) > len(prefix):
            raw_ref = raw_ref[len(prefix) :]
            break
    ref = _clean_path_token(raw_ref, "archive ref", allow_slash=True)
    return ParsedGitHubUrl(kind="source_archive", owner=owner, repo=repo, archive_format=fmt, archive_ref=ref)


def _parse_web_releases_tail(owner: str, repo: str, tail: list[str]) -> ParsedGitHubUrl:
    if not tail:
        return ParsedGitHubUrl(kind="release_list", owner=owner, repo=repo)
    if tail == ["latest"]:
        return ParsedGitHubUrl(kind="release_latest", owner=owner, repo=repo)
    if len(tail) >= PAIR_LEN and tail[0] == "tag":
        tag = _clean_path_token("/".join(tail[1:]), "tag", allow_slash=True)
        return ParsedGitHubUrl(kind="release_tag", owner=owner, repo=repo, tag=tag)
    if len(tail) == PAIR_LEN and tail[0] == "assets" and DIGITS_RE.match(tail[1]):
        return ParsedGitHubUrl(kind="release_asset", owner=owner, repo=repo, asset_id=int(tail[1]))
    if len(tail) >= MIN_DOWNLOAD_TAIL_LEN and tail[0] == "download":
        asset_name = _clean_path_token(tail[-1], "asset_name", allow_slash=False)
        tag = _clean_path_token("/".join(tail[1:-1]), "tag", allow_slash=True)
        return ParsedGitHubUrl(
            kind="release_download",
            owner=owner,
            repo=repo,
            tag=tag,
            asset_name=asset_name,
        )
    return solen_plugin.fail("unsupported", "不支持的 GitHub Releases 路径")


@dataclass(frozen=True)
class ParsedRepoInput:
    """`browse` 输入框解析结果：仓库标识、初始停留的内容源分栏与可选指定 Tag。"""

    owner: str
    repo: str
    initial_tab: BrowseTab = "releases"
    target_tag: str | None = None


def parse_repo_input(raw_input: str) -> ParsedRepoInput:
    """解析用户在 `browse` 输入框填写的 `owner/repo` 或任意 GitHub URL。"""
    text = raw_input.strip()
    if not text:
        solen_plugin.fail("other", "请输入 GitHub 仓库标识（如 owner/repo）")
    if text.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(text)
        host = (parsed.hostname or "").lower()
        parts = [seg for seg in parsed.path.split("/") if seg]
        if host == "github.com" and len(parts) >= PAIR_LEN:
            owner, repo = _validate_repo_pair(parts[0], parts[1])
            tab: BrowseTab = "releases"
            tag: str | None = None
            if len(parts) >= MIN_API_PARTS and parts[2] in {"branches", "tree"}:
                tab = "branches"
            elif len(parts) >= MIN_API_PARTS and parts[2] == "tags":
                tab = "tags"
            elif len(parts) >= MIN_WEB_TAG_PARTS and parts[2] == "releases" and parts[3] == "tag":
                tag = _clean_path_token("/".join(parts[4:]), "tag", allow_slash=True)
            elif len(parts) >= MIN_WEB_DL_PARTS and parts[2] == "releases" and parts[3] == "download":
                tag = _clean_path_token("/".join(parts[4:-1]), "tag", allow_slash=True)
            return ParsedRepoInput(owner=owner, repo=repo, initial_tab=tab, target_tag=tag)
        if host == "api.github.com" and len(parts) >= MIN_API_PARTS and parts[0] == "repos":
            owner, repo = _validate_repo_pair(parts[1], parts[2])
            return ParsedRepoInput(owner=owner, repo=repo)
        solen_plugin.fail("other", "无法从该链接提取 GitHub 仓库，请输入 owner/repo")

    cleaned = text.strip("/").removeprefix("github.com/").removeprefix("@")
    segs = [s for s in cleaned.split("/") if s]
    if len(segs) < PAIR_LEN:
        solen_plugin.fail("other", "仓库格式无效，请按 owner/repo 格式输入")
    owner, repo = _validate_repo_pair(segs[0], segs[1])
    return ParsedRepoInput(owner=owner, repo=repo)


def _sanitize_ext(filename: str) -> str | None:
    if "." not in filename:
        return None
    ext = filename.rsplit(".", 1)[-1].strip().lower()
    if not ext or len(ext) > MAX_EXT_LEN or not ext.isascii() or not ext.isalnum() or ext in UNSAFE_EXTENSIONS:
        return None
    return ext


@dataclass(frozen=True)
class AuthContext:
    """单次请求解析出的认证凭据及来源槽位类型。"""

    token: str
    source: Literal["account", "settings", "none"]
    account_id: str | None


@dataclass(frozen=True)
class _ReqEnv:
    ctx: solen_plugin.Context
    auth: AuthContext
    proxy: str
    cookie_header: str = ""


@dataclass
class _ReleaseChecksumEntry:
    digests: dict[str, str] = field(default_factory=dict)
    fetched_summary_ids: set[int] = field(default_factory=set)
    fetched_companion_ids: set[int] = field(default_factory=set)


@dataclass
class _LoginFlow:
    rev: int = 0
    mode: Literal["pat", "device_id", "device_qr"] = "pat"
    client_id: str = ""
    device_code: str = ""
    user_code: str = ""
    verification_uri: str = ""
    qr_payload: str = ""
    expires_at: float = 0.0
    poll_interval: int = DEFAULT_DEVICE_INTERVAL


@dataclass
class _BrowseFlow:
    rev: int = 0
    entry: str = "browse_repo"
    screen: Literal["input", "starred", "repo"] = "input"
    tab: BrowseTab = "releases"
    from_starred: bool = False
    current_repo: str = ""
    default_branch: str = ""
    include_prereleases: bool = False
    # 已星标仓库分页状态（使用 <= 16 字节短 ID 防止 owner/repo 超出宿主 128 字节上限）
    starred_items: list[dict[str, object]] = field(default_factory=list)
    starred_repo_to_id: dict[str, str] = field(default_factory=dict)
    starred_id_to_repo: dict[str, str] = field(default_factory=dict)
    starred_page: int = 0
    starred_more: bool = False
    # 发行版（releases）分页与筛选状态
    loaded_releases: list[dict[str, object]] = field(default_factory=list)
    seen_release_ids: set[int] = field(default_factory=set)
    releases_page: int = 0
    releases_api_more: bool = False
    emitted_release_nav_ids: list[str] = field(default_factory=list)
    release_nav_more: bool = False
    selected_release: str = ""
    os_filter: str = "all"
    arch_filter: str = "all"
    kind_filter: str = "with_source"
    keyword: str = ""
    all_assets_by_id: dict[str, AssetRow] = field(default_factory=dict)
    filtered_assets: list[AssetRow] = field(default_factory=list)
    emitted_asset_ids: list[str] = field(default_factory=list)
    asset_progress: int = 0
    # 分支源码（branches）与标签源码（tags）分页与筛选状态
    loaded_branches: list[dict[str, object]] = field(default_factory=list)
    seen_branch_names: set[str] = field(default_factory=set)
    branches_page: int = 0
    branches_api_more: bool = True
    loaded_tags: list[dict[str, object]] = field(default_factory=list)
    seen_tag_names: set[str] = field(default_factory=set)
    tags_page: int = 0
    tags_api_more: bool = True
    ref_archive_fmt: str = "zip"
    ref_keyword: str = ""
    ref_id_map: dict[tuple[str, str, str], str] = field(default_factory=dict)
    ref_rows_by_id: dict[str, RefArchiveRow] = field(default_factory=dict)
    filtered_ref_rows: list[RefArchiveRow] = field(default_factory=list)
    emitted_ref_ids: list[str] = field(default_factory=list)
    ref_progress: int = 0
    last_extend: tuple[str, int, int | None, dict[str, object]] | None = None


class GitHubService:
    """管理 GitHub REST / Contents / LFS Batch 调用、账号凭据隔离、SHA-256 缓存及全操作状态。"""

    def __init__(self, transport_factory: Callable[[], GhTransport] | None = None) -> None:
        """初始化插件服务实例。"""
        self._transport_factory = transport_factory or StdHttpTransport
        self._lock = threading.Lock()
        self._data_dir = ""
        self._cache_dir = ""
        self._settings: dict[str, object] = {}
        self._session_role = "worker"
        self._hello_account_id: str | None = None
        self._login_flows: dict[str, _LoginFlow] = {}
        self._browse_flows: dict[str, _BrowseFlow] = {}
        self._checksum_cache: collections.OrderedDict[tuple[str, str, int], _ReleaseChecksumEntry] = (
            collections.OrderedDict()
        )

    def on_hello(self, ctx: solen_plugin.Context) -> str | None:
        """握手自检并保存当前进程槽环境。"""
        with self._lock:
            self._data_dir = ctx.data_dir
            self._cache_dir = ctx.cache_dir
            self._settings = dict(ctx.settings)
            self._session_role = ctx.session_role
            self._hello_account_id = ctx.account_id
        return None

    def on_shutdown(self) -> None:
        """优雅关停时清空内存交互会话与缓存。"""
        with self._lock:
            self._login_flows.clear()
            self._browse_flows.clear()
            self._checksum_cache.clear()

    def _auth_file(self, ctx: solen_plugin.Context) -> Path:
        base = ctx.data_dir or self._data_dir
        return Path(base) / "auth.json"

    def _save_account_token(self, ctx: solen_plugin.Context, account_id: str, login_name: str, token: str) -> None:
        auth_path = self._auth_file(ctx)
        auth_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = auth_path.with_name(f".auth.json.tmp-{os.getpid()}-{threading.get_ident()}")
        payload = json.dumps({"id": account_id, "login": login_name, "token": token}, ensure_ascii=True)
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
            solen_plugin.fail("disk", f"保存账号凭据失败：{err}", cause=err)

    def _resolve_auth(self, ctx: solen_plugin.Context) -> AuthContext:
        with self._lock:
            role = ctx.session_role or self._session_role
            bound_hello_acc = self._hello_account_id
            settings = dict(ctx.settings or self._settings)

        if role == "account" and bound_hello_acc and ctx.account_id and ctx.account_id != bound_hello_acc:
            solen_plugin.fail(
                "account_required",
                "请求账号与当前会话槽不匹配",
                reason="forbidden",
                account_id=ctx.account_id,
            )

        target_acc = ctx.account_id or (bound_hello_acc if role == "account" else None)
        if target_acc:
            auth_path = self._auth_file(ctx)
            if not auth_path.is_file():
                fail_account_required(
                    "当前 GitHub 账号登录状态已失效，请重新登录",
                    reason="expired",
                    account_id=target_acc,
                )
            try:
                stored = _as_dict(json.loads(auth_path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError) as err:
                fail_account_required(
                    "无法读取本地 GitHub 账号凭据，请重新登录",
                    reason="expired",
                    account_id=target_acc,
                    cause=err,
                )
            tok = _as_str(stored.get("token")).strip()
            stored_id = _as_str(stored.get("id")).strip()
            if not tok or (stored_id and stored_id != target_acc):
                fail_account_required(
                    "当前 GitHub 账号凭据不完整或已失效，请重新登录",
                    reason="expired",
                    account_id=target_acc,
                )
            return AuthContext(token=tok, source="account", account_id=target_acc)

        setting_token = _as_str(settings.get("token")).strip()
        if setting_token:
            return AuthContext(token=setting_token, source="settings", account_id=None)
        return AuthContext(token="", source="none", account_id=None)

    def _default_prereleases(self, ctx: solen_plugin.Context) -> bool:
        settings = ctx.settings or self._settings
        return bool(settings.get("include_prereleases", False))

    def _configured_oauth_client_id(self, ctx: solen_plugin.Context) -> str:
        settings = ctx.settings or self._settings
        from_set = _as_str(settings.get("oauth_client_id")).strip()
        if from_set:
            return from_set
        return os.environ.get("SOLEN_GITHUB_CLIENT_ID", "").strip()

    def _effective_proxy(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> str:
        raw = req.get("proxy")
        if isinstance(raw, str):
            return raw
        return ctx.proxy

    @staticmethod
    def _build_cookie_header(raw_cookies: object) -> str:
        pairs: list[str] = []
        for item in _as_dict_list(raw_cookies):
            domain = _as_str(item.get("domain")).strip().lstrip(".").lower()
            name = _as_str(item.get("name")).strip()
            value = _as_str(item.get("value"))
            if (
                not name
                or not domain
                or any(ord(ch) < ASCII_CONTROL_LIMIT for ch in name)
                or any(ord(ch) < ASCII_CONTROL_LIMIT for ch in value)
            ):
                continue
            if domain == "github.com" or domain.endswith(".github.com"):
                pairs.append(f"{name}={value}")
        return "; ".join(pairs)

    def _make_env(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> _ReqEnv:
        return _ReqEnv(
            ctx=ctx,
            auth=self._resolve_auth(ctx),
            proxy=self._effective_proxy(ctx, req),
            cookie_header=self._build_cookie_header(req.get("cookies")),
        )

    def _content_hooks(self, env: _ReqEnv) -> ContentClientHooks:
        return ContentClientHooks(
            token=env.auth.token,
            account_id=env.auth.account_id,
            auth_source=env.auth.source,
            proxy=env.proxy,
            ctx=env.ctx,
            transport_factory=self._transport_factory,
            api_json=lambda path: self._api_json(path, env.auth, env.proxy, env.ctx),
            api_contents=lambda path: self._api_json(
                path,
                env.auth,
                env.proxy,
                env.ctx,
                accept="application/vnd.github.object+json",
            ),
            raise_repo_or_missing=lambda o, r: self._raise_repo_or_resource_missing(o, r, env.auth, env.proxy, env.ctx),
            sanitize_ext=_sanitize_ext,
        )

    def _api_headers(self, token: str, *, accept: str = "application/vnd.github+json") -> dict[str, str]:
        headers = {
            "Accept": accept,
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _api_json(
        self,
        path_or_url: str,
        auth: AuthContext,
        proxy: str,
        ctx: solen_plugin.Context,
        *,
        accept: str = "application/vnd.github+json",
    ) -> tuple[object, HttpResponse]:
        url = path_or_url if path_or_url.startswith(("https://", "http://")) else f"{GITHUB_API_BASE}{path_or_url}"
        transport = self._transport_factory()
        resp = transport.request(
            HttpRequest(
                url=url,
                headers=self._api_headers(auth.token, accept=accept),
                proxy=proxy,
                secrets=(auth.token,) if auth.token else (),
            ),
            ctx=ctx,
        )
        if resp.status == HTTP_OK:
            return resp.json_obj(), resp
        self._raise_for_github_status(resp, auth)
        raise AssertionError

    def _raise_for_github_status(self, resp: HttpResponse, auth: AuthContext) -> None:
        msg = _extract_github_error_message(resp, (auth.token,) if auth.token else ())
        if _is_rate_limited(resp, msg):
            hint = "" if auth.token else "（可在插件登录 GitHub 账号或在设置中填写 PAT 以提升 API 配额）"
            solen_plugin.fail("rate_limited", f"GitHub API 请求速率已达上限{hint}：{msg}")

        if resp.status == HTTP_UNAUTHORIZED:
            if auth.source == "account":
                fail_account_required(
                    "GitHub 账号令牌已失效或被吊销，请重新登录",
                    reason="expired",
                    account_id=auth.account_id,
                )
            if auth.source == "settings":
                solen_plugin.fail(
                    "other", "插件设置中的 GitHub Personal Access Token 无效或已失效，请更新或清空该设置项"
                )
            fail_account_required("访问此 GitHub 资源需要登录账号", reason="missing")

        if resp.status == HTTP_FORBIDDEN:
            if _is_blob_too_large(resp, msg):
                solen_plugin.fail("unavailable", f"目标仓库文件体积超出 GitHub Contents 接口单文件上限：{msg}")
            if auth.source == "account":
                fail_account_required(
                    f"当前 GitHub 账号无权访问目标仓库或资产（{msg}）",
                    reason="forbidden",
                    account_id=auth.account_id,
                )
            fail_account_required(
                f"访问此受限仓库或资产需要登录有权限的 GitHub 账号（{msg}）",
                reason="missing",
            )

        if resp.status in {HTTP_NOT_FOUND, HTTP_GONE}:
            solen_plugin.fail("unavailable", f"未找到指定的 GitHub 资源（HTTP {resp.status}）")
        if resp.status >= HTTP_SERVER_ERROR:
            solen_plugin.fail("network", f"GitHub 服务暂时不可用（HTTP {resp.status}）")
        solen_plugin.fail("other", f"GitHub API 请求失败（HTTP {resp.status}）：{msg}")

    def _fetch_repo_metadata(
        self,
        owner: str,
        repo: str,
        auth: AuthContext,
        proxy: str,
        ctx: solen_plugin.Context,
    ) -> dict[str, object] | None:
        url = f"{GITHUB_API_BASE}/repos/{quote_seg(owner)}/{quote_seg(repo)}"
        transport = self._transport_factory()
        resp = transport.request(
            HttpRequest(
                url=url,
                headers=self._api_headers(auth.token),
                proxy=proxy,
                secrets=(auth.token,) if auth.token else (),
            ),
            ctx=ctx,
        )
        if resp.status == HTTP_OK:
            return _as_dict(resp.json_obj())
        if _is_rate_limited(resp, _extract_github_error_message(resp, (auth.token,) if auth.token else ())):
            self._raise_for_github_status(resp, auth)
        if resp.status == HTTP_UNAUTHORIZED and auth.source in {"account", "settings"}:
            self._raise_for_github_status(resp, auth)
        return None

    def _raise_repo_or_resource_missing(
        self,
        owner: str,
        repo: str,
        auth: AuthContext,
        proxy: str,
        ctx: solen_plugin.Context,
    ) -> None:
        if self._fetch_repo_metadata(owner, repo, auth, proxy, ctx) is not None:
            solen_plugin.fail("unavailable", f"仓库 {owner}/{repo} 中不存在指定的发行版、分支或文件")
        if auth.source == "account":
            fail_account_required(
                f"当前账号无权访问仓库 {owner}/{repo}（或该仓库不存在）",
                reason="forbidden",
                account_id=auth.account_id,
            )
        fail_account_required(
            f"无法匿名访问仓库 {owner}/{repo}；若为私有仓库，请登录有权限的 GitHub 账号",
            reason="missing",
        )

    # --- login & logout ---

    def handle_login(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """处理 PAT 令牌与可选 GitHub OAuth Device Flow 双模式登录及 `send: []` 无副作用切换。"""
        flow_id = _as_str(req.get("flow")).strip()
        event = _as_str(req.get("event")).strip()
        if not flow_id:
            solen_plugin.fail("other", "login 请求缺少 flow")
        if event == "cancel":
            with self._lock:
                self._login_flows.pop(flow_id, None)
            return {"cancelled": True}

        proxy = self._effective_proxy(ctx, req)
        if event == "open":
            return self._login_open(ctx, flow_id, proxy)
        if event == "poll":
            return self._login_poll(ctx, req, flow_id, proxy)
        if event == "submit":
            return self._login_submit(ctx, req, flow_id, proxy)
        return solen_plugin.fail("other", f"未知的 login 事件：{event}")

    def _login_open(self, ctx: solen_plugin.Context, flow_id: str, proxy: str) -> dict[str, object]:
        client_id = self._configured_oauth_client_id(ctx)
        flow = _LoginFlow(rev=0, client_id=client_id)
        if client_id:
            try:
                view = self._start_device_flow(flow, client_id, proxy, ctx)
            except solen_plugin.PluginError:
                flow.rev = 1
                flow.mode = "pat"
                view = render_pat_login_view(
                    1,
                    error_msg=i18n(
                        "设备码初始化失败，请检查 OAuth Client ID 或直接使用个人访问令牌（PAT）登录。",
                        "裝置碼初始化失敗，請檢查 OAuth Client ID 或直接使用個人存取權杖（PAT）登入。",
                        "Could not start Device Flow. Check OAuth Client ID or sign in with a Personal Access Token.",
                    ),
                )
        else:
            flow.rev = 1
            flow.mode = "pat"
            view = render_pat_login_view(1)
        with self._lock:
            self._login_flows[flow_id] = flow
        return view

    def _get_login_flow(self, flow_id: str, rev: object) -> _LoginFlow:
        with self._lock:
            flow = self._login_flows.get(flow_id)
        if flow is None:
            solen_plugin.fail("other", "登录会话不存在或已结束")
        if not isinstance(rev, int) or isinstance(rev, bool) or rev != flow.rev:
            solen_plugin.fail("other", "登录步骤状态已过期，请重新打开登录")
        return flow

    def _start_device_flow(
        self,
        flow: _LoginFlow,
        client_id: str,
        proxy: str,
        ctx: solen_plugin.Context,
    ) -> dict[str, object]:
        transport = self._transport_factory()
        form_body = urllib.parse.urlencode({"client_id": client_id, "scope": "repo read:user"}).encode("utf-8")
        resp = transport.request(
            HttpRequest(
                url=f"{GITHUB_WEB_BASE}/login/device/code",
                method="POST",
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "User-Agent": USER_AGENT,
                },
                body=form_body,
                proxy=proxy,
            ),
            ctx=ctx,
        )
        if resp.status != HTTP_OK:
            solen_plugin.fail("other", f"申请 GitHub 设备码失败（HTTP {resp.status}）")
        data = _as_dict(resp.json_obj())
        device_code = _as_str(data.get("device_code")).strip()
        user_code = _as_str(data.get("user_code")).strip()
        verify_uri = _as_str(data.get("verification_uri")).strip() or f"{GITHUB_WEB_BASE}/login/device"
        verify_complete = _as_str(data.get("verification_uri_complete")).strip()
        if not device_code or not user_code:
            solen_plugin.fail("other", "GitHub 未返回有效的设备授权码")

        expires_in = _as_int(data.get("expires_in"), DEFAULT_DEVICE_EXPIRES)
        interval = max(1, _as_int(data.get("interval"), DEFAULT_DEVICE_INTERVAL))
        flow.rev += 1
        flow.mode = "device_qr"
        flow.client_id = client_id
        flow.device_code = device_code
        flow.user_code = user_code
        flow.verification_uri = verify_uri
        flow.qr_payload = verify_complete or verify_uri
        flow.expires_at = time.monotonic() + float(expires_in)
        flow.poll_interval = interval
        return render_device_qr_view(
            DeviceQrViewSpec(
                rev=flow.rev,
                qr_payload=flow.qr_payload,
                user_code=user_code,
                verification_uri=verify_uri,
                expires_in=expires_in,
                poll_ms=interval * 1000,
            )
        )

    def _login_poll(
        self,
        ctx: solen_plugin.Context,
        req: Mapping[str, object],
        flow_id: str,
        proxy: str,
    ) -> dict[str, object]:
        flow = self._get_login_flow(flow_id, req.get("rev"))
        if flow.mode != "device_qr" or not flow.device_code:
            solen_plugin.fail("other", "当前登录步骤不支持轮询")
        if time.monotonic() >= flow.expires_at:
            flow.rev += 1
            flow.mode = "pat"
            return render_pat_login_view(
                flow.rev,
                error_msg=i18n(
                    "设备授权码已过期，请改用令牌登录或重新发起设备码登录。",
                    "裝置授權碼已過期，請改用權杖登入或重新發起裝置碼登入。",
                    "The device code expired. Use a Personal Access Token or restart Device Flow.",
                ),
            )

        transport = self._transport_factory()
        body = urllib.parse.urlencode(
            {
                "client_id": flow.client_id,
                "device_code": flow.device_code,
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            }
        ).encode("utf-8")
        resp = transport.request(
            HttpRequest(
                url=f"{GITHUB_WEB_BASE}/login/oauth/access_token",
                method="POST",
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "User-Agent": USER_AGENT,
                },
                body=body,
                proxy=proxy,
                secrets=(flow.device_code,),
            ),
            ctx=ctx,
        )
        if resp.status != HTTP_OK:
            return {"pending": True}
        data = _as_dict(resp.json_obj())
        access_token = _as_str(data.get("access_token")).strip()
        if access_token:
            account = self._verify_and_persist_token(ctx, access_token, proxy)
            with self._lock:
                self._login_flows.pop(flow_id, None)
            return {"account": account}

        err_code = _as_str(data.get("error")).strip()
        if err_code in {"authorization_pending", ""}:
            return {"pending": True}
        if err_code == "slow_down":
            flow.poll_interval += SLOW_DOWN_EXTRA_SECONDS
            return {"pending": True}

        flow.rev += 1
        flow.mode = "pat"
        flow.device_code = ""
        return render_pat_login_view(
            flow.rev,
            error_msg=i18n(
                "设备码授权已被拒绝或已失效，请重试或改用个人访问令牌。",
                "裝置碼授權已被拒絕或已失效，請重試或改用個人存取權杖。",
                "Device authorization was denied or expired. Try again or use a Personal Access Token.",
            ),
        )

    def _login_submit(
        self,
        ctx: solen_plugin.Context,
        req: Mapping[str, object],
        flow_id: str,
        proxy: str,
    ) -> dict[str, object]:
        flow = self._get_login_flow(flow_id, req.get("rev"))
        action = _as_str(req.get("action")).strip()
        values = _as_dict(req.get("values"))

        if action == "use_pat":
            flow.rev += 1
            flow.mode = "pat"
            flow.device_code = ""
            return render_pat_login_view(flow.rev)
        if action in {"use_device", "start_device"}:
            return self._submit_device_action(ctx, flow, action, values, proxy)
        if action == "auth_pat":
            return self._submit_pat_token(ctx, flow, flow_id, _as_str(values.get("pat")), proxy)
        return solen_plugin.fail("other", f"未知的登录操作：{action}")

    def _submit_device_action(
        self,
        ctx: solen_plugin.Context,
        flow: _LoginFlow,
        action: str,
        values: Mapping[str, object],
        proxy: str,
    ) -> dict[str, object]:
        if action == "use_device":
            cid = flow.client_id or self._configured_oauth_client_id(ctx)
            if not cid:
                flow.rev += 1
                flow.mode = "device_id"
                return render_device_client_id_view(flow.rev, "")
            try:
                return self._start_device_flow(flow, cid, proxy, ctx)
            except solen_plugin.PluginError:
                flow.rev += 1
                flow.mode = "device_id"
                return render_device_client_id_view(
                    flow.rev,
                    cid,
                    error_msg=i18n(
                        "无法用该 Client ID 获取设备码，请核对已开启 Device Flow 后重试。",
                        "無法用該 Client ID 取得裝置碼，請核對已開啟 Device Flow 後重試。",
                        "Could not obtain a device code with this Client ID. Verify Device Flow is enabled.",
                    ),
                )

        cid = _as_str(values.get("client_id")).strip()
        if not cid or any(ch.isspace() for ch in cid):
            flow.rev += 1
            return render_device_client_id_view(
                flow.rev,
                "",
                error_msg=i18n(
                    "请输入有效的 GitHub OAuth App Client ID。",
                    "請輸入有效的 GitHub OAuth App Client ID。",
                    "Enter a valid GitHub OAuth App Client ID.",
                ),
            )
        try:
            return self._start_device_flow(flow, cid, proxy, ctx)
        except solen_plugin.PluginError:
            flow.rev += 1
            return render_device_client_id_view(
                flow.rev,
                cid,
                error_msg=i18n(
                    "获取设备授权码失败，请确认 Client ID 正确且已在 GitHub 开启 Device Flow。",
                    "取得裝置授權碼失敗，請確認 Client ID 正確且已在 GitHub 開啟 Device Flow。",
                    "Failed to start Device Flow. Confirm the Client ID is valid and Device Flow is enabled.",
                ),
            )

    def _submit_pat_token(
        self,
        ctx: solen_plugin.Context,
        flow: _LoginFlow,
        flow_id: str,
        raw_pat: str,
        proxy: str,
    ) -> dict[str, object]:
        token = raw_pat.strip()
        if not token or any(ord(ch) < ASCII_CONTROL_LIMIT or ch.isspace() for ch in token):
            flow.rev += 1
            return render_pat_login_view(
                flow.rev,
                error_msg=i18n(
                    "令牌格式无效，请粘贴不含空格的 GitHub Personal Access Token。",
                    "權杖格式無效，請貼上不含空白的 GitHub Personal Access Token。",
                    "Invalid token format. Paste a GitHub Personal Access Token without spaces.",
                ),
            )
        try:
            account = self._verify_and_persist_token(ctx, token, proxy)
        except solen_plugin.AccountRequiredError:
            flow.rev += 1
            return render_pat_login_view(
                flow.rev,
                error_msg=i18n(
                    "GitHub 拒绝了此令牌，请确认令牌未过期且未被吊销。",
                    "GitHub 拒絕了此權杖，請確認權杖未過期且未被撤銷。",
                    "GitHub rejected this token. Make sure it has not expired or been revoked.",
                ),
            )
        with self._lock:
            self._login_flows.pop(flow_id, None)
        return {"account": account}

    def _verify_and_persist_token(
        self,
        ctx: solen_plugin.Context,
        token: str,
        proxy: str,
    ) -> dict[str, object]:
        transport = self._transport_factory()
        resp = transport.request(
            HttpRequest(
                url=f"{GITHUB_API_BASE}/user",
                headers=self._api_headers(token),
                proxy=proxy,
                secrets=(token,),
            ),
            ctx=ctx,
        )
        if resp.status in {HTTP_UNAUTHORIZED, HTTP_FORBIDDEN}:
            fail_account_required("令牌无效或无权限", reason="expired")
        if resp.status != HTTP_OK:
            msg = _extract_github_error_message(resp, (token,))
            kind = "network" if resp.status >= HTTP_SERVER_ERROR else "other"
            solen_plugin.fail(kind, f"校验 GitHub 账号身份失败：{msg}")

        user = _as_dict(resp.json_obj())
        uid = _as_int(user.get("id"))
        login_name = _as_str(user.get("login")).strip()
        if uid <= 0 or not login_name:
            solen_plugin.fail("other", "GitHub 未返回有效的用户 ID 或用户名")

        account_id = str(uid)
        self._save_account_token(ctx, account_id, login_name, token)

        display_name = single_line(_as_str(user.get("name")).strip() or login_name, MAX_ACCOUNT_FIELD_BYTES)
        handle = single_line(f"@{login_name}", MAX_ACCOUNT_FIELD_BYTES)
        rem = resp.header("x-ratelimit-remaining").strip()
        lim = resp.header("x-ratelimit-limit").strip()
        account: dict[str, object] = {
            "id": account_id,
            "name": display_name,
            "handle": handle,
        }
        if rem.isdigit() and lim.isdigit():
            detail = i18n(f"API 配额 {rem}/{lim}", f"API 配額 {rem}/{lim}", f"API quota {rem}/{lim}")
            account["detail"] = single_line(detail["zh-Hans"], MAX_ACCOUNT_FIELD_BYTES)
            account["detail_i18n"] = {k: single_line(v, MAX_ACCOUNT_FIELD_BYTES) for k, v in detail.items()}
        return account

    def handle_logout(self, ctx: solen_plugin.Context, _req: Mapping[str, object]) -> dict[str, object]:
        """清理当前账号槽的本地令牌文件。"""
        auth_path = self._auth_file(ctx)
        with contextlib.suppress(OSError):
            auth_path.unlink()
        return {}

    # --- checksum resolution ---

    def _resolve_asset_checksum(
        self,
        repo_full: str,
        release_obj: Mapping[str, object] | None,
        asset_obj: Mapping[str, object],
        env: _ReqEnv,
    ) -> str | None:
        native = extract_asset_digest(asset_obj)
        if native is not None:
            return native
        if release_obj is None:
            return None
        asset_name = _as_str(asset_obj.get("name")).strip()
        rel_id = _as_int(release_obj.get("id"))
        if not asset_name or rel_id <= 0 or is_sidecar_or_checksum_asset(asset_name):
            return None

        raw_assets = _as_dict_list(release_obj.get("assets"))
        return self._lookup_release_checksum(repo_full, rel_id, raw_assets, asset_name, env)

    def _lookup_release_checksum(
        self,
        repo_full: str,
        rel_id: int,
        assets: Sequence[Mapping[str, object]],
        target_name: str,
        env: _ReqEnv,
    ) -> str | None:
        owner, repo = repo_full.split("/", 1)
        cache_key = (owner.lower(), repo.lower(), rel_id)
        already_summary: set[int] = set()
        already_companion: set[int] = set()
        with self._lock:
            cached = self._checksum_cache.get(cache_key)
            if cached is not None:
                self._checksum_cache.move_to_end(cache_key)
                if target_name in cached.digests:
                    return cached.digests[target_name]
                already_summary = set(cached.fetched_summary_ids)
                already_companion = set(cached.fetched_companion_ids)

        planned = _plan_checksum_fetches(assets, target_name, already_summary, already_companion)
        new_digests: dict[str, str] = {}
        newly_summary: set[int] = set()
        newly_companion: set[int] = set()
        for aid, cand, companion in planned:
            if companion is not None:
                newly_companion.add(aid)
            else:
                newly_summary.add(aid)
            text = self._download_checksum_text(owner, repo, cand, env)
            if text is None:
                continue
            new_digests.update(parse_checksum_text(text, single_target_name=companion))
            if target_name in new_digests:
                break

        with self._lock:
            entry = self._checksum_cache.get(cache_key)
            if entry is None:
                entry = _ReleaseChecksumEntry()
                self._checksum_cache[cache_key] = entry
                while len(self._checksum_cache) > MAX_CHECKSUM_CACHE_ENTRIES:
                    self._checksum_cache.popitem(last=False)
            else:
                self._checksum_cache.move_to_end(cache_key)
            entry.fetched_summary_ids.update(newly_summary)
            entry.fetched_companion_ids.update(newly_companion)
            entry.digests.update(new_digests)
            return entry.digests.get(target_name)

    def _download_checksum_text(
        self,
        owner: str,
        repo: str,
        cand: Mapping[str, object],
        env: _ReqEnv,
    ) -> str | None:
        aid = _as_int(cand.get("id"))
        browser_url = _as_str(cand.get("browser_download_url")).strip()
        api_url = (
            _as_str(cand.get("url")).strip()
            or f"{GITHUB_API_BASE}/repos/{quote_seg(owner)}/{quote_seg(repo)}/releases/assets/{aid}"
        )
        use_public_web = not env.auth.token and bool(browser_url)
        req_url = browser_url if use_public_web else api_url
        headers = (
            {"User-Agent": USER_AGENT}
            if use_public_web
            else self._api_headers(env.auth.token, accept="application/octet-stream")
        )
        transport = self._transport_factory()
        try:
            resp = transport.request(
                HttpRequest(
                    url=req_url,
                    headers=headers,
                    proxy=env.proxy,
                    follow_redirects=True,
                    max_bytes=MAX_CHECKSUM_BYTES,
                    secrets=(env.auth.token,) if env.auth.token else (),
                ),
                ctx=env.ctx,
            )
        except solen_plugin.CancelledError:
            raise
        except solen_plugin.PluginError:
            return None
        if resp.status != HTTP_OK:
            return None
        return resp.body.decode("utf-8", errors="replace")

    # --- browse (ui.version = 2: releases / branches / tags / starred) ---

    def handle_browse(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """处理 `browse_repo` 与 `starred` 双入口浏览，支持发行版、分支源码、标签源码三栏切换与多选导出。"""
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
            opened_flow, view = self._browse_open(env, _as_str(req.get("entry")).strip() or "browse_repo")
            with self._lock:
                self._browse_flows[flow_id] = opened_flow
            return view

        with self._lock:
            previous = self._browse_flows.get(flow_id)
            flow = self._clone_browse_flow(previous) if previous is not None else None
        if previous is None or flow is None:
            return solen_plugin.fail("other", "浏览会话不存在或已结束")

        if event == "submit":
            result = self._browse_submit(env, flow, req)
        elif event == "extend":
            result = self._browse_extend(env, flow, req)
        else:
            solen_plugin.fail("other", f"不支持的 browse 事件：{event}")

        with self._lock:
            ctx.check_cancelled()
            if self._browse_flows.get(flow_id) is not previous:
                raise solen_plugin.CancelledError
            if "entries" in result:
                del self._browse_flows[flow_id]
            else:
                self._browse_flows[flow_id] = flow
        return result

    @staticmethod
    def _clone_browse_flow(src: _BrowseFlow) -> _BrowseFlow:
        cloned = copy.copy(src)
        cloned.starred_items = list(src.starred_items)
        cloned.starred_repo_to_id = dict(src.starred_repo_to_id)
        cloned.starred_id_to_repo = dict(src.starred_id_to_repo)
        cloned.loaded_releases = list(src.loaded_releases)
        cloned.seen_release_ids = set(src.seen_release_ids)
        cloned.emitted_release_nav_ids = list(src.emitted_release_nav_ids)
        cloned.all_assets_by_id = dict(src.all_assets_by_id)
        cloned.filtered_assets = list(src.filtered_assets)
        cloned.emitted_asset_ids = list(src.emitted_asset_ids)
        cloned.loaded_branches = list(src.loaded_branches)
        cloned.seen_branch_names = set(src.seen_branch_names)
        cloned.loaded_tags = list(src.loaded_tags)
        cloned.seen_tag_names = set(src.seen_tag_names)
        cloned.ref_id_map = dict(src.ref_id_map)
        cloned.ref_rows_by_id = dict(src.ref_rows_by_id)
        cloned.filtered_ref_rows = list(src.filtered_ref_rows)
        cloned.emitted_ref_ids = list(src.emitted_ref_ids)
        return cloned

    def _browse_open(self, env: _ReqEnv, entry: str) -> tuple[_BrowseFlow, dict[str, object]]:
        default_pre = self._default_prereleases(env.ctx)
        if entry in {"browse_repo", "repo_releases"}:
            flow = _BrowseFlow(rev=1, entry="browse_repo", screen="input", include_prereleases=default_pre)
            return flow, render_repo_input_view(1, repo_value="", include_prereleases=default_pre)
        if entry == "starred":
            if not env.auth.token:
                fail_account_required("浏览已星标仓库需要登录 GitHub 账号", reason="missing")
            flow = _BrowseFlow(
                rev=1,
                entry="starred",
                screen="starred",
                from_starred=True,
                include_prereleases=default_pre,
            )
            items, has_more = self._fetch_starred_page(env, flow, page=1)
            flow.starred_items = items
            flow.starred_page = 1
            flow.starred_more = has_more
            return flow, render_starred_repos_view(1, items, has_more=has_more)
        return solen_plugin.fail("other", f"未知的浏览入口：{entry}")

    def _fetch_starred_page(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        *,
        page: int,
    ) -> tuple[list[dict[str, object]], bool]:
        path = f"/user/starred?per_page={STARRED_PER_PAGE}&page={page}"
        raw, _ = self._api_json(path, env.auth, env.proxy, env.ctx)
        rows = _as_dict_list(raw)
        items: list[dict[str, object]] = []
        seen_repos: set[str] = set()
        for repo_obj in rows:
            raw_full = _as_str(repo_obj.get("full_name")).strip()
            if "/" not in raw_full:
                continue
            raw_owner, raw_repo = raw_full.split("/", 1)
            try:
                owner, repo = _validate_repo_pair(raw_owner, raw_repo)
            except solen_plugin.PluginError:
                continue
            full_name = f"{owner}/{repo}"
            if full_name in seen_repos:
                continue
            seen_repos.add(full_name)
            short_id = flow.starred_repo_to_id.get(full_name)
            if short_id is None:
                short_id = f"s{len(flow.starred_repo_to_id) + 1}"
                flow.starred_repo_to_id[full_name] = short_id
                flow.starred_id_to_repo[short_id] = full_name
            desc = _as_str(repo_obj.get("description")).strip()
            stars = _as_int(repo_obj.get("stargazers_count"))
            lang = _as_str(repo_obj.get("language")).strip()
            detail_parts = [p for p in (f"★ {stars}" if stars > 0 else "", lang, desc) if p]
            item: dict[str, object] = {"id": short_id, "title": single_line(full_name, MAX_LABEL_BYTES)}
            if detail_parts:
                item["detail"] = single_line(" · ".join(detail_parts), MAX_LABEL_BYTES)
            items.append(item)
        has_more = len(rows) == STARRED_PER_PAGE and bool(items)
        return items, has_more

    def _browse_submit(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        req: Mapping[str, object],
    ) -> dict[str, object]:
        rev = req.get("rev")
        if not isinstance(rev, int) or isinstance(rev, bool) or rev != flow.rev:
            solen_plugin.fail("other", "浏览步骤已过期，请刷新视图")
        action = _as_str(req.get("action")).strip()
        values = _as_dict(req.get("values"))

        if action == "open_repo":
            return self._submit_open_repo(env, flow, values)
        if action in {"switch_source_mode", "refresh_starred", "back_starred", "pick_starred_repo"}:
            return self._submit_starred_action(env, flow, action, values)
        if action in {"change_repo", "refresh_repo", "switch_tab"}:
            return self._submit_repo_header_action(env, flow, action, values)
        return self._submit_tab_content_action(env, flow, action, values)

    def _submit_tab_content_action(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        action: str,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        if action == "select_release":
            return self._submit_select_release(env, flow, _as_str(values.get("release")).strip())
        if action == "apply_filter":
            return self._submit_apply_release_filter(env, flow, values)
        if action == "import_assets":
            return self._submit_import_assets(env, flow, _as_list(values.get("assets")))
        if action == "apply_ref_filter":
            return self._submit_apply_ref_filter(env, flow, values)
        if action == "import_refs":
            return self._submit_import_refs(flow, _as_list(values.get("ref_archives")))
        return solen_plugin.fail("other", f"未知的浏览操作：{action}")

    def _submit_open_repo(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        raw_repo = _as_str(values.get("repo")).strip()
        inc_pre = bool(values.get("include_prereleases", flow.include_prereleases))
        flow.include_prereleases = inc_pre
        try:
            parsed_in = parse_repo_input(raw_repo)
            return self._open_repo_into_flow(
                env,
                flow,
                f"{parsed_in.owner}/{parsed_in.repo}",
                tab=parsed_in.initial_tab,
                target_tag=parsed_in.target_tag,
            )
        except (solen_plugin.AccountRequiredError, solen_plugin.CancelledError):
            raise
        except solen_plugin.PluginError as err:
            if err.kind == "rate_limited":
                raise
            flow.rev += 1
            flow.screen = "input"
            flow.last_extend = None
            return render_repo_input_view(
                flow.rev,
                repo_value=raw_repo,
                include_prereleases=inc_pre,
                from_starred=flow.from_starred,
                error_msg=i18n(err.detail, err.detail, err.detail),
            )

    def _submit_starred_action(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        action: str,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        if action == "switch_source_mode" and _as_str(values.get("source_mode")).strip() == "manual":
            flow.rev += 1
            flow.screen = "input"
            flow.last_extend = None
            return render_repo_input_view(
                flow.rev,
                repo_value=flow.current_repo,
                include_prereleases=flow.include_prereleases,
                from_starred=True,
            )
        if action == "pick_starred_repo":
            picked = _as_str(values.get("starred_repo")).strip()
            known = {_as_str(it.get("id")) for it in flow.starred_items}
            repo_full = flow.starred_id_to_repo.get(picked, "")
            if not picked or picked not in known or not repo_full:
                solen_plugin.fail("other", "所选星标仓库已变更，请刷新列表")
            flow.from_starred = True
            return self._open_repo_into_flow(env, flow, repo_full, tab="releases", target_tag=None)
        if action == "refresh_starred" or not flow.starred_items:
            if not env.auth.token:
                fail_account_required("浏览已星标仓库需要登录 GitHub 账号", reason="missing")
            flow.starred_repo_to_id.clear()
            flow.starred_id_to_repo.clear()
            items, has_more = self._fetch_starred_page(env, flow, page=1)
            flow.starred_items = items
            flow.starred_page = 1
            flow.starred_more = has_more
        flow.rev += 1
        flow.screen = "starred"
        flow.last_extend = None
        return render_starred_repos_view(flow.rev, flow.starred_items, has_more=flow.starred_more)

    def _submit_repo_header_action(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        action: str,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        if action == "change_repo":
            flow.rev += 1
            flow.screen = "input"
            flow.last_extend = None
            return render_repo_input_view(
                flow.rev,
                repo_value=flow.current_repo,
                include_prereleases=flow.include_prereleases,
                from_starred=flow.from_starred,
            )
        if not flow.current_repo:
            solen_plugin.fail("other", "当前未打开任何仓库")
        if action == "refresh_repo":
            return self._open_repo_into_flow(env, flow, flow.current_repo, tab=flow.tab, target_tag=None)

        raw_tab = _as_str(values.get("tab")).strip()
        if raw_tab not in {"releases", "branches", "tags"}:
            solen_plugin.fail("other", f"未知的内容源分栏：{raw_tab}")
        next_tab = cast("BrowseTab", raw_tab)
        flow.tab = next_tab
        flow.screen = "repo"
        if next_tab == "releases":
            if not flow.loaded_releases and flow.releases_api_more:
                owner, repo = flow.current_repo.split("/", 1)
                self._fetch_more_releases_into_flow(env, flow, owner, repo)
            nav_items = build_release_nav_items(flow.loaded_releases, include_prereleases=flow.include_prereleases)
            nav_slice = nav_items[:MAX_LIST_ITEMS]
            flow.emitted_release_nav_ids = [_as_str(it.get("id")) for it in nav_slice]
            flow.release_nav_more = len(nav_items) > len(nav_slice) or flow.releases_api_more
            if flow.selected_release not in flow.emitted_release_nav_ids:
                flow.selected_release = self._pick_initial_release_selection(flow, None)
            return self._rebuild_and_render_releases(env, flow, nav_slice, reuse_releases=False)
        return self._ensure_and_render_refs_tab(env, flow, next_tab)

    def _open_repo_into_flow(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        repo_full: str,
        *,
        tab: BrowseTab,
        target_tag: str | None,
    ) -> dict[str, object]:
        owner, repo = repo_full.split("/", 1)
        flow.current_repo = repo_full
        flow.default_branch = ""
        flow.screen = "repo"
        flow.tab = tab
        flow.loaded_releases.clear()
        flow.seen_release_ids.clear()
        flow.releases_page = 0
        flow.releases_api_more = True
        flow.all_assets_by_id.clear()
        flow.loaded_branches.clear()
        flow.seen_branch_names.clear()
        flow.branches_page = 0
        flow.branches_api_more = True
        flow.loaded_tags.clear()
        flow.seen_tag_names.clear()
        flow.tags_page = 0
        flow.tags_api_more = True
        flow.ref_id_map.clear()
        flow.ref_rows_by_id.clear()
        flow.last_extend = None

        if tab == "branches":
            return self._ensure_and_render_refs_tab(env, flow, "branches")
        if tab == "tags":
            return self._ensure_and_render_refs_tab(env, flow, "tags")

        self._fetch_more_releases_into_flow(env, flow, owner, repo)
        if target_tag:
            self._ensure_target_tag_loaded(env, flow, owner, repo, target_tag)

        nav_items = build_release_nav_items(flow.loaded_releases, include_prereleases=flow.include_prereleases)
        nav_slice = nav_items[:MAX_LIST_ITEMS]
        flow.emitted_release_nav_ids = [_as_str(it.get("id")) for it in nav_slice]
        flow.release_nav_more = len(nav_items) > len(nav_slice) or flow.releases_api_more
        flow.selected_release = self._pick_initial_release_selection(flow, target_tag)
        return self._rebuild_and_render_releases(env, flow, nav_slice, reuse_releases=False)

    def _fetch_more_releases_into_flow(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        owner: str,
        repo: str,
    ) -> list[dict[str, object]]:
        added_visible: list[dict[str, object]] = []
        attempts = 0
        while flow.releases_api_more and attempts < MAX_EMPTY_FILTER_PAGES and not added_visible:
            attempts += 1
            next_page = flow.releases_page + 1
            path = f"/repos/{quote_seg(owner)}/{quote_seg(repo)}/releases?per_page={RELEASES_PER_PAGE}&page={next_page}"
            try:
                raw, _ = self._api_json(path, env.auth, env.proxy, env.ctx)
            except solen_plugin.PluginError as err:
                if err.kind == "unavailable" and next_page == 1:
                    self._raise_repo_or_resource_missing(owner, repo, env.auth, env.proxy, env.ctx)
                raise
            rows = _as_dict_list(raw)
            flow.releases_page = next_page
            flow.releases_api_more = len(rows) == RELEASES_PER_PAGE
            for rel in rows:
                rel_id = _as_int(rel.get("id"))
                if rel_id <= 0 or rel_id in flow.seen_release_ids:
                    continue
                flow.seen_release_ids.add(rel_id)
                flow.loaded_releases.append(rel)
                for asset_row in extract_asset_rows_from_release(f"{owner}/{repo}", rel):
                    flow.all_assets_by_id[asset_row.item_id] = asset_row
                if flow.include_prereleases or not bool(rel.get("prerelease", False)):
                    added_visible.append(rel)
        return added_visible

    def _ensure_target_tag_loaded(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        owner: str,
        repo: str,
        target_tag: str,
    ) -> None:
        if any(_as_str(r.get("tag_name")).strip() == target_tag for r in flow.loaded_releases):
            return
        path = f"/repos/{quote_seg(owner)}/{quote_seg(repo)}/releases/tags/{quote_ref_path(target_tag)}"
        with contextlib.suppress(solen_plugin.PluginError):
            raw, _ = self._api_json(path, env.auth, env.proxy, env.ctx)
            rel = _as_dict(raw)
            rel_id = _as_int(rel.get("id"))
            if rel_id > 0 and rel_id not in flow.seen_release_ids:
                if bool(rel.get("prerelease", False)):
                    flow.include_prereleases = True
                flow.seen_release_ids.add(rel_id)
                flow.loaded_releases.insert(0, rel)
                for asset_row in extract_asset_rows_from_release(f"{owner}/{repo}", rel):
                    flow.all_assets_by_id[asset_row.item_id] = asset_row

    @staticmethod
    def _pick_initial_release_selection(flow: _BrowseFlow, target_tag: str | None) -> str:
        emitted_set = set(flow.emitted_release_nav_ids)
        if target_tag:
            for rel in flow.loaded_releases:
                if _as_str(rel.get("tag_name")).strip() == target_tag:
                    cand_id = str(_as_int(rel.get("id")))
                    if cand_id in emitted_set:
                        return cand_id
        for nav_id in flow.emitted_release_nav_ids:
            if nav_id != ALL_RELEASES_ID:
                return nav_id
        return ALL_RELEASES_ID

    def _submit_select_release(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        selected_id: str,
    ) -> dict[str, object]:
        if flow.screen != "repo" or flow.tab != "releases" or selected_id not in flow.emitted_release_nav_ids:
            solen_plugin.fail("other", "所选发行版本不在已加载列表中，请刷新")
        flow.selected_release = selected_id
        return self._rebuild_and_render_releases(env, flow, [], reuse_releases=True)

    def _submit_apply_release_filter(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        if flow.screen != "repo" or flow.tab != "releases":
            solen_plugin.fail("other", "请先切换至发行版分栏")
        os_val = _as_str(values.get("os")).strip() or "all"
        arch_val = _as_str(values.get("arch")).strip() or "all"
        kind_val = _as_str(values.get("kind")).strip() or "with_source"
        kw_val = _as_str(values.get("keyword")).strip()
        if os_val not in {"all", "macos", "windows", "linux"}:
            solen_plugin.fail("other", f"无效的操作系统筛选值：{os_val}")
        if arch_val not in {"all", "arm64", "x64"}:
            solen_plugin.fail("other", f"无效的架构筛选值：{arch_val}")
        if kind_val not in {"with_source", "packages", "all"}:
            solen_plugin.fail("other", f"无效的资产范围筛选值：{kind_val}")
        flow.os_filter = os_val
        flow.arch_filter = arch_val
        flow.kind_filter = kind_val
        flow.keyword = kw_val
        return self._rebuild_and_render_releases(env, flow, [], reuse_releases=True)

    def _rebuild_and_render_releases(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        release_nav_items: Sequence[dict[str, object]],
        *,
        reuse_releases: bool,
    ) -> dict[str, object]:
        candidates = self._collect_matching_assets(flow)
        if not candidates and flow.selected_release == ALL_RELEASES_ID and flow.releases_api_more:
            owner, repo = flow.current_repo.split("/", 1)
            self._fetch_more_releases_into_flow(env, flow, owner, repo)
            candidates = self._collect_matching_assets(flow)
            if not reuse_releases:
                all_nav = build_release_nav_items(flow.loaded_releases, include_prereleases=flow.include_prereleases)
                release_nav_items = all_nav[:MAX_LIST_ITEMS]
                flow.emitted_release_nav_ids = [_as_str(it.get("id")) for it in release_nav_items]
                flow.release_nav_more = len(all_nav) > len(release_nav_items) or flow.releases_api_more

        flow.filtered_assets = candidates
        flow.emitted_asset_ids = []
        flow.asset_progress = 0
        flow.last_extend = None
        flow.rev += 1

        notice: Mapping[str, str] | None = None
        if not flow.loaded_releases:
            notice = i18n(
                "该仓库暂未发布任何 GitHub Release，可在左侧切换至「分支源码」或「标签源码」下载源码归档。",
                "該儲存庫暫未發佈任何 GitHub Release，可在左側切換至「分支原始碼」或「標籤原始碼」下載原始碼歸檔。",
                "No published GitHub Releases found. Switch to Branches or Tags on the left for source archives.",
            )
        elif not candidates:
            notice = i18n(
                "当前筛选条件下没有匹配的发行版资产，可切换为「全部系统 / 全部架构」或选择「跨版本全部资产」。",
                "目前篩選條件下沒有符合的發行版資產，可切換為「全部系統 / 全部架構」或選擇「跨版本全部資產」。",
                "No release assets match the current filters. Try All OS / All Arch or switch to All loaded versions.",
            )

        emitted: list[str] = []
        view = render_release_assets_view(
            ReleaseBrowseViewSpec(
                req_id=env.ctx.req_id,
                rev=flow.rev,
                current_repo=flow.current_repo,
                from_starred=flow.from_starred,
                release_items=release_nav_items,
                selected_release=flow.selected_release,
                releases_more=flow.release_nav_more,
                reuse_releases=reuse_releases,
                os_filter=flow.os_filter,
                arch_filter=flow.arch_filter,
                kind_filter=flow.kind_filter,
                keyword=flow.keyword,
                candidate_rows=candidates,
                notice=notice,
                emitted_ids=emitted,
            )
        )
        flow.emitted_asset_ids = emitted
        return view

    @staticmethod
    def _collect_matching_assets(flow: _BrowseFlow) -> list[AssetRow]:
        out: list[AssetRow] = []
        seen_ids: set[str] = set()
        flt = AssetFilter(
            os_filter=flow.os_filter,
            arch_filter=flow.arch_filter,
            kind_filter=flow.kind_filter,
            keyword=flow.keyword,
        )
        for rel in flow.loaded_releases:
            if not flow.include_prereleases and bool(rel.get("prerelease", False)):
                continue
            rel_id = _as_int(rel.get("id"))
            if flow.selected_release != ALL_RELEASES_ID and str(rel_id) != flow.selected_release:
                continue
            for row in extract_asset_rows_from_release(flow.current_repo, rel):
                if row.item_id in seen_ids:
                    continue
                target_label = f"{row.display_label} {row.name}".strip() if row.is_source_archive else row.name
                if matches_platform_filter(target_label, flt, is_source_archive=row.is_source_archive):
                    seen_ids.add(row.item_id)
                    out.append(row)
        return out

    # --- branches & tags tabs ---

    def _ensure_and_render_refs_tab(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        tab: Literal["branches", "tags"],
    ) -> dict[str, object]:
        owner, repo = flow.current_repo.split("/", 1)
        if tab == "branches":
            if not flow.default_branch:
                meta = self._fetch_repo_metadata(owner, repo, env.auth, env.proxy, env.ctx)
                if meta is None:
                    self._raise_repo_or_resource_missing(owner, repo, env.auth, env.proxy, env.ctx)
                flow.default_branch = _as_str(_as_dict(meta).get("default_branch")).strip() or "main"
            if not flow.loaded_branches and flow.branches_api_more:
                self._fetch_more_branches_into_flow(env, flow, owner, repo)
        elif not flow.loaded_tags and flow.tags_api_more:
            self._fetch_more_tags_into_flow(env, flow, owner, repo)
        return self._rebuild_and_render_refs(env, flow, tab)

    def _fetch_more_branches_into_flow(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        owner: str,
        repo: str,
    ) -> None:
        if not flow.branches_api_more:
            return
        q_owner, q_repo = quote_seg(owner), quote_seg(repo)
        if flow.branches_page == 0 and flow.default_branch:
            with contextlib.suppress(solen_plugin.PluginError):
                def_raw, _ = self._api_json(
                    f"/repos/{q_owner}/{q_repo}/branches/{quote_ref_path(flow.default_branch)}",
                    env.auth,
                    env.proxy,
                    env.ctx,
                )
                def_obj = _as_dict(def_raw)
                def_name = _as_str(def_obj.get("name")).strip()
                if def_name and def_name not in flow.seen_branch_names:
                    flow.seen_branch_names.add(def_name)
                    flow.loaded_branches.append(def_obj)

        next_page = flow.branches_page + 1
        raw, _ = self._api_json(
            f"/repos/{q_owner}/{q_repo}/branches?per_page={REFS_PER_PAGE}&page={next_page}",
            env.auth,
            env.proxy,
            env.ctx,
        )
        rows = _as_dict_list(raw)
        flow.branches_page = next_page
        flow.branches_api_more = len(rows) == REFS_PER_PAGE
        for br in rows:
            bname = _as_str(br.get("name")).strip()
            if not bname or bname in flow.seen_branch_names:
                continue
            flow.seen_branch_names.add(bname)
            if bname == flow.default_branch:
                flow.loaded_branches.insert(0, br)
            else:
                flow.loaded_branches.append(br)

    def _fetch_more_tags_into_flow(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        owner: str,
        repo: str,
    ) -> None:
        if not flow.tags_api_more:
            return
        next_page = flow.tags_page + 1
        path = f"/repos/{quote_seg(owner)}/{quote_seg(repo)}/tags?per_page={REFS_PER_PAGE}&page={next_page}"
        try:
            raw, _ = self._api_json(path, env.auth, env.proxy, env.ctx)
        except solen_plugin.PluginError as err:
            if err.kind == "unavailable" and next_page == 1:
                self._raise_repo_or_resource_missing(owner, repo, env.auth, env.proxy, env.ctx)
            raise
        rows = _as_dict_list(raw)
        flow.tags_page = next_page
        flow.tags_api_more = len(rows) == REFS_PER_PAGE
        for tag in rows:
            tname = _as_str(tag.get("name")).strip()
            if not tname or tname in flow.seen_tag_names:
                continue
            flow.seen_tag_names.add(tname)
            flow.loaded_tags.append(tag)

    def _submit_apply_ref_filter(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        if flow.screen != "repo" or flow.tab not in {"branches", "tags"}:
            solen_plugin.fail("other", "当前不在分支或标签源码分栏")
        fmt_val = _as_str(values.get("archive_fmt")).strip() or "zip"
        if fmt_val not in {"zip", "tar.gz", "all"}:
            solen_plugin.fail("other", f"无效的归档格式：{fmt_val}")
        flow.ref_archive_fmt = fmt_val
        flow.ref_keyword = _as_str(values.get("keyword")).strip()
        ref_tab: Literal["branches", "tags"] = "branches" if flow.tab == "branches" else "tags"
        return self._rebuild_and_render_refs(env, flow, ref_tab)

    def _rebuild_and_render_refs(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        tab: Literal["branches", "tags"],
    ) -> dict[str, object]:
        candidates = self._collect_matching_refs(flow, tab)
        api_more = flow.branches_api_more if tab == "branches" else flow.tags_api_more
        attempts = 0
        owner, repo = flow.current_repo.split("/", 1)
        while not candidates and api_more and attempts < MAX_EMPTY_FILTER_PAGES:
            attempts += 1
            if tab == "branches":
                self._fetch_more_branches_into_flow(env, flow, owner, repo)
                api_more = flow.branches_api_more
            else:
                self._fetch_more_tags_into_flow(env, flow, owner, repo)
                api_more = flow.tags_api_more
            candidates = self._collect_matching_refs(flow, tab)

        flow.filtered_ref_rows = candidates
        flow.emitted_ref_ids = []
        flow.ref_progress = 0
        flow.last_extend = None
        flow.rev += 1

        raw_source = flow.loaded_branches if tab == "branches" else flow.loaded_tags
        notice: Mapping[str, str] | None = None
        if not raw_source:
            notice = (
                i18n("该仓库暂无分支记录。", "該儲存庫暫無分支記錄。", "No branches found in this repository.")
                if tab == "branches"
                else i18n("该仓库暂无 Git 标签。", "該儲存庫暫無 Git 標籤。", "No Git tags found in this repository.")
            )
        elif not candidates:
            notice = i18n(
                "没有匹配该关键词的源码归档，请调整筛选关键词。",
                "沒有符合該關鍵字的原始碼歸檔，請調整篩選關鍵字。",
                "No source archives match the keyword.",
            )

        emitted: list[str] = []
        view = render_ref_archives_view(
            RefBrowseViewSpec(
                req_id=env.ctx.req_id,
                rev=flow.rev,
                current_repo=flow.current_repo,
                tab=tab,
                from_starred=flow.from_starred,
                archive_fmt=flow.ref_archive_fmt,
                keyword=flow.ref_keyword,
                candidate_rows=candidates,
                api_more=api_more,
                notice=notice,
                emitted_ids=emitted,
            )
        )
        flow.emitted_ref_ids = emitted
        return view

    @staticmethod
    def _collect_matching_refs(flow: _BrowseFlow, tab: Literal["branches", "tags"]) -> list[RefArchiveRow]:
        ref_kind: Literal["branch", "tag"] = "branch" if tab == "branches" else "tag"
        source_objs = flow.loaded_branches if tab == "branches" else flow.loaded_tags
        exts: tuple[Literal["zip", "tar.gz"], ...] = (
            ("zip", "tar.gz")
            if flow.ref_archive_fmt == "all"
            else (("tar.gz",) if flow.ref_archive_fmt == "tar.gz" else ("zip",))
        )
        kw_lower = flow.ref_keyword.lower()
        rows: list[RefArchiveRow] = []
        for obj in source_objs:
            ref_name = _as_str(obj.get("name")).strip()
            if not ref_name or (kw_lower and kw_lower not in ref_name.lower()):
                continue
            sha = _as_str(_as_dict(obj.get("commit")).get("sha")).strip()[:SHORT_SHA_LEN]
            is_def = tab == "branches" and ref_name == flow.default_branch
            is_prot = tab == "branches" and bool(obj.get("protected", False))
            for ext in exts:
                map_key = (ref_kind, ref_name, ext)
                item_id = flow.ref_id_map.get(map_key)
                if item_id is None:
                    item_id = f"r{len(flow.ref_id_map) + 1}"
                    flow.ref_id_map[map_key] = item_id
                row = RefArchiveRow(
                    item_id=item_id,
                    repo=flow.current_repo,
                    ref_kind=ref_kind,
                    ref_name=ref_name,
                    archive_ext=ext,
                    short_sha=sha,
                    is_default=is_def,
                    is_protected=is_prot,
                )
                flow.ref_rows_by_id[item_id] = row
                rows.append(row)
        return rows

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
        if key in {"assets", "ref_archives"}:
            if not isinstance(progress, int) or isinstance(progress, bool) or progress < 0:
                solen_plugin.fail("other", "多选列表加载进度无效")
        elif progress is not None:
            solen_plugin.fail("other", "导航列表不应携带 progress 参数")

        if flow.last_extend is not None and flow.last_extend[:3] == (key, offset, progress):
            return flow.last_extend[3]

        if key == "starred_repo":
            batch = self._extend_starred_nav(env, flow, offset)
        elif key == "release":
            batch = self._extend_release_nav(env, flow, offset)
        elif key == "assets":
            batch = self._extend_assets_multi_list(env, flow, offset, cast("int", progress))
        elif key == "ref_archives":
            batch = self._extend_refs_multi_list(env, flow, offset, cast("int", progress))
        else:
            solen_plugin.fail("other", f"不支持增量加载的列表键：{key}")

        flow.last_extend = (key, offset, progress, batch)
        return batch

    def _extend_starred_nav(self, env: _ReqEnv, flow: _BrowseFlow, offset: int) -> dict[str, object]:
        if flow.screen != "starred" or not flow.starred_more or len(flow.starred_items) != offset:
            solen_plugin.fail("other", "星标仓库列表位置已变更，请刷新")
        existing_ids = {_as_str(it.get("id")) for it in flow.starred_items}
        items: list[dict[str, object]] = []
        while flow.starred_more and not items:
            next_page = flow.starred_page + 1
            raw_items, has_more = self._fetch_starred_page(env, flow, page=next_page)
            flow.starred_page = next_page
            flow.starred_more = has_more
            for it in raw_items:
                iid = _as_str(it.get("id"))
                if iid and iid not in existing_ids:
                    existing_ids.add(iid)
                    items.append(it)
                    if len(items) >= MAX_LIST_ITEMS:
                        flow.starred_more = True
                        break
        flow.starred_items.extend(items)
        return {"items": items, "more": flow.starred_more}

    def _extend_release_nav(self, env: _ReqEnv, flow: _BrowseFlow, offset: int) -> dict[str, object]:
        if (
            flow.screen != "repo"
            or flow.tab != "releases"
            or not flow.release_nav_more
            or len(flow.emitted_release_nav_ids) != offset
        ):
            solen_plugin.fail("other", "版本列表位置已变更，请刷新")
        owner, repo = flow.current_repo.split("/", 1)
        emitted_set = set(flow.emitted_release_nav_ids)

        all_nav = build_release_nav_items(flow.loaded_releases, include_prereleases=flow.include_prereleases)
        pending = [it for it in all_nav if _as_str(it.get("id")) not in emitted_set]
        if not pending and flow.releases_api_more:
            self._fetch_more_releases_into_flow(env, flow, owner, repo)
            all_nav = build_release_nav_items(flow.loaded_releases, include_prereleases=flow.include_prereleases)
            pending = [it for it in all_nav if _as_str(it.get("id")) not in emitted_set]

        batch_items = pending[:MAX_LIST_ITEMS]
        flow.emitted_release_nav_ids.extend(_as_str(it.get("id")) for it in batch_items)
        has_more = (len(pending) > len(batch_items) or flow.releases_api_more) and bool(batch_items)
        flow.release_nav_more = has_more
        return {"items": batch_items, "more": has_more}

    def _extend_assets_multi_list(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        offset: int,
        progress: int,
    ) -> dict[str, object]:
        if (
            flow.screen != "repo"
            or flow.tab != "releases"
            or progress != flow.asset_progress
            or len(flow.emitted_asset_ids) != offset
        ):
            solen_plugin.fail("other", "资产列表已更新，请重新筛选")

        show_tag = flow.selected_release == ALL_RELEASES_ID
        if offset >= len(flow.filtered_assets) and show_tag and flow.releases_api_more:
            owner, repo = flow.current_repo.split("/", 1)
            self._fetch_more_releases_into_flow(env, flow, owner, repo)
            emitted_set = set(flow.emitted_asset_ids)
            for row in self._collect_matching_assets(flow):
                if row.item_id not in emitted_set and all(x.item_id != row.item_id for x in flow.filtered_assets):
                    flow.filtered_assets.append(row)

        remaining_rows = flow.filtered_assets[offset:]
        items, consumed = slice_asset_batch(remaining_rows, budget=EXTEND_BUDGET_BYTES, show_tag=show_tag)
        flow.emitted_asset_ids.extend(row.item_id for row in remaining_rows[:consumed])
        has_more = (offset + consumed < len(flow.filtered_assets)) or (show_tag and flow.releases_api_more)
        flow.asset_progress += 1
        if flow.asset_progress >= MAX_MEDIA_BATCHES and has_more:
            solen_plugin.fail("changed", "跨版本资产过多，请按指定版本或关键词缩小筛选范围")
        return {"items": items, "more": has_more}

    def _extend_refs_multi_list(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        offset: int,
        progress: int,
    ) -> dict[str, object]:
        if (
            flow.screen != "repo"
            or flow.tab not in {"branches", "tags"}
            or progress != flow.ref_progress
            or len(flow.emitted_ref_ids) != offset
        ):
            solen_plugin.fail("other", "源码归档列表已更新，请重新筛选")

        tab: Literal["branches", "tags"] = "branches" if flow.tab == "branches" else "tags"
        api_more = flow.branches_api_more if tab == "branches" else flow.tags_api_more
        if offset >= len(flow.filtered_ref_rows) and api_more:
            owner, repo = flow.current_repo.split("/", 1)
            if tab == "branches":
                self._fetch_more_branches_into_flow(env, flow, owner, repo)
                api_more = flow.branches_api_more
            else:
                self._fetch_more_tags_into_flow(env, flow, owner, repo)
                api_more = flow.tags_api_more
            emitted_set = set(flow.emitted_ref_ids)
            for row in self._collect_matching_refs(flow, tab):
                if row.item_id not in emitted_set and all(x.item_id != row.item_id for x in flow.filtered_ref_rows):
                    flow.filtered_ref_rows.append(row)

        remaining_rows = flow.filtered_ref_rows[offset:]
        items, consumed = slice_ref_batch(remaining_rows, budget=EXTEND_BUDGET_BYTES)
        flow.emitted_ref_ids.extend(row.item_id for row in remaining_rows[:consumed])
        has_more = (offset + consumed < len(flow.filtered_ref_rows)) or api_more
        flow.ref_progress += 1
        if flow.ref_progress >= MAX_MEDIA_BATCHES and has_more:
            solen_plugin.fail("changed", "源码归档条目过多，请使用关键词缩小筛选范围")
        return {"items": items, "more": has_more}

    def _submit_import_assets(
        self,
        env: _ReqEnv,
        flow: _BrowseFlow,
        picked_raw: Sequence[object],
    ) -> dict[str, object]:
        emitted_set = set(flow.emitted_asset_ids)
        picked_ids = _validate_picked_ids(picked_raw, emitted_set)

        rel_by_id = {_as_int(r.get("id")): r for r in flow.loaded_releases}
        entries: list[dict[str, object]] = []
        for item_id in picked_ids:
            row = flow.all_assets_by_id.get(item_id)
            if row is None:
                solen_plugin.fail("changed", "所选资产元数据已变更，请刷新后重试")
            if row.is_source_archive:
                entries.append(
                    {
                        "id": single_line(f"{row.repo}:{row.item_id}", MAX_LABEL_BYTES),
                        "title": single_line(row.name, MAX_LABEL_BYTES),
                        "url": row.browser_download_url,
                    }
                )
                continue

            rel_obj = rel_by_id.get(row.release_id)
            is_draft = bool(rel_obj.get("draft", False)) if rel_obj is not None else False
            entry_url = (
                row.browser_download_url
                if (row.browser_download_url and not is_draft)
                else f"{GITHUB_WEB_BASE}/{row.repo}/releases/assets/{row.asset_id}"
            )
            checksum = row.native_digest
            if checksum is None and rel_obj is not None:
                raw_assets = _as_dict_list(rel_obj.get("assets"))
                checksum = self._lookup_release_checksum(row.repo, row.release_id, raw_assets, row.name, env)

            entry: dict[str, object] = {
                "id": single_line(f"{row.repo}:asset:{row.asset_id}", MAX_LABEL_BYTES),
                "title": single_line(row.name, MAX_LABEL_BYTES),
                "url": entry_url,
            }
            if row.size > 0:
                entry["size"] = row.size
            if checksum:
                entry["expected_checksum"] = checksum
            entries.append(entry)
        return {"entries": entries}

    @staticmethod
    def _submit_import_refs(flow: _BrowseFlow, picked_raw: Sequence[object]) -> dict[str, object]:
        emitted_set = set(flow.emitted_ref_ids)
        picked_ids = _validate_picked_ids(picked_raw, emitted_set)
        entries: list[dict[str, object]] = []
        for item_id in picked_ids:
            row = flow.ref_rows_by_id.get(item_id)
            if row is None:
                solen_plugin.fail("changed", "所选分支或标签条目已变更，请刷新后重试")
            entries.append(
                {
                    "id": single_line(
                        f"{row.repo}:{row.ref_kind}:{row.ref_name}:{row.archive_ext}",
                        MAX_LABEL_BYTES,
                    ),
                    "title": single_line(row.archive_filename, MAX_LABEL_BYTES),
                    "url": row.download_url,
                }
            )
        return {"entries": entries}

    # --- resolve / download / cleanup ---

    def handle_resolve(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """解析 GitHub 仓库根主页、Release、分支/Tag 源码、`/tree/` 目录及 `/blob/` 单文件（含 Git LFS）。"""
        raw_url = _as_str(req.get("url")).strip()
        parsed = parse_github_url(raw_url)
        env = self._make_env(ctx, req)
        ctx.stage("extracting")

        handlers: dict[UrlKind, Callable[[ParsedGitHubUrl, _ReqEnv], dict[str, object]]] = {
            "repo_root": self._resolve_repo_root,
            "release_download": self._resolve_release_download,
            "release_asset": self._resolve_release_asset_id,
            "source_archive": self._resolve_source_archive,
            "tags_list": lambda p, e: resolve_tags_list(self._content_hooks(e), p.owner, p.repo),
            "tree_path": self._resolve_tree_path,
            "blob_or_raw": lambda p, e: resolve_blob_or_raw(self._content_hooks(e), p.owner, p.repo, p.raw_segments),
        }
        handler = handlers.get(parsed.kind, self._resolve_release_collection)
        return handler(parsed, env)

    def _resolve_repo_root(self, parsed: ParsedGitHubUrl, env: _ReqEnv) -> dict[str, object]:
        meta = self._fetch_repo_metadata(parsed.owner, parsed.repo, env.auth, env.proxy, env.ctx)
        if meta is None:
            self._raise_repo_or_resource_missing(parsed.owner, parsed.repo, env.auth, env.proxy, env.ctx)
        default_branch = _as_str(_as_dict(meta).get("default_branch")).strip() or "main"

        q_owner, q_repo = quote_seg(parsed.owner), quote_seg(parsed.repo)
        rel_obj: dict[str, object] | None = None
        try:
            raw_rel, _ = self._api_json(f"/repos/{q_owner}/{q_repo}/releases/latest", env.auth, env.proxy, env.ctx)
            rel_obj = _as_dict(raw_rel)
        except solen_plugin.PluginError as err:
            if err.kind != "unavailable":
                raise

        if rel_obj is None:
            return self._resolve_source_archive(
                ParsedGitHubUrl(
                    kind="source_archive",
                    owner=parsed.owner,
                    repo=parsed.repo,
                    archive_format="zipball",
                    archive_ref=default_branch,
                ),
                env,
            )

        entries = self._build_release_entries(parsed.full_repo, rel_obj, env, include_tag_source_zip=False)
        entries.append(
            {
                "id": single_line(f"{parsed.full_repo}:branch:{default_branch}:zip", MAX_LABEL_BYTES),
                "title": single_line(f"{parsed.repo}-{safe_ref_filename(default_branch)}.zip", MAX_LABEL_BYTES),
                "url": f"{GITHUB_WEB_BASE}/{parsed.full_repo}/archive/refs/heads/{quote_ref_path(default_branch)}.zip",
            }
        )
        return {"entries": entries}

    def _resolve_tree_path(self, parsed: ParsedGitHubUrl, env: _ReqEnv) -> dict[str, object]:
        hooks = self._content_hooks(env)
        ref, subpath = split_ref_and_path(hooks, parsed.owner, parsed.repo, parsed.raw_segments, require_subpath=False)
        if not subpath:
            return self._resolve_source_archive(
                ParsedGitHubUrl(
                    kind="source_archive",
                    owner=parsed.owner,
                    repo=parsed.repo,
                    archive_format="zipball",
                    archive_ref=ref,
                ),
                env,
            )
        return resolve_directory_contents(hooks, parsed.owner, parsed.repo, ref, subpath)

    def _resolve_release_download(self, parsed: ParsedGitHubUrl, env: _ReqEnv) -> dict[str, object]:
        q_owner, q_repo = quote_seg(parsed.owner), quote_seg(parsed.repo)
        tag_path = f"/repos/{q_owner}/{q_repo}/releases/tags/{quote_ref_path(parsed.tag)}"
        try:
            raw_rel, _ = self._api_json(tag_path, env.auth, env.proxy, env.ctx)
        except solen_plugin.PluginError as err:
            if err.kind == "unavailable":
                self._raise_repo_or_resource_missing(parsed.owner, parsed.repo, env.auth, env.proxy, env.ctx)
            raise

        rel_obj = _as_dict(raw_rel)
        assets = _as_dict_list(rel_obj.get("assets"))
        matched = next((a for a in assets if _as_str(a.get("name")).strip() == parsed.asset_name), None)
        if matched is None:
            solen_plugin.fail("unavailable", f"发行版 {parsed.tag} 中不存在名为 {parsed.asset_name} 的资产")

        checksum = self._resolve_asset_checksum(parsed.full_repo, rel_obj, matched, env)
        return self._build_single_asset_resolution(parsed.full_repo, matched, checksum, env)

    def _resolve_release_asset_id(self, parsed: ParsedGitHubUrl, env: _ReqEnv) -> dict[str, object]:
        q_owner, q_repo = quote_seg(parsed.owner), quote_seg(parsed.repo)
        meta_path = f"/repos/{q_owner}/{q_repo}/releases/assets/{parsed.asset_id}"
        try:
            raw_asset, _ = self._api_json(meta_path, env.auth, env.proxy, env.ctx)
        except solen_plugin.PluginError as err:
            if err.kind == "unavailable":
                self._raise_repo_or_resource_missing(parsed.owner, parsed.repo, env.auth, env.proxy, env.ctx)
            raise

        asset_obj = _as_dict(raw_asset)
        checksum = extract_asset_digest(asset_obj)
        if checksum is None:
            asset_name = _as_str(asset_obj.get("name")).strip()
            browser_url = _as_str(asset_obj.get("browser_download_url")).strip()
            rel_obj = self._try_fetch_parent_release_from_browser_url(parsed, browser_url, env)
            if rel_obj is not None and asset_name:
                checksum = self._resolve_asset_checksum(parsed.full_repo, rel_obj, asset_obj, env)
        return self._build_single_asset_resolution(parsed.full_repo, asset_obj, checksum, env)

    def _try_fetch_parent_release_from_browser_url(
        self,
        parsed: ParsedGitHubUrl,
        browser_url: str,
        env: _ReqEnv,
    ) -> dict[str, object] | None:
        if not browser_url:
            return None
        with contextlib.suppress(solen_plugin.PluginError):
            dl_parsed = parse_github_url(browser_url)
            if dl_parsed.kind == "release_download" and dl_parsed.tag:
                path = (
                    f"/repos/{quote_seg(parsed.owner)}/{quote_seg(parsed.repo)}"
                    f"/releases/tags/{quote_ref_path(dl_parsed.tag)}"
                )
                raw_rel, _ = self._api_json(path, env.auth, env.proxy, env.ctx)
                return _as_dict(raw_rel)
        return None

    def _build_single_asset_resolution(
        self,
        repo_full: str,
        asset_obj: Mapping[str, object],
        checksum: str | None,
        env: _ReqEnv,
    ) -> dict[str, object]:
        owner, repo = repo_full.split("/", 1)
        aid = _as_int(asset_obj.get("id"))
        asset_name = _as_str(asset_obj.get("name")).strip() or f"asset-{aid}"
        size = _as_int(asset_obj.get("size"))
        browser_url = _as_str(asset_obj.get("browser_download_url")).strip()

        if not env.auth.token and browser_url and browser_url.lower().startswith("https://"):
            return build_safe_redirect(browser_url, expected_checksum=checksum)

        api_url = (
            _as_str(asset_obj.get("url")).strip()
            or f"{GITHUB_API_BASE}/repos/{quote_seg(owner)}/{quote_seg(repo)}/releases/assets/{aid}"
        )
        presigned = self._exchange_octet_stream_redirect(api_url, env, accept="application/octet-stream")
        if presigned is not None and presigned.lower().startswith("https://"):
            return build_safe_redirect(
                presigned,
                expected_checksum=checksum,
                secret_token=env.auth.token,
            )

        canonical_url = f"{GITHUB_WEB_BASE}/{repo_full}/releases/assets/{aid}"
        ext = _sanitize_ext(asset_name)
        title = asset_name[: -(len(ext) + 1)] if (ext and asset_name.lower().endswith(f".{ext}")) else asset_name
        fmt: dict[str, object] = {
            "id": str(aid),
            "url": canonical_url,
            "video": "none",
            "audio": "none",
            "protocol": "http",
            "download": "plugin",
        }
        if ext is not None:
            fmt["ext"] = ext
        if size > 0:
            fmt["size"] = {"bytes": size, "exact": True}
        media: dict[str, object] = {
            "id": f"{repo_full}:asset:{aid}",
            "title": title or asset_name,
            "page_url": canonical_url,
            "formats": [fmt],
        }
        if checksum:
            media["expected_checksum"] = checksum
        return {"media": media}

    def _exchange_octet_stream_redirect(
        self,
        api_url: str,
        env: _ReqEnv,
        *,
        accept: str,
    ) -> str | None:
        transport = self._transport_factory()
        resp = transport.request(
            HttpRequest(
                url=api_url,
                headers=self._api_headers(env.auth.token, accept=accept),
                proxy=env.proxy,
                follow_redirects=False,
                max_bytes=65536,
                secrets=(env.auth.token,) if env.auth.token else (),
            ),
            ctx=env.ctx,
        )
        if resp.status in REDIRECT_STATUSES:
            loc = resp.header("location").strip()
            if loc:
                return urllib.parse.urljoin(api_url, loc)
        if resp.status == HTTP_OK:
            return None
        self._raise_for_github_status(resp, env.auth)
        return None

    def _resolve_source_archive(self, parsed: ParsedGitHubUrl, env: _ReqEnv) -> dict[str, object]:
        q_owner, q_repo = quote_seg(parsed.owner), quote_seg(parsed.repo)
        ref_suffix = f"/{quote_ref_path(parsed.archive_ref)}" if parsed.archive_ref else ""
        api_url = f"{GITHUB_API_BASE}/repos/{q_owner}/{q_repo}/{parsed.archive_format}{ref_suffix}"
        transport = self._transport_factory()
        resp = transport.request(
            HttpRequest(
                url=api_url,
                headers=self._api_headers(env.auth.token),
                proxy=env.proxy,
                follow_redirects=False,
                max_bytes=65536,
                secrets=(env.auth.token,) if env.auth.token else (),
            ),
            ctx=env.ctx,
        )
        if resp.status in REDIRECT_STATUSES:
            loc = resp.header("location").strip()
            if loc:
                resolved_loc = urllib.parse.urljoin(api_url, loc)
                return build_safe_redirect(resolved_loc, secret_token=env.auth.token)
        if resp.status in {HTTP_NOT_FOUND, HTTP_GONE}:
            self._raise_repo_or_resource_missing(parsed.owner, parsed.repo, env.auth, env.proxy, env.ctx)
        self._raise_for_github_status(resp, env.auth)
        return solen_plugin.fail("other", "未能获取 GitHub 源码归档下载地址")

    def _resolve_release_collection(self, parsed: ParsedGitHubUrl, env: _ReqEnv) -> dict[str, object]:
        rel_obj = self._fetch_target_release(parsed, env)
        raw_assets = _as_dict_list(rel_obj.get("assets"))
        valid_assets = [a for a in raw_assets if _as_int(a.get("id")) > 0 and bool(_as_str(a.get("name")).strip())]
        primary_assets = [a for a in valid_assets if not is_sidecar_or_checksum_asset(_as_str(a.get("name")))]
        tag = _as_str(rel_obj.get("tag_name")).strip()

        if not valid_assets:
            if tag:
                return self._resolve_source_archive(
                    ParsedGitHubUrl(
                        kind="source_archive",
                        owner=parsed.owner,
                        repo=parsed.repo,
                        archive_format="zipball",
                        archive_ref=tag,
                    ),
                    env,
                )
            solen_plugin.fail("unavailable", f"仓库 {parsed.full_repo} 的目标发行版不包含可下载资产")

        if len(valid_assets) == 1 and len(primary_assets) == 1:
            only = primary_assets[0]
            checksum = self._resolve_asset_checksum(parsed.full_repo, rel_obj, only, env)
            return self._build_single_asset_resolution(parsed.full_repo, only, checksum, env)

        entries = self._build_release_entries(parsed.full_repo, rel_obj, env, include_tag_source_zip=True)
        return {"entries": entries}

    def _build_release_entries(
        self,
        repo_full: str,
        rel_obj: Mapping[str, object],
        env: _ReqEnv,
        *,
        include_tag_source_zip: bool,
    ) -> list[dict[str, object]]:
        raw_assets = _as_dict_list(rel_obj.get("assets"))
        valid_assets = [a for a in raw_assets if _as_int(a.get("id")) > 0 and bool(_as_str(a.get("name")).strip())]
        primary_assets = [a for a in valid_assets if not is_sidecar_or_checksum_asset(_as_str(a.get("name")))]
        chosen_assets = primary_assets or valid_assets

        is_draft = bool(rel_obj.get("draft", False))
        entries: list[dict[str, object]] = []
        for asset in chosen_assets:
            aid = _as_int(asset.get("id"))
            name = _as_str(asset.get("name")).strip()
            size = _as_int(asset.get("size"))
            dl_url = _as_str(asset.get("browser_download_url")).strip()
            entry_url = dl_url if (dl_url and not is_draft) else f"{GITHUB_WEB_BASE}/{repo_full}/releases/assets/{aid}"
            checksum = self._resolve_asset_checksum(repo_full, rel_obj, asset, env)
            entry: dict[str, object] = {
                "id": single_line(f"{repo_full}:asset:{aid}", MAX_LABEL_BYTES),
                "title": single_line(name, MAX_LABEL_BYTES),
                "url": entry_url,
            }
            if size > 0:
                entry["size"] = size
            if checksum:
                entry["expected_checksum"] = checksum
            entries.append(entry)

        tag = _as_str(rel_obj.get("tag_name")).strip()
        if include_tag_source_zip and tag and not is_draft:
            repo_short = repo_full.split("/", 1)[-1]
            entries.append(
                {
                    "id": single_line(f"{repo_full}:tag:{tag}:zip", MAX_LABEL_BYTES),
                    "title": single_line(f"{repo_short}-{safe_ref_filename(tag)}.zip", MAX_LABEL_BYTES),
                    "url": f"{GITHUB_WEB_BASE}/{repo_full}/archive/refs/tags/{quote_ref_path(tag)}.zip",
                }
            )
        return entries

    def _fetch_target_release(self, parsed: ParsedGitHubUrl, env: _ReqEnv) -> dict[str, object]:
        q_owner, q_repo = quote_seg(parsed.owner), quote_seg(parsed.repo)
        inc_pre = self._default_prereleases(env.ctx)

        if parsed.kind == "release_tag":
            path = f"/repos/{q_owner}/{q_repo}/releases/tags/{quote_ref_path(parsed.tag)}"
            return self._fetch_single_release_or_missing(parsed, path, env)

        if parsed.kind == "release_id":
            path = f"/repos/{q_owner}/{q_repo}/releases/{parsed.release_id}"
            return self._fetch_single_release_or_missing(parsed, path, env)

        if parsed.kind == "release_latest" and not inc_pre:
            try:
                return self._fetch_single_release_or_missing(parsed, f"/repos/{q_owner}/{q_repo}/releases/latest", env)
            except solen_plugin.PluginError as err:
                if err.kind != "unavailable":
                    raise

        list_path = f"/repos/{q_owner}/{q_repo}/releases?per_page={RELEASES_PER_PAGE}&page=1"
        try:
            raw_list, _ = self._api_json(list_path, env.auth, env.proxy, env.ctx)
        except solen_plugin.PluginError as err:
            if err.kind == "unavailable":
                self._raise_repo_or_resource_missing(parsed.owner, parsed.repo, env.auth, env.proxy, env.ctx)
            raise

        releases = _as_dict_list(raw_list)
        return _pick_release_from_list(releases, parsed.full_repo, include_prereleases=inc_pre)

    def _fetch_single_release_or_missing(
        self,
        parsed: ParsedGitHubUrl,
        path: str,
        env: _ReqEnv,
    ) -> dict[str, object]:
        try:
            raw, _ = self._api_json(path, env.auth, env.proxy, env.ctx)
        except solen_plugin.PluginError as err:
            if err.kind == "unavailable":
                self._raise_repo_or_resource_missing(parsed.owner, parsed.repo, env.auth, env.proxy, env.ctx)
            raise
        return _as_dict(raw)

    def handle_download(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """在插件沙盒内执行带 `.part` 断点续传、限速、取消及 SHA-256 核验的流式下载。"""
        out_dir_raw = _as_str(req.get("dir")).strip()
        out_name = _as_str(req.get("name")).strip()
        raw_url = _as_str(req.get("url")).strip()
        if not out_dir_raw or not out_name:
            solen_plugin.fail("other", "download 请求缺少输出目录或文件名")

        parsed = parse_github_url(raw_url)
        env = self._make_env(ctx, req)
        dl_url, headers, expected_size, expected_sha = self._prepare_plugin_download(parsed, req, env)

        ctx.stage("downloading")
        transport = self._transport_factory()
        transport.download_to_file(
            StreamDownloadSpec(
                url=dl_url,
                dest_dir=Path(out_dir_raw),
                dest_name=out_name,
                headers=headers,
                proxy=env.proxy,
                expected_size=expected_size,
                expected_sha256=expected_sha,
                secrets=(env.auth.token,) if env.auth.token else (),
            ),
            ctx=ctx,
        )
        return {}

    def _prepare_plugin_download(
        self,
        parsed: ParsedGitHubUrl,
        req: Mapping[str, object],
        env: _ReqEnv,
    ) -> tuple[str, dict[str, str], int | None, str | None]:
        if parsed.kind == "blob_or_raw":
            return prepare_blob_plugin_stream(
                self._content_hooks(env),
                parsed.owner,
                parsed.repo,
                parsed.raw_segments,
            )

        fmt = _as_dict(req.get("format"))
        fmt_id = _as_str(fmt.get("id")).strip()
        q_owner, q_repo = quote_seg(parsed.owner), quote_seg(parsed.repo)

        asset_obj: dict[str, object] | None = None
        rel_obj: dict[str, object] | None = None
        if parsed.kind == "release_asset" or DIGITS_RE.match(fmt_id):
            aid = parsed.asset_id if parsed.kind == "release_asset" else int(fmt_id)
            raw_asset, _ = self._api_json(
                f"/repos/{q_owner}/{q_repo}/releases/assets/{aid}", env.auth, env.proxy, env.ctx
            )
            asset_obj = _as_dict(raw_asset)
        elif parsed.kind == "release_download":
            raw_rel, _ = self._api_json(
                f"/repos/{q_owner}/{q_repo}/releases/tags/{quote_ref_path(parsed.tag)}",
                env.auth,
                env.proxy,
                env.ctx,
            )
            rel_obj = _as_dict(raw_rel)
            assets = _as_dict_list(rel_obj.get("assets"))
            asset_obj = next((a for a in assets if _as_str(a.get("name")).strip() == parsed.asset_name), None)
            if asset_obj is None:
                solen_plugin.fail("unavailable", f"发行版 {parsed.tag} 中不存在资产 {parsed.asset_name}")
        elif parsed.kind == "source_archive":
            ref_suffix = f"/{quote_ref_path(parsed.archive_ref)}" if parsed.archive_ref else ""
            dl_url = f"{GITHUB_API_BASE}/repos/{q_owner}/{q_repo}/{parsed.archive_format}{ref_suffix}"
            return dl_url, self._api_headers(env.auth.token), None, None
        else:
            solen_plugin.fail("unsupported", "download 仅支持单个发行版资产、仓库文件或源码归档链接")

        aid = _as_int(asset_obj.get("id"))
        raw_size = _as_int(asset_obj.get("size"))
        expected_size = raw_size if raw_size > 0 else None
        checksum = self._resolve_asset_checksum(parsed.full_repo, rel_obj, asset_obj, env)
        browser_url = _as_str(asset_obj.get("browser_download_url")).strip()
        if not env.auth.token and browser_url:
            return browser_url, {"User-Agent": USER_AGENT}, expected_size, checksum
        api_url = (
            _as_str(asset_obj.get("url")).strip() or f"{GITHUB_API_BASE}/repos/{q_owner}/{q_repo}/releases/assets/{aid}"
        )
        return api_url, self._api_headers(env.auth.token, accept="application/octet-stream"), expected_size, checksum

    def handle_cleanup(self, ctx: solen_plugin.Context, _req: Mapping[str, object]) -> dict[str, object]:
        """清理插件专属缓存目录下的临时文件（任务暂存目录由宿主统一回收）。"""
        cache_root = Path(ctx.cache_dir or self._cache_dir)
        if cache_root.is_dir():
            for tmp_file in cache_root.glob("*.tmp"):
                with contextlib.suppress(OSError):
                    tmp_file.unlink()
        return {}

    # --- 协议第 3 版：generic / claims ---

    def _make_generic_hooks(self, env: _ReqEnv) -> _GhGenericHooks:
        def _api_call(path_or_url: str) -> tuple[object, Mapping[str, str]]:
            data, resp = self._api_json(path_or_url, env.auth, env.proxy, env.ctx)
            return data, resp.headers

        def _require_account() -> None:
            if not env.auth.token:
                fail_account_required("请先登录 GitHub 账号以查看个人列表", reason="missing")

        def _lookup_sum(
            full_repo: str,
            release_id: int,
            raw_assets: Sequence[Mapping[str, object]],
            asset_name: str,
        ) -> str | None:
            return self._lookup_release_checksum(full_repo, release_id, raw_assets, asset_name, env)

        return _GhGenericHooks(_api_call, _require_account, _lookup_sum, has_token=bool(env.auth.token))

    def handle_generic_search(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """执行协议第 3 版 `generic.search`，搜索公开或有权访问的 GitHub 仓库。"""
        env = self._make_env(ctx, req)
        return build_search_page(
            self._make_generic_hooks(env),
            _as_str(req.get("q")),
            _as_dict(req.get("filters")),
            req.get("cursor"),
        )

    def handle_generic_list(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """执行协议第 3 版 `generic.list`，支持账户列表与仓库逐层页面浏览。"""
        env = self._make_env(ctx, req)
        target = _as_str(req.get("target")).strip()
        if not target:
            solen_plugin.fail("other", "generic.list 缺少 target")
        hooks = self._make_generic_hooks(env)
        if target in {"starred", "repos"}:
            return build_account_list_page(hooks, target, req.get("cursor"))
        if target.startswith("repo:"):
            return build_repo_page(
                hooks,
                target,
                tab_override=_as_str(req.get("tab")).strip(),
                filters=_as_dict(req.get("filters")),
                cursor=req.get("cursor"),
            )
        return solen_plugin.fail("unsupported", f"不支持的 GitHub generic target：{target}")

    def handle_claims_resolve_url(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """执行协议第 3 版 `claims.resolve_url`：容器链接返回 `open.generic`，单文件返回 `download`。"""
        raw_url = _as_str(req.get("url")).strip()
        parsed = parse_github_url(raw_url)
        env = self._make_env(ctx, req)

        container_target = self._container_target_for_url(parsed, env)
        if container_target is not None:
            return {"open": {"generic": {"target": container_target}}}

        resolved = self.handle_resolve(ctx, req)
        redirect = _as_dict(resolved.get("redirect"))
        if redirect:
            item = self._download_item_from_redirect(redirect, parsed)
            self._attach_github_browser_cookie(item, env)
            return {"download": [item]}
        media = _as_dict(resolved.get("media"))
        formats = _as_dict_list(media.get("formats"))
        if not formats:
            solen_plugin.fail("unavailable", "未能解析出可下载的文件")
        fmt = formats[0]
        dl_url = _as_str(fmt.get("url")).strip()
        dl_item: dict[str, object] = {
            "id": single_line(_as_str(media.get("id")) or parsed.full_repo, 256),
            "title": single_line(_as_str(media.get("title")) or parsed.asset_name or parsed.repo, 256),
            "url": dl_url,
        }
        size_obj = _as_dict(fmt.get("size"))
        size_bytes = _as_int(size_obj.get("bytes"), 0)
        if size_bytes > 0:
            dl_item["size"] = size_bytes
        checksum = _as_str(fmt.get("expected_checksum")).strip()
        if checksum:
            dl_item["expected_checksum"] = checksum
        # 绝不将个人 Token 写入宿主直链头
        safe_headers = {
            k: v
            for k, v in (_as_dict(fmt.get("headers"))).items()
            if isinstance(v, str) and k.lower() != "authorization"
        }
        if safe_headers:
            dl_item["headers"] = safe_headers
        self._attach_github_browser_cookie(dl_item, env)
        return {"download": [dl_item]}

    @staticmethod
    def _attach_github_browser_cookie(item: dict[str, object], env: _ReqEnv) -> None:
        if env.auth.token or not env.cookie_header:
            return
        host = (urllib.parse.urlsplit(_as_str(item.get("url"))).hostname or "").lower()
        if host == "github.com":
            headers = dict(_as_dict(item.get("headers")))
            headers["Cookie"] = env.cookie_header
            item["headers"] = headers

    @staticmethod
    def _download_item_from_redirect(redirect: Mapping[str, object], parsed: ParsedGitHubUrl) -> dict[str, object]:
        dl_item: dict[str, object] = {
            "id": single_line(f"{parsed.full_repo}:{parsed.tag}:{parsed.asset_name or parsed.repo}", 256),
            "title": single_line(_as_str(redirect.get("filename")) or parsed.asset_name or parsed.repo, 256),
            "url": _as_str(redirect.get("url")).strip(),
        }
        size_bytes = _as_int(redirect.get("size"), 0)
        if size_bytes > 0:
            dl_item["size"] = size_bytes
        checksum = _as_str(redirect.get("expected_checksum")).strip()
        if checksum:
            dl_item["expected_checksum"] = checksum
        safe_headers = {
            k: v
            for k, v in (_as_dict(redirect.get("headers"))).items()
            if isinstance(v, str) and k.lower() != "authorization"
        }
        if safe_headers:
            dl_item["headers"] = safe_headers
        return dl_item

    def _container_target_for_url(self, parsed: ParsedGitHubUrl, env: _ReqEnv) -> str | None:
        direct_map = {
            "repo_root": f"repo:{parsed.full_repo}",
            "release_list": f"repo:{parsed.full_repo}:releases",
            "release_latest": f"repo:{parsed.full_repo}:releases:latest",
            "release_tag": f"repo:{parsed.full_repo}:releases:{parsed.tag}",
            "tags_list": f"repo:{parsed.full_repo}:tags",
        }
        if parsed.kind in direct_map:
            return direct_map[parsed.kind]
        if parsed.kind == "tree_path":
            ref, subpath = split_ref_and_path(
                self._content_hooks(env), parsed.owner, parsed.repo, parsed.raw_segments, require_subpath=False
            )
            return f"repo:{parsed.full_repo}:tree:{ref}:{subpath}" if subpath else f"repo:{parsed.full_repo}:tree:{ref}"
        return None


class _GhGenericHooks:
    def __init__(
        self,
        api_call: Callable[[str], tuple[object, Mapping[str, str]]],
        require_account: Callable[[], None],
        lookup_sum: Callable[[str, int, Sequence[Mapping[str, object]], str], str | None],
        *,
        has_token: bool,
    ) -> None:
        self._api_call = api_call
        self._require_account = require_account
        self._lookup_sum = lookup_sum
        self._has_token = has_token

    def api_json(self, path_or_url: str) -> tuple[object, Mapping[str, str]]:
        return self._api_call(path_or_url)

    def require_account_token(self) -> None:
        self._require_account()

    def lookup_release_checksum(
        self,
        full_repo: str,
        release_id: int,
        raw_assets: Sequence[Mapping[str, object]],
        asset_name: str,
    ) -> str | None:
        return self._lookup_sum(full_repo, release_id, raw_assets, asset_name)

    def has_token(self) -> bool:
        return self._has_token


def _plan_checksum_fetches(
    assets: Sequence[Mapping[str, object]],
    target_name: str,
    already_summary: set[int],
    already_companion: set[int],
) -> list[tuple[int, Mapping[str, object], str | None]]:
    out: list[tuple[int, Mapping[str, object], str | None]] = []
    seen_summary = set(already_summary)
    seen_companion = set(already_companion)
    for cand in find_checksum_candidates(assets, target_name):
        aid = _as_int(cand.get("id"))
        cand_name = _as_str(cand.get("name")).strip()
        if aid <= 0 or not cand_name:
            continue
        companion = companion_target_for(cand_name, target_name)
        if companion is not None:
            if aid not in seen_companion:
                seen_companion.add(aid)
                out.append((aid, cand, companion))
        elif aid not in seen_summary and len(seen_summary) < MAX_CHECKSUM_FETCHES_PER_RELEASE:
            seen_summary.add(aid)
            out.append((aid, cand, None))
    return out


def _pick_release_from_list(
    releases: Sequence[dict[str, object]],
    full_repo: str,
    *,
    include_prereleases: bool,
) -> dict[str, object]:
    published = [r for r in releases if not bool(r.get("draft", False))] or list(releases)
    if not published:
        solen_plugin.fail("unavailable", f"仓库 {full_repo} 尚未发布任何 Release")
    if not include_prereleases:
        stable = [r for r in published if not bool(r.get("prerelease", False))]
        if stable:
            return stable[0]
    return published[0]


def _validate_picked_ids(picked_raw: Sequence[object], emitted_set: set[str]) -> list[str]:
    picked_ids: list[str] = []
    seen: set[str] = set()
    for raw in picked_raw:
        if not isinstance(raw, str) or raw not in emitted_set or raw in seen:
            solen_plugin.fail("other", "请选择 1 到 100 项当前列表中的有效条目")
        seen.add(raw)
        picked_ids.append(raw)
    if not (1 <= len(picked_ids) <= MAX_LIST_ITEMS):
        solen_plugin.fail("other", "单次最多选择 1 到 100 项条目加入下载预览")
    return picked_ids


def _extract_github_error_message(resp: HttpResponse, secrets: Sequence[str]) -> str:
    raw_msg = ""
    with contextlib.suppress(UnicodeDecodeError, json.JSONDecodeError):
        obj = json.loads(resp.body.decode("utf-8"))
        if isinstance(obj, dict):
            msg_val = cast("dict[str, object]", obj).get("message")
            if isinstance(msg_val, str):
                raw_msg = msg_val
    if not raw_msg and resp.body:
        raw_msg = resp.body[:256].decode("utf-8", errors="replace")
    redacted = redact_secrets(raw_msg, secrets)
    return single_line(redacted, 240, fallback=f"HTTP {resp.status}")


def _is_blob_too_large(resp: HttpResponse, redacted_msg: str) -> bool:
    lower = redacted_msg.lower()
    if "too_large" in lower or "too large" in lower or "blobs up to 1 mb" in lower:
        return True
    with contextlib.suppress(UnicodeDecodeError, json.JSONDecodeError):
        raw = solen_plugin.as_mapping(json.loads(resp.body.decode("utf-8")))
        if raw is not None:
            for err_item in solen_plugin.as_list(raw.get("errors")):
                err_map = solen_plugin.as_mapping(err_item)
                if err_map is not None and _as_str(err_map.get("code")).strip().lower() == "too_large":
                    return True
    return False


def _is_rate_limited(resp: HttpResponse, redacted_msg: str) -> bool:
    if resp.status == HTTP_TOO_MANY_REQUESTS:
        return True
    if resp.status != HTTP_FORBIDDEN:
        return False
    if resp.header("x-ratelimit-remaining").strip() == "0":
        return True
    lower = redacted_msg.lower()
    return "rate limit" in lower or "abuse detection" in lower


def create_plugin(
    transport_factory: Callable[[], GhTransport] | None = None,
) -> tuple[solen_plugin.Plugin, GitHubService]:
    """构造绑定到指定传输层工厂的 `github` 协议 3 插件实例与服务对象。"""
    app = solen_plugin.Plugin.from_manifest(MANIFEST_PATH)
    svc = GitHubService(transport_factory)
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

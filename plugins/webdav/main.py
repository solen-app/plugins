"""WebDAV / OpenList Solen 协议第 2 版（`ui.version = 2`）官方只读连接器。"""

from __future__ import annotations

import contextlib
import hashlib
import json
import sqlite3
import threading
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NoReturn

import solen_plugin
from dav_http import (
    HTTP_FORBIDDEN,
    HTTP_GONE,
    HTTP_METHOD_NOT_ALLOWED,
    HTTP_MULTI_STATUS,
    HTTP_NOT_FOUND,
    HTTP_OK,
    HTTP_PARTIAL_CONTENT,
    HTTP_TOO_MANY_REQUESTS,
    HTTP_UNAUTHORIZED,
    REDIRECT_STATUSES,
    DavTransport,
    HttpRequest,
    HttpResponse,
    StdDavTransport,
    StreamDownloadSpec,
    basic_auth_header,
    has_control_char,
    is_same_origin,
    parse_ascii_size,
)
from dav_views import (
    EXTEND_BUDGET_BYTES,
    MAX_LABEL_BYTES,
    PARENT_DIR_ID,
    ROOT_DIR_ID,
    BrowseViewSpec,
    DavFileRow,
    i18n,
    render_browse_view,
    render_login_view,
    single_line,
    slice_file_batch,
)
from dav_xml import PROPFIND_DEPTH0_BODY, PROPFIND_DEPTH1_BODY, DavEntry, parse_multistatus

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Mapping, Sequence

PLUGIN_ID = "webdav"
MANIFEST_PATH = Path(__file__).resolve().parent / "plugin.json"
USER_AGENT = "Solen-WebDAV-Plugin/0.2.0"
BROWSE_HOST = "webdav.solen.invalid"
BROWSE_PREFIX = f"https://{BROWSE_HOST}/"
DEFAULT_STORAGE_ROOT = "root"
STORAGE_PAGE_SIZE = 100

MAX_EXT_LEN = 16
MAX_SELECTED_ENTRIES = 500
VALID_KIND_FILTERS: frozenset[str] = frozenset({"all", "video", "audio", "image", "archive", "document"})

VIDEO_EXTS: frozenset[str] = frozenset({"mp4", "mkv", "mov", "webm", "avi", "flv", "ts", "m2ts", "m4v", "wmv"})
AUDIO_EXTS: frozenset[str] = frozenset({"mp3", "flac", "wav", "m4a", "aac", "ogg", "opus", "wma", "ape", "alac"})
IMAGE_EXTS: frozenset[str] = frozenset({"jpg", "jpeg", "png", "webp", "gif", "bmp", "tiff", "avif", "heic", "svg"})
ARCHIVE_EXTS: frozenset[str] = frozenset({"zip", "7z", "rar", "tar", "gz", "bz2", "xz", "zst", "iso", "img"})
DOC_EXTS: frozenset[str] = frozenset(
    {"pdf", "epub", "mobi", "azw3", "txt", "md", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv"}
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


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_dict(value: object) -> dict[str, object]:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else {}


def _as_str_list(value: object) -> list[str]:
    return [item for item in solen_plugin.as_list(value) if isinstance(item, str)]


def _sanitize_ext(filename: str) -> str | None:
    if "." not in filename:
        return None
    ext = filename.rsplit(".", 1)[-1].strip().lower()
    if not ext or len(ext) > MAX_EXT_LEN or not ext.isascii() or not ext.isalnum() or ext in UNSAFE_EXTENSIONS:
        return None
    return ext


def _stem_title(name: str, ext: str | None) -> str:
    if ext and name.lower().endswith(f".{ext}") and len(name) > len(ext) + 1:
        return name[: -(len(ext) + 1)]
    return name


def _media_tracks_for_ext(ext: str | None) -> tuple[str | None, str | None]:
    if ext in VIDEO_EXTS:
        return None, None
    if ext in AUDIO_EXTS:
        return "none", ext
    return "none", "none"


def _matches_kind(name: str, kind_filter: str) -> bool:
    if kind_filter == "all":
        return True
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    table = {
        "video": VIDEO_EXTS,
        "audio": AUDIO_EXTS,
        "image": IMAGE_EXTS,
        "archive": ARCHIVE_EXTS,
        "document": DOC_EXTS,
    }
    return ext in table.get(kind_filter, frozenset())


def normalize_server_url(raw_url: str) -> str:
    """规范化用户输入的 WebDAV 服务器基础地址（剥离尾斜杠，拒绝内嵌凭据或控制字符）。"""
    trimmed = raw_url.strip()
    if not trimmed or has_control_char(trimmed):
        solen_plugin.fail("other", "WebDAV 服务器地址为空或包含非法字符")
    parsed = urllib.parse.urlsplit(trimmed)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("other", "请填写以 http:// 或 https:// 开头的有效 WebDAV 地址")
    if parsed.username or parsed.password:
        solen_plugin.fail("other", "请勿在地址中直接拼接用户名或密码，请在下方对应输入框填写")
    try:
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("other", "WebDAV 服务器端口无效", cause=err)
    default_port = 443 if scheme == "https" else 80
    host_wire = f"[{host}]" if ":" in host else host
    netloc = host_wire if (port is None or port == default_port) else f"{host_wire}:{port}"
    clean_path = "/" + "/".join(seg for seg in (parsed.path or "").split("/") if seg and seg != ".")
    if any(seg == ".." for seg in (parsed.path or "").split("/")):
        solen_plugin.fail("other", "WebDAV 服务器路径不允许包含相对上级段 '..'")
    return f"{scheme}://{netloc}{'' if clean_path == '/' else clean_path}"


def build_remote_url(base_url: str, rel_path: str, *, is_dir: bool = False) -> str:
    """将服务器基础地址与相对路径安全拼接为编码后的远端 URL。"""
    clean_rel = rel_path.strip("/")
    if not clean_rel:
        return base_url + ("/" if is_dir else "")
    segs = clean_rel.split("/")
    if any(not s or s in {".", ".."} or has_control_char(s) for s in segs):
        solen_plugin.fail("other", "无效的 WebDAV 相对路径")
    encoded = "/".join(urllib.parse.quote(seg, safe="") for seg in segs)
    suffix = "/" if is_dir else ""
    return f"{base_url.rstrip('/')}/{encoded}{suffix}"


def _entry_url_for(account_id: str, rel_path: str) -> str:
    digest = hashlib.sha256(f"{account_id}\0{rel_path}".encode()).hexdigest()
    return f"{BROWSE_PREFIX}{digest}"


def _item_id_for(rel_path: str) -> str:
    return "f" + hashlib.sha256(rel_path.encode("utf-8")).hexdigest()[:15]


def _dir_id_for(rel_path: str) -> str:
    return "d" + hashlib.sha256(rel_path.encode("utf-8")).hexdigest()[:15]


@dataclass(frozen=True)
class AccountConfig:
    """保存在本账号隔离目录 `account.json` 中的 WebDAV 服务器与凭据配置。"""

    account_id: str
    base_url: str
    display_name: str
    username: str
    password: str

    @property
    def base_path(self) -> str:
        """返回服务器基础 URL 的路径部分。"""
        return urllib.parse.urlsplit(self.base_url).path or "/"

    @property
    def secrets(self) -> tuple[str, ...]:
        """返回需要脱敏的敏感凭据元组。"""
        return (self.password,) if self.password else ()

    def auth_headers(self) -> dict[str, str]:
        """构造带 User-Agent 与可选 Basic Auth 的基础请求头。"""
        headers = {"User-Agent": USER_AGENT}
        headers.update(basic_auth_header(self.username, self.password))
        return headers

    def to_public_account(self) -> dict[str, object]:
        """生成返回给宿主的零凭据账号元数据。"""
        parsed = urllib.parse.urlsplit(self.base_url)
        host_label = parsed.netloc + (parsed.path if parsed.path and parsed.path != "/" else "")
        handle = f"{self.username}@{host_label}" if self.username else host_label
        return {
            "id": self.account_id,
            "name": single_line(self.display_name or parsed.hostname or "WebDAV", 128),
            "handle": single_line(handle, 128),
        }


def _account_file(data_dir: str) -> Path:
    return Path(data_dir) / "account.json"


def _save_account_config(data_dir: str, cfg: AccountConfig) -> None:
    target = _account_file(data_dir)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    payload = json.dumps(
        {
            "account_id": cfg.account_id,
            "base_url": cfg.base_url,
            "display_name": cfg.display_name,
            "username": cfg.username,
            "password": cfg.password,
        },
        ensure_ascii=False,
    )
    tmp.write_text(payload, encoding="utf-8")
    with contextlib.suppress(OSError):
        tmp.chmod(0o600)
    tmp.replace(target)


def _load_account_config(data_dir: str, expected_account_id: str | None) -> AccountConfig | None:
    path = _account_file(data_dir)
    if not path.is_file():
        return None
    try:
        raw = _as_dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as err:
        solen_plugin.fail("other", f"读取 WebDAV 账号配置失败：{err}", cause=err)
    acc_id = _as_str(raw.get("account_id")).strip()
    base_url = _as_str(raw.get("base_url")).strip()
    if not acc_id or not base_url:
        return None
    if expected_account_id and acc_id != expected_account_id:
        solen_plugin.fail("changed", "WebDAV 账号标识与本地槽位不一致，请重新登录")
    return AccountConfig(
        account_id=acc_id,
        base_url=base_url,
        display_name=_as_str(raw.get("display_name")),
        username=_as_str(raw.get("username")),
        password=_as_str(raw.get("password")),
    )


@contextlib.contextmanager
def _import_index(data_dir: str) -> Generator[sqlite3.Connection, None, None]:
    try:
        with contextlib.closing(sqlite3.connect(Path(data_dir) / "imports.sqlite3")) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS imports ("
                "url TEXT PRIMARY KEY, "
                "rel_path TEXT NOT NULL, "
                "name TEXT NOT NULL, "
                "size INTEGER, "
                "etag TEXT NOT NULL DEFAULT ''"
                ") WITHOUT ROWID"
            )
            yield db
    except sqlite3.Error as err:
        solen_plugin.fail("other", f"无法读写 WebDAV 本地导入索引：{err}", cause=err)


def record_imports(data_dir: str, account_id: str, entries: Sequence[DavEntry]) -> list[dict[str, object]]:
    """将文件条目写入本地导入索引并返回标准导入记录列表。"""
    out: list[dict[str, object]] = []
    with _import_index(data_dir) as db:
        for entry in entries:
            url = _entry_url_for(account_id, entry.rel_path)
            db.execute(
                "INSERT OR REPLACE INTO imports (url, rel_path, name, size, etag) VALUES (?, ?, ?, ?, ?)",
                (url, entry.rel_path, entry.name, entry.size, entry.etag),
            )
            item: dict[str, object] = {
                "url": url,
                "id": entry.rel_path,
                "title": single_line(entry.name, MAX_LABEL_BYTES),
            }
            if entry.size is not None and entry.size >= 0:
                item["size"] = entry.size
            out.append(item)
    return out


def _lookup_import(data_dir: str, url: str) -> tuple[str, str, int | None, str] | None:
    with _import_index(data_dir) as db:
        row = db.execute("SELECT rel_path, name, size, etag FROM imports WHERE url = ?", (url,)).fetchone()
    if row is None:
        return None
    rel_path, name, size, etag = row
    return str(rel_path), str(name), (int(size) if size is not None else None), str(etag or "")


def _is_safe_presigned_url(url: str, cfg: AccountConfig) -> bool:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False
    if parsed.username or parsed.password:
        return False
    if cfg.password:
        quoted_pw = urllib.parse.quote(cfg.password, safe="")
        if cfg.password in url or (quoted_pw and quoted_pw in url):
            return False
    return True


def _fail_account(
    message: str,
    *,
    reason: Literal["missing", "expired", "forbidden"],
    account_id: str | None = None,
) -> NoReturn:
    raise solen_plugin.AccountRequiredError(message, reason=reason, account_id=account_id)


def _fail_http_status(status: int, *, account_id: str | None) -> NoReturn:
    if status == HTTP_UNAUTHORIZED:
        _fail_account("WebDAV 认证失败或凭据已过期，请重新登录", reason="expired", account_id=account_id)
    if status == HTTP_FORBIDDEN:
        _fail_account("当前 WebDAV 账号无权访问该资源", reason="forbidden", account_id=account_id)
    if status == HTTP_TOO_MANY_REQUESTS:
        solen_plugin.fail("rate_limited", "WebDAV 服务器请求过于频繁（HTTP 429），请稍后重试")
    if status in {HTTP_NOT_FOUND, HTTP_GONE}:
        solen_plugin.fail("unavailable", "目标 WebDAV 文件或目录不存在")
    solen_plugin.fail("network", f"WebDAV 服务器返回 HTTP {status}")


@dataclass
class _LoginFlow:
    lock: threading.Lock = field(default_factory=threading.Lock)
    rev: int = 1
    server_url: str = ""
    display_name: str = ""
    username: str = ""


@dataclass
class _BrowseFlow:
    lock: threading.Lock = field(default_factory=threading.Lock)
    rev: int = 1
    current_rel: str = ""
    kind_filter: str = "all"
    keyword: str = ""
    all_entries: list[DavEntry] = field(default_factory=list)
    dir_map: dict[str, str] = field(default_factory=dict)
    filtered_rows: list[DavFileRow] = field(default_factory=list)
    row_by_id: dict[str, DavFileRow] = field(default_factory=dict)
    emitted_count: int = 0
    staged: dict[str, DavEntry] = field(default_factory=dict)


class WebDavService:
    """WebDAV / OpenList 协议第 2 版服务实现。"""

    def __init__(self, transport_factory: Callable[[], DavTransport]) -> None:
        """注入可替换的传输层工厂。"""
        self._transport = transport_factory()
        self._lock = threading.Lock()
        self._login_flows: dict[str, _LoginFlow] = {}
        self._browse_flows: dict[str, _BrowseFlow] = {}

    def _require_account(self, ctx: solen_plugin.Context) -> AccountConfig:
        if not ctx.account_id:
            _fail_account("请先连接 WebDAV / OpenList 账号", reason="missing")
        cfg = _load_account_config(ctx.data_dir, ctx.account_id)
        if cfg is None:
            _fail_account("本地缺少该 WebDAV 账号的凭据配置，请重新登录", reason="expired", account_id=ctx.account_id)
        return cfg

    def _propfind(
        self,
        cfg: AccountConfig,
        rel_path: str,
        *,
        depth: Literal["0", "1"],
        ctx: solen_plugin.Context,
    ) -> list[DavEntry]:
        target_url = build_remote_url(cfg.base_url, rel_path, is_dir=True)
        headers = {
            **cfg.auth_headers(),
            "Depth": depth,
            "Content-Type": "application/xml; charset=utf-8",
        }
        body = PROPFIND_DEPTH1_BODY if depth == "1" else PROPFIND_DEPTH0_BODY
        resp = self._transport.request(
            HttpRequest(
                url=target_url,
                method="PROPFIND",
                headers=headers,
                body=body,
                proxy=ctx.proxy,
                follow_redirects=True,
                secrets=cfg.secrets,
            ),
            ctx=ctx,
        )
        if resp.status not in {HTTP_MULTI_STATUS, HTTP_OK}:
            _fail_http_status(resp.status, account_id=cfg.account_id)
        return parse_multistatus(resp.body, base_path=cfg.base_path, current_rel=rel_path)

    # --- login / logout ---

    def handle_login(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """处理 WebDAV 服务器连接与凭据验证登录流程。"""
        flow_id = _as_str(req.get("flow")).strip()
        event = _as_str(req.get("event")).strip()
        if not flow_id:
            solen_plugin.fail("other", "login 请求缺少 flow")
        if event == "cancel":
            with self._lock:
                self._login_flows.pop(flow_id, None)
            return {"cancelled": True}
        if event == "open":
            flow = _LoginFlow(rev=1)
            with self._lock:
                self._login_flows[flow_id] = flow
            return render_login_view(1)
        if event == "submit":
            return self._login_submit(ctx, req, flow_id)
        return solen_plugin.fail("other", f"未知的 login 事件：{event}")

    def _login_submit(self, ctx: solen_plugin.Context, req: Mapping[str, object], flow_id: str) -> dict[str, object]:
        with self._lock:
            flow = self._login_flows.get(flow_id)
        if flow is None:
            solen_plugin.fail("other", "登录会话已失效，请重新打开登录界面")
        with flow.lock:
            return self._login_submit_locked(ctx, req, flow, flow_id)

    def _login_submit_locked(
        self,
        ctx: solen_plugin.Context,
        req: Mapping[str, object],
        flow: _LoginFlow,
        flow_id: str,
    ) -> dict[str, object]:
        action = _as_str(req.get("action")).strip()
        if action != "connect":
            solen_plugin.fail("other", f"未知的 login 动作：{action}")
        values = _as_dict(req.get("values"))
        raw_url = _as_str(values.get("server_url")).strip()
        display_name = _as_str(values.get("display_name")).strip()
        username = _as_str(values.get("username")).strip()
        password = _as_str(values.get("password"))
        flow.server_url = raw_url
        flow.display_name = display_name
        flow.username = username

        try:
            base_url = normalize_server_url(raw_url)
        except solen_plugin.PluginError as err:
            flow.rev += 1
            return render_login_view(
                flow.rev,
                server_url=raw_url,
                display_name=display_name,
                username=username,
                error_msg=i18n(err.detail, err.detail, err.detail),
            )

        acc_id = hashlib.sha256(f"{base_url}\0{username}".encode()).hexdigest()[:32]
        cfg = AccountConfig(
            account_id=acc_id,
            base_url=base_url,
            display_name=display_name or (urllib.parse.urlsplit(base_url).hostname or "WebDAV"),
            username=username,
            password=password,
        )
        err_msg = self._verify_login_connectivity(cfg, ctx)
        if err_msg is not None:
            flow.rev += 1
            return render_login_view(
                flow.rev,
                server_url=raw_url,
                display_name=display_name,
                username=username,
                error_msg=err_msg,
            )

        _save_account_config(ctx.data_dir, cfg)
        with self._lock:
            self._login_flows.pop(flow_id, None)
        return {"account": cfg.to_public_account()}

    def _verify_login_connectivity(self, cfg: AccountConfig, ctx: solen_plugin.Context) -> dict[str, str] | None:
        target_url = build_remote_url(cfg.base_url, "", is_dir=True)
        headers = {**cfg.auth_headers(), "Depth": "0", "Content-Type": "application/xml; charset=utf-8"}
        try:
            resp = self._transport.request(
                HttpRequest(
                    url=target_url,
                    method="PROPFIND",
                    headers=headers,
                    body=PROPFIND_DEPTH0_BODY,
                    proxy=ctx.proxy,
                    follow_redirects=True,
                    secrets=cfg.secrets,
                ),
                ctx=ctx,
            )
        except solen_plugin.PluginError as err:
            return i18n(
                f"无法连接到 WebDAV 服务器：{err.detail}",
                f"無法連線到 WebDAV 伺服器：{err.detail}",
                f"Could not connect to WebDAV server: {err.detail}",
            )
        if resp.status == HTTP_UNAUTHORIZED:
            return i18n(
                "用户名或密码不正确，请检查后重试。",
                "使用者名稱或密碼不正確，請檢查後重試。",
                "Incorrect username or password. Please verify and try again.",
            )
        if resp.status == HTTP_FORBIDDEN:
            return i18n(
                "该账号无权访问此 WebDAV 目录。",
                "該帳號無權存取此 WebDAV 目錄。",
                "This account does not have permission to access the WebDAV path.",
            )
        if resp.status not in {HTTP_MULTI_STATUS, HTTP_OK}:
            return i18n(
                f"服务器未返回有效的 WebDAV 响应（HTTP {resp.status}），请确认地址是否指向 WebDAV 路径。",
                f"伺服器未傳回有效的 WebDAV 回應（HTTP {resp.status}），請確認位址是否指向 WebDAV 路徑。",
                f"Server did not return a valid WebDAV response (HTTP {resp.status}). Check the WebDAV endpoint URL.",
            )
        return None

    def handle_logout(self, ctx: solen_plugin.Context, _req: Mapping[str, object]) -> dict[str, object]:
        """清除当前账号槽位内的本地凭据文件。"""
        with contextlib.suppress(OSError):
            _account_file(ctx.data_dir).unlink()
        return {}

    # --- browse ---

    def handle_browse(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """处理目录逐级浏览、筛选、翻页与跨目录多选导出。"""
        flow_id = _as_str(req.get("flow")).strip()
        event = _as_str(req.get("event")).strip()
        if not flow_id:
            solen_plugin.fail("other", "browse 请求缺少 flow")
        if event == "cancel":
            with self._lock:
                self._browse_flows.pop(flow_id, None)
            return {"cancelled": True}
        cfg = self._require_account(ctx)
        if event == "open":
            flow = _BrowseFlow(rev=1)
            self._load_directory(cfg, ctx, flow, "")
            with self._lock:
                self._browse_flows[flow_id] = flow
            return self._render_flow(ctx.req_id, cfg, flow)
        if event == "extend":
            return self._browse_extend(ctx, req, flow_id)
        if event == "submit":
            return self._browse_submit(ctx, req, cfg, flow_id)
        return solen_plugin.fail("other", f"未知的 browse 事件：{event}")

    def _load_directory(self, cfg: AccountConfig, ctx: solen_plugin.Context, flow: _BrowseFlow, rel_path: str) -> None:
        entries = self._propfind(cfg, rel_path, depth="1", ctx=ctx)
        flow.current_rel = rel_path.strip("/")
        flow.all_entries = entries
        flow.dir_map = {}
        self._rebuild_filtered(flow)

    def _rebuild_filtered(self, flow: _BrowseFlow) -> None:
        kw = flow.keyword.strip().lower()
        rows: list[DavFileRow] = []
        row_by_id: dict[str, DavFileRow] = {}
        for entry in flow.all_entries:
            if entry.is_dir:
                continue
            if not _matches_kind(entry.name, flow.kind_filter):
                continue
            if kw and kw not in entry.name.lower() and kw not in entry.rel_path.lower():
                continue
            row = DavFileRow(item_id=_item_id_for(entry.rel_path), entry=entry)
            rows.append(row)
            row_by_id[row.item_id] = row
        flow.filtered_rows = rows
        flow.row_by_id = row_by_id
        flow.emitted_count = 0

    def _build_dir_items(self, flow: _BrowseFlow) -> list[dict[str, object]]:
        items: list[dict[str, object]] = []
        flow.dir_map = {}
        if flow.current_rel:
            up_label = i18n("..（返回上级目录）", "..（返回上層目錄）", ".. (Parent folder)")
            items.append({"id": PARENT_DIR_ID, "title": up_label["zh-Hans"], "title_i18n": up_label})
            parent = flow.current_rel.rsplit("/", 1)[0] if "/" in flow.current_rel else ""
            flow.dir_map[PARENT_DIR_ID] = parent
        for entry in flow.all_entries:
            if not entry.is_dir:
                continue
            did = _dir_id_for(entry.rel_path)
            flow.dir_map[did] = entry.rel_path
            items.append({"id": did, "title": single_line(entry.name, MAX_LABEL_BYTES)})
        if not items:
            root_label = i18n("当前目录无子文件夹", "目前目錄無子資料夾", "No subfolders")
            items.append({"id": ROOT_DIR_ID, "title": root_label["zh-Hans"], "title_i18n": root_label})
            flow.dir_map[ROOT_DIR_ID] = flow.current_rel
        return items

    def _render_flow(
        self,
        req_id: int,
        cfg: AccountConfig,
        flow: _BrowseFlow,
        *,
        notice: Mapping[str, str] | None = None,
        error_notice: bool = False,
    ) -> dict[str, object]:
        dir_items = self._build_dir_items(flow)
        emitted: list[str] = []
        result = render_browse_view(
            BrowseViewSpec(
                req_id=req_id,
                rev=flow.rev,
                server_title=cfg.display_name,
                current_rel=flow.current_rel,
                dir_items=dir_items,
                kind_filter=flow.kind_filter,
                keyword=flow.keyword,
                candidate_rows=flow.filtered_rows,
                staged_paths=frozenset(flow.staged),
                notice=notice,
                error_notice=error_notice,
                emitted_ids=emitted,
            )
        )
        flow.emitted_count = len(emitted)
        return result

    def _browse_extend(self, _ctx: solen_plugin.Context, req: Mapping[str, object], flow_id: str) -> dict[str, object]:
        with self._lock:
            flow = self._browse_flows.get(flow_id)
        if flow is None:
            solen_plugin.fail("other", "浏览会话已失效，请重新打开")
        key = _as_str(req.get("key")).strip()
        if key != "files":
            solen_plugin.fail("other", f"不支持翻页的列表键：{key}")
        with flow.lock:
            remaining = flow.filtered_rows[flow.emitted_count :]
            items, consumed = slice_file_batch(
                remaining,
                budget=EXTEND_BUDGET_BYTES,
                staged_paths=frozenset(flow.staged),
            )
            flow.emitted_count += consumed
            return {"items": items, "more": flow.emitted_count < len(flow.filtered_rows)}

    def _browse_submit(
        self,
        ctx: solen_plugin.Context,
        req: Mapping[str, object],
        cfg: AccountConfig,
        flow_id: str,
    ) -> dict[str, object]:
        with self._lock:
            flow = self._browse_flows.get(flow_id)
        if flow is None:
            solen_plugin.fail("other", "浏览会话已失效，请重新打开")
        with flow.lock:
            return self._browse_submit_locked(ctx, req, cfg, flow, flow_id)

    def _browse_submit_locked(
        self,
        ctx: solen_plugin.Context,
        req: Mapping[str, object],
        cfg: AccountConfig,
        flow: _BrowseFlow,
        flow_id: str,
    ) -> dict[str, object]:
        action = _as_str(req.get("action")).strip()
        values = _as_dict(req.get("values"))

        if action in {"open_dir", "go_root", "refresh_dir"}:
            target_rel = (
                ""
                if action == "go_root"
                else (
                    flow.dir_map.get(_as_str(values.get("folder")).strip(), flow.current_rel)
                    if action == "open_dir"
                    else flow.current_rel
                )
            )
            self._load_directory(cfg, ctx, flow, target_rel)
            flow.rev += 1
            return self._render_flow(ctx.req_id, cfg, flow)
        if action == "apply_filter":
            kind = _as_str(values.get("kind")).strip() or "all"
            flow.kind_filter = kind if kind in VALID_KIND_FILTERS else "all"
            flow.keyword = _as_str(values.get("keyword")).strip()
            self._rebuild_filtered(flow)
            flow.rev += 1
            return self._render_flow(ctx.req_id, cfg, flow)
        if action == "clear_staged":
            flow.staged.clear()
            flow.rev += 1
            return self._render_flow(ctx.req_id, cfg, flow)
        if action == "stage_files":
            return self._stage_selected(ctx.req_id, cfg, flow, _as_str_list(values.get("files")))
        if action == "import_files":
            return self._import_selected(ctx, cfg, flow, flow_id, _as_str_list(values.get("files")))
        return solen_plugin.fail("other", f"未知的 browse 动作：{action}")

    def _stage_selected(
        self,
        req_id: int,
        cfg: AccountConfig,
        flow: _BrowseFlow,
        selected_ids: Sequence[str],
    ) -> dict[str, object]:
        added = 0
        for item_id in selected_ids:
            row = flow.row_by_id.get(item_id)
            if row is not None and row.entry.rel_path not in flow.staged:
                if len(flow.staged) >= MAX_SELECTED_ENTRIES:
                    break
                flow.staged[row.entry.rel_path] = row.entry
                added += 1
        flow.rev += 1
        if added == 0 and not selected_ids:
            return self._render_flow(
                req_id,
                cfg,
                flow,
                notice=i18n(
                    "请先在下方列表勾选要加入待下载的文件。",
                    "請先在下方清單勾選要加入待下載的檔案。",
                    "Select files in the list below before adding to the batch.",
                ),
                error_notice=True,
            )
        return self._render_flow(req_id, cfg, flow)

    def _import_selected(
        self,
        ctx: solen_plugin.Context,
        cfg: AccountConfig,
        flow: _BrowseFlow,
        flow_id: str,
        selected_ids: Sequence[str],
    ) -> dict[str, object]:
        combined: dict[str, DavEntry] = dict(flow.staged)
        for item_id in selected_ids:
            row = flow.row_by_id.get(item_id)
            if row is not None and len(combined) < MAX_SELECTED_ENTRIES:
                combined[row.entry.rel_path] = row.entry
        if not combined:
            flow.rev += 1
            return self._render_flow(
                ctx.req_id,
                cfg,
                flow,
                notice=i18n(
                    "请至少勾选一个文件后再进入批量预览。",
                    "請至少勾選一個檔案後再進入批次預覽。",
                    "Select at least one file before reviewing downloads.",
                ),
                error_notice=True,
            )
        entries = record_imports(ctx.data_dir, cfg.account_id, list(combined.values()))
        with self._lock:
            self._browse_flows.pop(flow_id, None)
        return {"entries": entries}

    # --- resolve / download / cleanup ---

    def _probe_file_target(
        self,
        cfg: AccountConfig,
        remote_url: str,
        ctx: solen_plugin.Context,
    ) -> tuple[HttpResponse, str | None]:
        """探测文件是否返回跨源无凭据 302 预签名直链，或需要鉴权的直接流。"""
        headers = cfg.auth_headers()
        resp = self._transport.request(
            HttpRequest(
                url=remote_url,
                method="HEAD",
                headers=headers,
                proxy=ctx.proxy,
                follow_redirects=False,
                secrets=cfg.secrets,
            ),
            ctx=ctx,
        )
        if resp.status == HTTP_METHOD_NOT_ALLOWED:
            resp = self._transport.request(
                HttpRequest(
                    url=remote_url,
                    method="GET",
                    headers={**headers, "Range": "bytes=0-0"},
                    proxy=ctx.proxy,
                    follow_redirects=False,
                    max_bytes=1024,
                    secrets=cfg.secrets,
                ),
                ctx=ctx,
            )
        location = resp.header("location").strip()
        if resp.status in REDIRECT_STATUSES and location:
            target = urllib.parse.urljoin(remote_url, location)
            if not is_same_origin(remote_url, target) and _is_safe_presigned_url(target, cfg):
                return resp, target
            return resp, None
        if resp.status not in {HTTP_OK, HTTP_PARTIAL_CONTENT}:
            _fail_http_status(resp.status, account_id=cfg.account_id)
        return resp, None

    @staticmethod
    def _resolve_size(probe_resp: HttpResponse, cached_size: int | None) -> int | None:
        if probe_resp.status in REDIRECT_STATUSES:
            return cached_size
        if probe_resp.status == HTTP_PARTIAL_CONTENT:
            content_range = probe_resp.header("content-range")
            if "/" in content_range:
                parsed = parse_ascii_size(content_range.rsplit("/", 1)[-1])
                if parsed is not None:
                    return parsed
            return cached_size
        size = parse_ascii_size(probe_resp.header("content-length"))
        return size if size is not None else cached_size

    @staticmethod
    def _pick_download_target(
        cfg: AccountConfig,
        raw_url: str,
        remote_url: str,
        presigned_url: str | None,
    ) -> tuple[str, str]:
        if presigned_url is not None:
            return presigned_url, "auto"
        has_creds = bool(cfg.username or cfg.password)
        if not has_creds and _is_safe_presigned_url(remote_url, cfg):
            return remote_url, "auto"
        # 需鉴权的 WebDAV 原生流走插件 download，零密码写入宿主 tasks.sqlite。
        return raw_url, "plugin"

    def handle_resolve(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """解析虚拟导入地址：无凭据 302 预签名直链交宿主多连接引擎，需鉴权流走插件 `download`。"""
        raw_url = _as_str(req.get("url")).strip()
        if not raw_url.startswith(BROWSE_PREFIX):
            solen_plugin.fail("unsupported", "不支持的 WebDAV 链接")
        cfg = self._require_account(ctx)
        expected_id = _as_str(req.get("expected_id")).strip()
        record = _lookup_import(ctx.data_dir, raw_url)
        if record is None:
            solen_plugin.fail("unavailable", "本机没有这条 WebDAV 预览记录，请从文件列表重新选择")
        rel_path, name, cached_size, _etag = record
        if _entry_url_for(cfg.account_id, rel_path) != raw_url or (expected_id and expected_id != rel_path):
            solen_plugin.fail("changed", "账号或文件路径与原任务不一致，请重新选择")

        remote_url = build_remote_url(cfg.base_url, rel_path, is_dir=False)
        probe_resp, presigned_url = self._probe_file_target(cfg, remote_url, ctx)
        size = self._resolve_size(probe_resp, cached_size)
        ext = _sanitize_ext(name)
        video_track, audio_track = _media_tracks_for_ext(ext)
        dl_url, dl_mode = self._pick_download_target(cfg, raw_url, remote_url, presigned_url)

        fmt: dict[str, object] = {
            "id": "original",
            "url": dl_url,
            "protocol": "http",
            "ext": ext,
            "video": video_track,
            "audio": audio_track,
            "download": dl_mode,
            "headers": {},
        }
        if size is not None and size >= 0:
            fmt["size"] = {"bytes": size, "exact": True}

        return {
            "media": {
                "source": PLUGIN_ID,
                "id": rel_path,
                "title": single_line(_stem_title(name, ext), MAX_LABEL_BYTES),
                "page_url": raw_url,
                "uploader": single_line(cfg.display_name, MAX_LABEL_BYTES),
                "formats": [fmt],
            }
        }

    def handle_download(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """使用本账号隔离凭据执行 WebDAV 流式 Range 断点续传与限速下载。"""
        raw_url = _as_str(req.get("url")).strip()
        media_id = _as_str(req.get("media_id")).strip()
        out_dir = Path(_as_str(req.get("dir")))
        out_name = _as_str(req.get("name"))
        if not out_name:
            solen_plugin.fail("other", "download 请求缺少输出文件名")
        cfg = self._require_account(ctx)
        record = _lookup_import(ctx.data_dir, raw_url)
        if record is None:
            solen_plugin.fail("unavailable", "本机没有这条 WebDAV 导入记录，请重新选择文件")
        rel_path, _name, cached_size, _etag = record
        if media_id and media_id != rel_path:
            solen_plugin.fail("changed", "文件路径与原任务不一致，请重新解析")
        if _entry_url_for(cfg.account_id, rel_path) != raw_url:
            solen_plugin.fail("changed", "账号与导入记录不一致，请重新选择文件")

        fmt = _as_dict(req.get("format"))
        fmt_size = parse_ascii_size(str(fmt.get("size"))) if fmt.get("size") is not None else cached_size
        remote_url = build_remote_url(cfg.base_url, rel_path, is_dir=False)
        ctx.stage("downloading")
        self._transport.download_to_file(
            StreamDownloadSpec(
                url=remote_url,
                dest_dir=out_dir,
                dest_name=out_name,
                headers=cfg.auth_headers(),
                proxy=ctx.proxy,
                expected_size=fmt_size,
                secrets=cfg.secrets,
            ),
            ctx=ctx,
        )
        return {}

    def handle_cleanup(self, _ctx: solen_plugin.Context, _req: Mapping[str, object]) -> dict[str, object]:
        """无额外插件内部文件缓存，直接确认清理完成。"""
        return {}

    # --- 协议第 3 版：storage / claims ---

    def _validate_storage_root(self, raw_root: str) -> str:
        root_id = raw_root.strip() or DEFAULT_STORAGE_ROOT
        if root_id != DEFAULT_STORAGE_ROOT:
            solen_plugin.fail("unavailable", f"未知的 WebDAV 存储根节点：{root_id}")
        return root_id

    @staticmethod
    def _parse_storage_cursor(raw_cursor: str) -> int:
        trimmed = raw_cursor.strip()
        if not trimmed:
            return 0
        if not trimmed.isascii() or not trimmed.isdigit():
            solen_plugin.fail("other", f"无效的分页游标：{raw_cursor!r}")
        return int(trimmed)

    @staticmethod
    def _dav_entry_to_storage_entry(entry: DavEntry) -> dict[str, object]:
        out: dict[str, object] = {
            "name": single_line(entry.name, 256),
            "path": entry.rel_path,
            "dir": entry.is_dir,
        }
        if not entry.is_dir and entry.size is not None and entry.size >= 0:
            out["size"] = entry.size
        if entry.last_modified:
            out["mtime"] = single_line(entry.last_modified, 64)
        if not entry.is_dir and entry.content_type:
            out["mime"] = single_line(entry.content_type, 128)
        return out

    def handle_storage_roots(self, ctx: solen_plugin.Context, _req: Mapping[str, object]) -> dict[str, object]:
        """返回当前 WebDAV 账号的根目录节点。"""
        cfg = self._require_account(ctx)
        return {
            "roots": [
                {
                    "id": DEFAULT_STORAGE_ROOT,
                    "name": single_line(cfg.display_name, 128),
                    "kind": "folder",
                }
            ]
        }

    def handle_storage_list(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """按相对路径与游标分页列举 WebDAV 目录子项。"""
        cfg = self._require_account(ctx)
        self._validate_storage_root(_as_str(req.get("root")))
        raw_path = _as_str(req.get("path")).strip("/")
        offset = self._parse_storage_cursor(_as_str(req.get("cursor")))
        entries = self._propfind(cfg, raw_path, depth="1", ctx=ctx)
        page_entries = entries[offset : offset + STORAGE_PAGE_SIZE]
        out: dict[str, object] = {
            "entries": [self._dav_entry_to_storage_entry(entry) for entry in page_entries],
        }
        next_offset = offset + len(page_entries)
        if next_offset < len(entries):
            out["next"] = str(next_offset)
        return out

    def _resolve_direct_url_and_headers(
        self,
        cfg: AccountConfig,
        rel_path: str,
        ctx: solen_plugin.Context,
    ) -> tuple[str, dict[str, str], int | None]:
        clean_rel = rel_path.strip("/")
        if not clean_rel:
            solen_plugin.fail("other", "文件路径不能为空")
        remote_url = build_remote_url(cfg.base_url, clean_rel, is_dir=False)
        probe_resp, presigned_url = self._probe_file_target(cfg, remote_url, ctx)
        size = self._resolve_size(probe_resp, None)
        safe_headers = {"User-Agent": USER_AGENT}
        if presigned_url is not None:
            return presigned_url, safe_headers, size
        has_creds = bool(cfg.username or cfg.password)
        if not has_creds and _is_safe_presigned_url(remote_url, cfg):
            return remote_url, safe_headers, size
        # 需鉴权的原生 WebDAV 流绝不向宿主暴露 Basic Auth，写入导入索引后返回虚拟地址走插件 download。
        name = clean_rel.rsplit("/", 1)[-1]
        record_imports(
            ctx.data_dir,
            cfg.account_id,
            [
                DavEntry(
                    rel_path=clean_rel,
                    name=name,
                    is_dir=False,
                    size=size,
                    content_type="",
                    etag="",
                    last_modified="",
                )
            ],
        )
        return _entry_url_for(cfg.account_id, clean_rel), safe_headers, size

    def handle_storage_resolve(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """实时解析 WebDAV 文件下载直链与认证头（支持短期预签名直链刷新）。"""
        cfg = self._require_account(ctx)
        self._validate_storage_root(_as_str(req.get("root")))
        rel_path = _as_str(req.get("path")).strip("/")
        url, headers, _size = self._resolve_direct_url_and_headers(cfg, rel_path, ctx)
        return {"url": url, "headers": headers}

    def _match_account_webdav_url(self, cfg: AccountConfig, raw_url: str) -> tuple[str, bool] | None:
        parsed = urllib.parse.urlsplit(raw_url)
        if not is_same_origin(cfg.base_url, raw_url):
            return None
        base_path = (urllib.parse.urlsplit(cfg.base_url).path or "/").rstrip("/")
        raw_path = urllib.parse.unquote(parsed.path or "/")
        is_trailing_slash = raw_path.endswith("/")
        norm_path = "/" + "/".join(seg for seg in raw_path.split("/") if seg and seg != ".")
        if any(seg == ".." for seg in raw_path.split("/")):
            solen_plugin.fail("unsupported", "WebDAV 路径不允许包含相对上级段 '..'")
        if base_path and base_path != "/":
            if norm_path == base_path:
                return "", True
            if not norm_path.startswith(base_path + "/"):
                return None
            rel_path = norm_path[len(base_path) + 1 :]
        else:
            rel_path = norm_path.lstrip("/")
        return rel_path, is_trailing_slash or not rel_path

    def handle_claims_resolve_url(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """解析粘贴的 WebDAV 链接：目录返回 `open.storage`，单文件返回 `download`。"""
        raw_url = _as_str(req.get("url")).strip()
        if not raw_url:
            solen_plugin.fail("unsupported", "claims.resolve_url 缺少 url")
        cfg = self._require_account(ctx)
        if raw_url.startswith(BROWSE_PREFIX):
            record = _lookup_import(ctx.data_dir, raw_url)
            if record is None:
                solen_plugin.fail("unavailable", "本机没有这条 WebDAV 导入记录")
            rel_path, name, cached_size, _etag = record
            dl_url, headers, probed_size = self._resolve_direct_url_and_headers(cfg, rel_path, ctx)
            item: dict[str, object] = {
                "id": rel_path,
                "title": single_line(name, 256),
                "url": dl_url,
                "headers": headers,
            }
            final_size = probed_size if probed_size is not None else cached_size
            if final_size is not None and final_size >= 0:
                item["size"] = final_size
            return {"download": [item]}

        matched = self._match_account_webdav_url(cfg, raw_url)
        if matched is None:
            solen_plugin.fail("unsupported", "该链接不属于当前已连接的 WebDAV 服务器")
        rel_path, looks_like_dir = matched
        if looks_like_dir:
            return {
                "open": {
                    "storage": {
                        "account": cfg.account_id,
                        "root": DEFAULT_STORAGE_ROOT,
                        "path": rel_path,
                    }
                }
            }
        dl_url, headers, size = self._resolve_direct_url_and_headers(cfg, rel_path, ctx)
        name = rel_path.rsplit("/", 1)[-1]
        dl_item: dict[str, object] = {
            "id": rel_path,
            "title": single_line(name, 256),
            "url": dl_url,
            "headers": headers,
        }
        if size is not None and size >= 0:
            dl_item["size"] = size
        return {"download": [dl_item]}


def create_plugin(
    transport_factory: Callable[[], DavTransport] = StdDavTransport,
) -> tuple[solen_plugin.Plugin, WebDavService]:
    """装配并返回 WebDAV 协议 3 插件实例与服务对象。"""
    app = solen_plugin.Plugin.from_manifest(MANIFEST_PATH)
    svc = WebDavService(transport_factory)
    app.on_hello(lambda _ctx: None)
    app.register("login", svc.handle_login)
    app.register("logout", svc.handle_logout)
    app.register("resolve", svc.handle_resolve)
    app.register("download", svc.handle_download)
    app.register("cleanup", svc.handle_cleanup)
    app.register("claims.resolve_url", svc.handle_claims_resolve_url)
    app.register("storage.roots", svc.handle_storage_roots)
    app.register("storage.list", svc.handle_storage_list)
    app.register("storage.resolve", svc.handle_storage_resolve)
    return app, svc


plugin, service = create_plugin()


if __name__ == "__main__":
    plugin.run()

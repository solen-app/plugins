"""Solen 的 yt-dlp 插件（协议第 1 版实现）。"""

from __future__ import annotations

import http.cookiejar
import importlib
import json
import math
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Protocol, cast

from solen_plugin import Context, Plugin, clean_str, fail

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sized
    from http.cookiejar import Cookie
    from types import ModuleType

InfoDict = dict[str, Any]

# 单次网络请求等待上限（秒）：整次解析的时限由宿主控制
SOCKET_TIMEOUT = 20
# 解析与下载统一按状态码归类的 HTTP 响应：429 限流，407 代理要求认证
ANY_STATUS: dict[object, str] = {429: "rate_limited", 407: "proxy"}
# 播放列表最多展开的条目数
PLAYLIST_LIMIT = 200
# 字幕直链优先选用的文本格式顺序（与宿主纯 Rust 软字幕解析/封装能力对齐）
SUBTITLE_EXTS: tuple[str, ...] = ("srt", "vtt", "ass", "ssa")
# 单个媒体最多透出的字幕轨条数（防止异常站点返回数百条塞爆协议帧）
MAX_SUBTITLE_TRACKS = 64
# 不属于文本字幕轨的特殊语言标识（如直播聊天弹幕流）
IGNORED_SUBTITLE_LANGS = frozenset({"live_chat"})
# yt-dlp 允许扩展名集合中仅供内部使用的后缀（如 part 会与续传临时文件冲突）
INTERNAL_EXTENSIONS = frozenset(
    {"description", "json", "meta", "orig", "part", "temp", "uncut", "unknown_video", "ytdl"}
)
# 下载阶段 yt-dlp 重试用尽后不附带原始异常的网络错误提示词
NO_DATA = ("Got error", "Did not get any data blocks", "The downloaded file is empty")
GONE = frozenset({404, 410})
UNAUTHORIZED = 401
BLOCKED = frozenset({403, 412})
PROGRESS_INTERVAL = 0.2
# yt-dlp 的 HLS 下载器额外处理的字段（出现时宿主引擎不能仅凭播放列表地址下载）
HLS_EXTRAS = ("hls_aes", "extra_param_to_segment_url", "extra_param_to_key_url", "hls_media_playlist_data")

CUT_OFF = ("connection reset by peer", "unexpected_eof_while_reading", "eof occurred in violation of protocol")
CONNECT_TIMEOUT = (("connection timed out after",), ("failed to connect", "timeout was reached"))
CURL_OVER_PROXY = " over proxy "
KEYLESS = ("no key found",)
CHALLENGE_FAILED = ("n challenge solving failed", "Signature solving failed")
KEYCHAIN_FUNCTION = "_get_mac_keyring_password"
KEYRING_ERRORS = ("secretstorage", "keyring", "kwallet")
ASCII_CTRL_MIN = 32
ASCII_DEL = 127

BROWSERS: tuple[tuple[str, str], ...] = (
    ("chrome", "Chrome"),
    ("edge", "Edge"),
    ("firefox", "Firefox"),
    ("safari", "Safari"),
    ("brave", "Brave"),
    ("chromium", "Chromium"),
    ("opera", "Opera"),
    ("vivaldi", "Vivaldi"),
    ("whale", "Whale"),
)

plugin = Plugin.from_manifest(Path(__file__).with_name("plugin.json"))


class CookieJar(Protocol):
    """yt-dlp Cookie 罐读取接口。"""

    def get_cookie_header(self, url: str) -> str | None:
        """发往 `url` 时应附带的 `Cookie` 请求头。"""
        ...


class WithCookies(Protocol):
    """YoutubeDL 实例上涉及 Cookie 的属性。"""

    params: dict[str, object]

    @property
    def cookiejar(self) -> Sized:
        """首次访问时触发 Cookie 加载（含读取浏览器）。"""
        ...


def text(value: object) -> str | None:
    """提取字符串并清理孤立代理项字符。"""
    return clean_str(value) if isinstance(value, str) else None


def mapping(value: object) -> dict[str, object] | None:
    """将字典的键统一转为字符串；非字典返回 `None`。"""
    if not isinstance(value, dict):
        return None
    return {str(key): item for key, item in cast("dict[object, object]", value).items()}


def items(value: object) -> list[object]:
    """提取列表或元组元素；其余返回空列表。"""
    if isinstance(value, (list, tuple)):
        return list(cast("list[object] | tuple[object, ...]", value))
    return []


def number(value: object) -> float | None:
    """提取有限浮点数（排除布尔值、NaN 与无穷大）。"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    result = float(value)
    return result if math.isfinite(result) else None


def configure_plugin_dirs(data_dir: str | None) -> None:
    """将 `yt_dlp_plugins` 搜索路径限制在插件专属数据目录的 `plugins/` 下，屏蔽用户全局目录。"""
    yt_globals = importlib.import_module("yt_dlp.globals")
    plugin_dirs = yt_globals.plugin_dirs
    if data_dir:
        custom = Path(data_dir) / "plugins"
        plugin_dirs.value = [str(custom)] if custom.is_dir() else []
    elif plugin_dirs.value == ["default"]:
        plugin_dirs.value = []


def ensure_isolated_plugins() -> None:
    """直接从测试调用内部函数时，若尚未经过 `hello` 初始化，同样屏蔽本机全局 `yt_dlp_plugins`。"""
    yt_globals = importlib.import_module("yt_dlp.globals")
    if yt_globals.plugin_dirs.value == ["default"]:
        yt_globals.plugin_dirs.value = []


def safe_ext(value: object) -> str | None:
    """按 yt-dlp 的安全扩展名白名单（CVE-2024-38519）过滤容器后缀，剔除内部后缀。"""
    ext = text(value)
    if ext is None or not ext.isascii() or not ext.isalnum():
        return None
    utils = importlib.import_module("yt_dlp.utils._utils")
    allowed: frozenset[str] = utils._UnsafeExtensionError.ALLOWED_EXTENSIONS
    return ext if ext.lower() in allowed and ext.lower() not in INTERNAL_EXTENSIONS else None


def protocol_name(raw_protocol: str) -> str:
    """将 yt-dlp 的协议标识映射为插件协议第 1 版的规范写法。"""
    if raw_protocol in ("http", "https"):
        return "http"
    if raw_protocol in ("m3u8", "m3u8_native"):
        return "hls"
    if raw_protocol == "http_dash_segments":
        return "dash"
    return raw_protocol


def live_name(raw_status: str | None) -> str:
    """将 yt-dlp 的 `live_status` 映射为协议第 1 版的 `live` 取值。"""
    match raw_status:
        case "is_live":
            return "live"
        case "is_upcoming":
            return "upcoming"
        case "post_live":
            return "processing"
        case "was_live":
            return "recorded"
        case _:
            return "none"


def has_impersonate(value: object) -> bool:
    """判断 yt-dlp 的 `impersonate` 字段是否启用了浏览器 TLS 指纹模拟。

    在 yt-dlp 中 `None` 与 `False` 表示关闭，空串 `""` 或 `ImpersonateTarget()` 表示启用任意可用指纹。
    """
    return value not in (None, False)


def is_safe_http_url(url: str) -> bool:
    """严格校验 `http(s)` 清单地址，阻止反斜杠权威域混淆、控制字符、userinfo 与非法 IPv6/端口。"""
    if not url or any(ch.isspace() or not ch.isprintable() or ch == "\\" for ch in url):
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if not parsed.hostname:
        return False
    return parsed.username is None and parsed.password is None


def needs_plugin_download(
    fmt: Mapping[str, object],
    url: str,
    raw_protocol: str,
    *,
    hls_extras: bool,
    video_impersonate: bool = False,
) -> bool:
    """判断该格式是否需要交回本插件的 `download` 操作下载。

    RTMP 留作 `"auto"` 由宿主统一判定不支持；其余如疑似 DRM、要求浏览器 TLS 指纹（`impersonate`）、非 HTTP(S) 直链
    （如 `data:`）、带额外 HLS 参数或密钥、以及 DASH 等分片协议均标为 `"plugin"`。
    """
    if raw_protocol.startswith("rtmp"):
        return False
    if fmt.get("has_drm") == "maybe" or has_impersonate(fmt.get("impersonate")) or video_impersonate:
        return True
    if not url.startswith(("http://", "https://")):
        return True
    if raw_protocol in ("http", "https"):
        return False
    if raw_protocol in ("m3u8", "m3u8_native"):
        return hls_extras
    return True


def dash_manifest_url(
    fmt: Mapping[str, object],
    raw_protocol: str,
    *,
    hls_extras: bool,
    video_has_drm: bool = False,
    video_impersonate: bool = False,
) -> str | None:
    """提取可交由宿主 Rust 引擎并发拉取的非 DRM DASH 清单地址。

    仅在协议为 `http_dash_segments`、格式与视频级均无 DRM 标记、不要求浏览器 TLS 指纹（`impersonate`）、
    无额外 HLS 钩子参数，且 `manifest_url` 通过严格 `http(s)` URL 校验时返回；其余返回 `None` 交由插件原链路处理。
    """
    if raw_protocol != "http_dash_segments":
        return None
    if (
        bool(fmt.get("has_drm"))
        or bool(fmt.get("_has_drm"))
        or video_has_drm
        or has_impersonate(fmt.get("impersonate"))
        or video_impersonate
        or hls_extras
    ):
        return None
    manifest = text(fmt.get("manifest_url"))
    if manifest is None or not is_safe_http_url(manifest):
        return None
    return manifest


def format_of(
    fmt: Mapping[str, object],
    jar: CookieJar,
    *,
    video_extras: Mapping[str, object],
    video_has_drm: bool = False,
    video_impersonate: bool = False,
) -> InfoDict:
    """将 yt-dlp 的单个格式字典转换为协议第 1 版 `Format` 对象。"""
    url = text(fmt.get("url")) or ""
    raw_protocol = text(fmt.get("protocol")) or ""
    options = mapping(fmt.get("downloader_options")) or {}
    headers = mapping(fmt.get("http_headers")) or {}
    exact_bytes = number(fmt.get("filesize"))
    approx_bytes = number(fmt.get("filesize_approx"))
    size: InfoDict | None = None
    if exact_bytes is not None and exact_bytes >= 0:
        size = {"bytes": round(exact_bytes), "exact": True}
    elif approx_bytes is not None and approx_bytes >= 0:
        size = {"bytes": round(approx_bytes), "exact": False}

    has_extras = bool(video_extras) or any(fmt.get(key) for key in HLS_EXTRAS)
    seg_query = text(fmt.get("extra_param_to_segment_url")) or text(video_extras.get("extra_param_to_segment_url"))
    key_query = text(fmt.get("extra_param_to_key_url")) or text(video_extras.get("extra_param_to_key_url"))
    by_plugin = needs_plugin_download(
        fmt,
        url,
        raw_protocol,
        hls_extras=has_extras,
        video_impersonate=video_impersonate,
    )
    manifest_url = dash_manifest_url(
        fmt,
        raw_protocol,
        hls_extras=has_extras,
        video_has_drm=video_has_drm,
        video_impersonate=video_impersonate,
    )
    manifest_cookie = text(jar.get_cookie_header(manifest_url)) if manifest_url else None

    return {
        "id": text(fmt.get("format_id")) or "",
        "url": url,
        "protocol": protocol_name(raw_protocol),
        "ext": safe_ext(fmt.get("ext")),
        "video": text(fmt.get("vcodec")),
        "audio": text(fmt.get("acodec")),
        "width": number(fmt.get("width")),
        "height": number(fmt.get("height")),
        "fps": number(fmt.get("fps")),
        "bitrate": number(fmt.get("tbr")),
        "size": size,
        "note": text(fmt.get("format_note")),
        "language": text(fmt.get("language")),
        "language_preference": number(fmt.get("language_preference")),
        "dynamic_range": text(fmt.get("dynamic_range")),
        "headers": {clean_str(key): clean_str(str(value)) for key, value in headers.items() if key.lower() != "cookie"},
        "cookie": text(jar.get_cookie_header(url)) if url else None,
        "manifest_url": manifest_url,
        "manifest_cookie": manifest_cookie,
        "chunk_size": number(options.get("http_chunk_size")),
        "available_at": number(fmt.get("available_at")),
        "download": "plugin" if by_plugin else "auto",
        "segment_query": seg_query,
        "key_query": key_query,
    }


def entry_of(entry: Mapping[str, object]) -> InfoDict:
    """转换播放列表中的单条记录。"""
    return {
        "url": text(entry.get("url")) or text(entry.get("webpage_url")),
        "id": text(entry.get("id")),
        "title": text(entry.get("title")),
        "duration": number(entry.get("duration")),
    }


class HlsExtrasSeen:
    """在 yt-dlp 合并选中格式字段前记录视频自身携带的 `HLS_EXTRAS` 字段。"""

    def __init__(self) -> None:
        """初始化空表。"""
        self.by_video: dict[str, dict[str, object]] = {}

    def __call__(self, info: Mapping[str, object], **_flags: object) -> None:
        """作为 `match_filter` 检查原始视频字典，不拦截任何条目。"""
        found = {key: info[key] for key in HLS_EXTRAS if info.get(key)}
        if found:
            self.by_video[text(info.get("id")) or ""] = found


def _is_direct_http_protocol(raw_protocol: object) -> bool:
    """判断字幕条目的 `protocol` 字段是否为允许的单文件直链协议（缺省、`http` 或 `https`）。"""
    if raw_protocol is None:
        return True
    if not isinstance(raw_protocol, str):
        return False
    return raw_protocol.strip().lower() in ("", "http", "https")


def is_direct_subtitle_entry(entry: Mapping[str, object]) -> tuple[str, str] | None:
    """校验单条字幕候选是否为可由宿主直接拉取的单文件文本字幕，返回 `(ext, url)`。"""
    ext = (text(entry.get("ext")) or "").lower()
    url = text(entry.get("url"))
    if (
        ext not in SUBTITLE_EXTS
        or items(entry.get("fragments"))
        or not _is_direct_http_protocol(entry.get("protocol"))
        or url is None
        or not is_safe_http_url(url)
    ):
        return None
    if urllib.parse.urlsplit(url).path.lower().endswith((".m3u8", ".mpd")):
        return None
    return ext, url


def is_translated_auto_caption(url: str) -> bool:
    """判断自动字幕链接是否带 `tlang` 服务端机翻参数（用于过滤上百条自动翻译衍生轨）。"""
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query, keep_blank_values=True)
    return any(key.lower() == "tlang" for key in query)


def base_language_tag(lang: str) -> str:
    """规范化字幕语言标识以便去除 `-orig` 后缀比对重复轨。"""
    lowered = lang.strip().lower()
    return lowered.removesuffix("-orig").strip()


def sanitize_subtitle_headers(raw_headers: object) -> dict[str, str]:
    """清洗字幕请求头：剔除空白键、`Cookie` 键与 `None` 值。"""
    if not isinstance(raw_headers, dict):
        return {}
    cleaned: dict[str, str] = {}
    for raw_key, raw_val in cast("dict[object, object]", raw_headers).items():
        if not isinstance(raw_key, str) or raw_val is None:
            continue
        key = clean_str(raw_key).strip()
        if not key or key.lower() == "cookie":
            continue
        cleaned[key] = clean_str(str(raw_val))
    return cleaned


def pick_subtitle_track(
    lang: str,
    candidates: object,
    jar: CookieJar,
    *,
    auto: bool,
) -> InfoDict | None:
    """从单语种字幕候选中按格式优先级挑出一条单文件文本字幕。"""
    best_rank: int | None = None
    best_entry: Mapping[str, object] | None = None
    best_ext = ""
    best_url = ""
    for raw_item in items(candidates):
        entry = mapping(raw_item)
        if entry is None:
            continue
        direct = is_direct_subtitle_entry(entry)
        if direct is None:
            continue
        ext, url = direct
        if auto and is_translated_auto_caption(url):
            continue
        rank = SUBTITLE_EXTS.index(ext)
        if best_rank is None or rank < best_rank:
            best_rank = rank
            best_entry = entry
            best_ext = ext
            best_url = url
    if best_entry is None:
        return None
    return {
        "language": lang,
        "name": text(best_entry.get("name")),
        "auto": auto,
        "ext": best_ext,
        "url": best_url,
        "headers": sanitize_subtitle_headers(best_entry.get("http_headers")),
        "cookie": text(jar.get_cookie_header(best_url)),
    }


def _iter_subtitle_groups(raw_map: object) -> list[tuple[str, object]]:
    """仅提取键为合法非空字符串的字幕语种映射，忽略非字符串键。"""
    if not isinstance(raw_map, dict):
        return []
    result: list[tuple[str, object]] = []
    for raw_lang, candidates in cast("dict[object, object]", raw_map).items():
        if not isinstance(raw_lang, str):
            continue
        lang = clean_str(raw_lang).strip()
        if not lang or lang.lower() in IGNORED_SUBTITLE_LANGS:
            continue
        result.append((lang, candidates))
    return result


def subtitles_of(info: Mapping[str, object], jar: CookieJar) -> list[InfoDict]:
    """提取人工字幕与非机翻原声自动字幕，人工优先并按基础语言去重。"""
    tracks: list[InfoDict] = []
    seen_langs: set[str] = set()

    for is_auto, field in ((False, "subtitles"), (True, "automatic_captions")):
        for lang, candidates in _iter_subtitle_groups(info.get(field)):
            if len(tracks) >= MAX_SUBTITLE_TRACKS:
                return tracks
            base_lang = base_language_tag(lang)
            if not base_lang or base_lang in seen_langs:
                continue
            track = pick_subtitle_track(lang, candidates, jar, auto=is_auto)
            if track is None:
                continue
            seen_langs.add(base_lang)
            tracks.append(track)

    return tracks


def to_resolve_output(
    info: Mapping[str, object],
    jar: CookieJar,
    warnings: list[str],
    seen: HlsExtrasSeen,
    cookies_out: list[InfoDict],
) -> InfoDict:
    """将 yt-dlp 解析结果转换为协议第 1 版的 `resolve` 成功响应（`entries` 或 `media`）。"""
    if info.get("_type") in ("playlist", "multi_video"):
        entries = [entry_of(entry) for entry in map(mapping, items(info.get("entries"))) if entry is not None]
        return {"entries": entries}

    video_id = text(info.get("id")) or ""
    video_extras = seen.by_video.get(video_id, {})
    video_has_drm = bool(info.get("_has_drm") or info.get("has_drm"))
    video_impersonate = has_impersonate(info.get("impersonate"))
    listed = [fmt for fmt in map(mapping, items(info.get("formats"))) if fmt is not None]
    formats = [
        format_of(
            fmt,
            jar,
            video_extras=video_extras,
            video_has_drm=video_has_drm,
            video_impersonate=video_impersonate,
        )
        for fmt in listed
    ]
    if not formats and info.get("url"):
        formats = [
            format_of(
                info,
                jar,
                video_extras=video_extras,
                video_has_drm=video_has_drm,
                video_impersonate=video_impersonate,
            )
        ]

    subtitles = subtitles_of(info, jar)

    return {
        "media": {
            "source": text(info.get("extractor_key")) or "yt-dlp",
            "id": video_id,
            "title": text(info.get("title")) or "",
            "page_url": text(info.get("webpage_url")),
            "duration": number(info.get("duration")),
            "thumbnail": text(info.get("thumbnail")),
            "live": live_name(text(info.get("live_status"))),
            "uploader": text(info.get("uploader")),
            "formats": formats,
            "subtitles": subtitles,
            "has_drm": bool(info.get("_has_drm")),
            "warnings": [clean_str(warning) for warning in warnings],
            "incomplete": any(mark in warning for warning in warnings for mark in CHALLENGE_FAILED),
            "cookies": cookies_out,
        }
    }


class Logger:
    """收集 yt-dlp 警告日志，忽略普通输出（错误经异常捕获）。"""

    def __init__(self) -> None:
        """初始化空警告列表。"""
        self.warnings: list[str] = []

    def debug(self, message: str) -> None:
        """忽略调试输出。"""

    def info(self, message: str) -> None:
        """忽略普通输出。"""

    def warning(self, message: str) -> None:
        """记录警告。"""
        self.warnings.append(message)

    def error(self, message: str) -> None:
        """忽略日志侧错误（由抛出的异常统一归类）。"""


def lineage(error: BaseException) -> set[str]:
    """异常类及其继承链上所有类的名称集合。"""
    return {cls.__name__ for cls in type(error).__mro__}


def unwrapped(error: BaseException) -> BaseException:
    """剥开 `DownloadError` 包装或 `UnavailableVideoError` 底层的 `OSError`。"""
    original = error
    exc_info = items(getattr(error, "exc_info", None))
    if "DownloadError" in lineage(error) and len(exc_info) > 1 and isinstance(exc_info[1], BaseException):
        original = exc_info[1]
    if "UnavailableVideoError" in lineage(original) and isinstance(original.__context__, OSError):
        original = original.__context__
    return original


def root_of(original: BaseException) -> BaseException:
    """沿 `ExtractorError.cause` 追溯底层根因。"""
    root = original
    while "ExtractorError" in lineage(root):
        cause: object = getattr(root, "cause", None)
        if not isinstance(cause, BaseException):
            break
        root = cause
    return root


def classify(error: BaseException, *, downloading: bool = False) -> tuple[str, str]:
    """将 yt-dlp 抛出的异常归为协议第 1 版错误种类与说明文本。"""
    original = unwrapped(error)
    message = clean_str(str(getattr(original, "orig_msg", None) or original))
    root = root_of(original)
    names, causes = lineage(original), lineage(root)
    status = getattr(root, "status", None) if "HTTPError" in causes else None
    kind = "other"
    if "UnsupportedError" in names:
        kind = "unsupported"
    elif "GeoRestrictedError" in names:
        kind = "geo"
    elif status is not None:
        kind = status_kind(status, downloading=downloading)
    elif in_chain(root, from_proxy):
        kind = "proxy"
    elif cut_off(root):
        kind = "reset"
    elif connect_timed_out(root):
        kind, message = "unreachable", "建立连接超时"
    elif "TransportError" in causes or "ContentTooShortError" in names:
        kind = "network"
    elif isinstance(original, OSError):
        kind = "disk"
    elif "ExtractorError" in names and getattr(original, "expected", False) is True:
        kind = said(message)
    return kind, message


def status_kind(status: object, *, downloading: bool) -> str:
    """按 HTTP 状态码归类错误。"""
    if status in ANY_STATUS:
        return ANY_STATUS[status]
    if downloading:
        return "network"
    if status == UNAUTHORIZED:
        return "login"
    if status in BLOCKED:
        return "blocked"
    if status in GONE:
        return "unavailable"
    return "network"


def from_proxy(error: BaseException) -> bool:
    """异常是否源于代理服务器连接失败。"""
    names = lineage(error)
    if "ProxyError" in names or CURL_OVER_PROXY in str(error).lower():
        return True
    return (
        "NewConnectionError" in names
        and type(getattr(error, "conn", None)).__name__.startswith("Socks")
        and not resolving_target(error.__cause__)
    )


def resolving_target(error: BaseException | None) -> bool:
    """SOCKS4/SOCKS5 连接在本机解析目标站点域名失败（非代理自身故障）。"""
    if not isinstance(error, socket.gaierror):
        return False
    frame = error.__traceback__
    while frame is not None:
        if frame.tb_frame.f_code.co_name == "_resolve_address":
            return True
        frame = frame.tb_next
    return False


def cut_off(root: BaseException) -> bool:
    """连接建立后在对端重置或 TLS 握手/传输中途意外断开。"""

    def is_cut_off(error: BaseException) -> bool:
        if isinstance(error, (ConnectionResetError, ssl.SSLEOFError, ssl.SSLZeroReturnError)):
            return True
        return any(mark in str(error).lower() for mark in CUT_OFF)

    return in_chain(root, is_cut_off)


def connect_timed_out(root: BaseException) -> bool:
    """连接在建立阶段超时（排除连接被拒与读超时）。"""

    def is_connect_timeout(error: BaseException) -> bool:
        names = set(lineage(error))
        if {"ConnectTimeout", "ConnectTimeoutError"} & names and "NewConnectionError" not in names:
            return True
        lowered = str(error).lower()
        return any(all(mark in lowered for mark in marks) for marks in CONNECT_TIMEOUT)

    return in_chain(root, is_connect_timeout)


def in_chain(root: BaseException, test: Callable[[BaseException], bool]) -> bool:
    """沿异常的显式因果链（不含 `__context__`）查找是否存在满足 `test` 的异常。"""
    pending: list[object] = [root]
    seen: set[int] = set()
    while pending:
        error = pending.pop()
        if not isinstance(error, BaseException) or id(error) in seen:
            continue
        seen.add(id(error))
        if test(error):
            return True
        pending.extend((getattr(error, "cause", None), error.__cause__))
        if "YoutubeDLError" not in lineage(error):
            pending.extend((getattr(error, "reason", None), *error.args))
    return False


def said(message: str) -> str:
    """根据站点返回的预期错误消息区分 DRM、限流、需要登录或资源不可用。"""
    lowered = message.lower()
    if "this video is drm protected" in lowered or "known to use drm protection" in lowered:
        return "drm"
    if any(word in lowered for word in ("rate-limited", "try again later", "too many requests")):
        return "rate_limited"
    login = ("sign in", "log in", "login", "cookies", "captcha", "not a bot", "members-only", "join this channel")
    if any(word in lowered for word in login):
        return "login"
    return "unavailable"


def build_memory_cookiejar(raw_cookies: object) -> CookieJar | None:
    """将协议中的结构化 Cookie 列表直接写入内存 `YoutubeDLCookieJar`（不落盘）。

    过滤空域名、含空白或控制字符的域名及清洗后为空的 Cookie 名称；仅写入至少 1 条有效条目时返回非空罐。
    """
    listed = [mapping(item) for item in items(raw_cookies)]
    if not listed:
        return None
    cookies_mod = importlib.import_module("yt_dlp.cookies")
    jar = cookies_mod.YoutubeDLCookieJar(filename=None)
    added = 0
    for item in listed:
        if item is None:
            continue
        name = (text(item.get("name")) or "").replace("\r", "").replace("\n", "").strip()
        if not name:
            continue
        host = (text(item.get("domain")) or "").strip().lstrip(".")
        if not host or any(ch.isspace() or ord(ch) < ASCII_CTRL_MIN or ord(ch) == ASCII_DEL for ch in host):
            continue
        subdomains = bool(item.get("include_subdomains"))
        domain = f".{host}" if subdomains else host
        path = text(item.get("path")) or "/"
        secure = bool(item.get("secure"))
        exp_num = number(item.get("expires"))
        expires = int(exp_num) if exp_num is not None and exp_num > 0 else None
        value = (text(item.get("value")) or "").replace("\r", "").replace("\n", "")
        jar.set_cookie(
            http.cookiejar.Cookie(
                version=0,
                name=name,
                value=value,
                port=None,
                port_specified=False,
                domain=domain,
                domain_specified=subdomains,
                domain_initial_dot=subdomains,
                path=path,
                path_specified=True,
                secure=secure,
                expires=expires,
                discard=expires is None,
                comment=None,
                comment_url=None,
                rest={},
            )
        )
        added += 1
    return cast("CookieJar", jar) if added > 0 else None


def parse_browser_setting(raw_setting: object, url: str) -> tuple[str, str | None] | None:
    """解析设置项 `browser`（格式 `""`、`"<browser>"` 或 `"<browser>:<profile_dir>"`）。

    仅在网址命中专用解析器时启用读取浏览器 Cookie，防止通用解析器跟随页面外链时发送跨站凭据。
    """
    raw = (text(raw_setting) or "").strip()
    if not raw or not is_dedicated(url):
        return None
    browser, sep, profile = raw.partition(":")
    browser = browser.strip()
    if not browser:
        return None
    return (browser, profile if sep and profile else None)


def build_ydl_params(
    request: Mapping[str, object],
    browser: tuple[str, str | None] | None,
    quickjs: str,
    cache_dir: str,
    logger: Logger,
) -> InfoDict:
    """构造传给 `YoutubeDL` 的公共参数。"""
    js_runtimes: dict[str, object] = {"quickjs": {"path": quickjs}} if quickjs else {}
    return {
        "quiet": True,
        "logger": logger,
        "noplaylist": True,
        "extract_flat": "in_playlist",
        "playlistend": PLAYLIST_LIMIT,
        "format": "all",
        "proxy": text(request.get("proxy")) or "",
        "socket_timeout": SOCKET_TIMEOUT,
        "cookiefile": None,
        "cookiesfrombrowser": browser,
        "js_runtimes": js_runtimes,
        "cachedir": cache_dir or False,
        "warn_when_outdated": False,
    }


def remember_keychain() -> None:
    """在 macOS 同一进程内缓存已授权的钥匙串密码，避免每次请求重复弹窗。"""
    namespace = vars(importlib.import_module("yt_dlp.cookies"))
    original = cast("Callable[[str, object], bytes | None] | None", namespace.get(KEYCHAIN_FUNCTION))
    if sys.platform != "darwin" or original is None:
        return
    found: dict[str, bytes] = {}

    def remembered(name: str, logger: object) -> bytes | None:
        if name not in found:
            password = original(name, logger)
            if password is None:
                return None
            found[name] = password
        return found[name]

    namespace[KEYCHAIN_FUNCTION] = remembered


def browser_data_dirs(browser_code: str) -> list[Path]:
    """返回 `browser_code` 在当前系统上的用户数据目录列表。"""
    env_home = os.environ.get("HOME") or os.environ.get("USERPROFILE")
    home = Path(env_home) if env_home else Path.home()
    if sys.platform == "win32":
        local_env = os.environ.get("LOCALAPPDATA")
        roaming_env = os.environ.get("APPDATA")
        local = Path(local_env) if local_env else (home / "AppData/Local")
        roaming = Path(roaming_env) if roaming_env else (home / "AppData/Roaming")
        table: dict[str, list[Path]] = {
            "firefox": [
                roaming / "Mozilla/Firefox/Profiles",
                local / "Packages/Mozilla.Firefox_n80bbvh6b1yt2/LocalCache/Roaming/Mozilla/Firefox/Profiles",
            ],
            "chrome": [local / "Google/Chrome/User Data"],
            "edge": [local / "Microsoft/Edge/User Data"],
            "brave": [local / "BraveSoftware/Brave-Browser/User Data"],
            "chromium": [local / "Chromium/User Data"],
            "opera": [roaming / "Opera Software/Opera Stable"],
            "vivaldi": [local / "Vivaldi/User Data"],
            "whale": [local / "Naver/Naver Whale/User Data"],
        }
        return table.get(browser_code, [])
    if sys.platform == "darwin":
        support = home / "Library/Application Support"
        table = {
            "safari": [
                home / "Library/Cookies",
                home / "Library/Containers/com.apple.Safari/Data/Library/Cookies",
            ],
            "firefox": [support / "Firefox/Profiles"],
            "chrome": [support / "Google/Chrome"],
            "edge": [support / "Microsoft Edge"],
            "brave": [support / "BraveSoftware/Brave-Browser"],
            "chromium": [support / "Chromium"],
            "opera": [support / "com.operasoftware.Opera"],
            "vivaldi": [support / "Vivaldi"],
            "whale": [support / "Naver/Whale"],
        }
        return table.get(browser_code, [])
    xdg_env = os.environ.get("XDG_CONFIG_HOME")
    config = Path(xdg_env) if xdg_env else (home / ".config")
    table = {
        "firefox": [
            config / "mozilla/firefox",
            home / ".mozilla/firefox",
            home / ".var/app/org.mozilla.firefox/config/mozilla/firefox",
            home / ".var/app/org.mozilla.firefox/.mozilla/firefox",
            home / "snap/firefox/common/.mozilla/firefox",
        ],
        "chrome": [config / "google-chrome"],
        "edge": [config / "microsoft-edge"],
        "brave": [config / "BraveSoftware/Brave-Browser"],
        "chromium": [config / "chromium"],
        "opera": [config / "opera"],
        "vivaldi": [config / "vivaldi"],
        "whale": [config / "naver-whale"],
    }
    return table.get(browser_code, [])


def browser_access_denied(browser_code: str) -> str | None:
    """若浏览器数据目录存在但因系统权限（如 macOS 完全磁盘访问权限）无法列出，返回权限错误描述。"""
    for directory in browser_data_dirs(browser_code):
        try:
            next(directory.iterdir(), None)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except PermissionError as error:
            return f"无法读取 {directory}：{error}"
        except OSError:
            continue
    return None


def check_browser_cookies(
    ctx: Context,
    yt_dlp: ModuleType,
    ydl: WithCookies,
    browser: tuple[str, str | None] | None,
    logger: Logger,
) -> None:
    """触发浏览器 Cookie 读取；读取失败或整库无法解密时抛出 `cookies` 错误。"""
    if not browser:
        return
    ctx.stage("cookies")
    browser_code, _ = browser
    before = len(logger.warnings)
    keyring = {"darwin": "keychain", "win32": "encrypted"}.get(sys.platform, "keyring")
    try:
        len(ydl.cookiejar)
    except yt_dlp.utils.YoutubeDLError as error:
        ydl.params["cookiefile"] = None
        reason, detail = cookie_failure(error)
        if reason == "missing":
            denied = browser_access_denied(browser_code)
            if denied is not None:
                fail("cookies", denied, reason="denied", cause=error)
        if reason == "other" and any(mark in detail for mark in KEYRING_ERRORS):
            reason = keyring
        fail("cookies", detail, reason=reason, cause=error)

    keyless = [warning for warning in logger.warnings[before:] if any(mark in warning for mark in KEYLESS)]
    if keyless:
        ydl.params["cookiefile"] = None
        fail("cookies", clean_str("；".join(keyless)), reason=keyring)


def cookie_failure(error: BaseException) -> tuple[str, str]:
    """提取读取浏览器 Cookie 异常的细类与原因描述。"""
    cause = unwrapped(error)
    if "CookieLoadError" in lineage(cause) and cause.__context__ is not None:
        cause = cause.__context__
    detail = clean_str(f"{type(cause).__name__}：{cause}")
    if isinstance(cause, FileNotFoundError):
        reason = "missing"
    elif "DPAPI" in str(cause):
        reason = "encrypted"
    elif "Could not copy" in str(cause):
        reason = "locked"
    elif isinstance(cause, PermissionError):
        reason = "denied"
    else:
        reason = "other"
    return reason, detail


def claim_url(url: str) -> Literal["claim", "drm", "none"]:
    """不联网判断 `url` 在 yt-dlp 中的归属：专用解析器为 `claim`，已知 DRM 站为 `drm`，其余为 `none`。"""
    ensure_isolated_plugins()
    extractors = importlib.import_module("yt_dlp.extractor")
    unsupported = importlib.import_module("yt_dlp.extractor.unsupported")
    for extractor in extractors.gen_extractor_classes():
        if getattr(extractor, "_ENABLED", True) and extractor.suitable(url):
            real = getattr(extractor, "real_class", extractor)
            if issubclass(real, unsupported.KnownDRMIE):
                return "drm"
            if real.ie_key() == "Generic" or issubclass(real, unsupported.UnsupportedInfoExtractor):
                return "none"
            return "claim"
    return "none"


def is_dedicated(url: str) -> bool:
    """`url` 是否由 yt-dlp 的专用解析器支持。"""
    return claim_url(url) == "claim"


def site_cookies(jar: Iterable[Cookie], site: str) -> list[InfoDict]:
    """提取 Cookie 罐中属于可注册域名 `site` 及其子域的条目。"""
    return [
        {
            "domain": cookie.domain,
            "include_subdomains": cookie.domain.startswith("."),
            "path": cookie.path,
            "secure": bool(cookie.secure),
            "expires": None if cookie.expires is None else int(cookie.expires),
            "name": cookie.name,
            "value": cookie.value or "",
        }
        for cookie in jar
        if site and (cookie.domain.lstrip(".") == site or cookie.domain.endswith(f".{site}"))
    ]


def key_of(fmt: Mapping[str, object]) -> InfoDict:
    """提取与宿主 `FormatKey` 一一对应的格式属性（兼容原始 yt-dlp 格式字典与协议 `Format` 字典）。"""
    raw_id = text(fmt.get("id")) if "id" in fmt else text(fmt.get("format_id"))
    raw_video = text(fmt.get("video")) if "video" in fmt else text(fmt.get("vcodec"))
    raw_audio = text(fmt.get("audio")) if "audio" in fmt else text(fmt.get("acodec"))
    size_val: float | None = None
    if "size" in fmt:
        raw_size = fmt.get("size")
        size_map = mapping(raw_size)
        if size_map is not None:
            if size_map.get("exact") is not False:
                size_val = number(size_map.get("bytes"))
        else:
            size_val = number(raw_size)
    else:
        size_val = number(fmt.get("filesize"))
    height_val = number(fmt.get("height"))
    return {
        "id": raw_id or "",
        "ext": safe_ext(fmt.get("ext")),
        "video": raw_video,
        "audio": raw_audio,
        "height": round(height_val) if height_val is not None and height_val >= 0 else None,
        "language": text(fmt.get("language")),
        "size": round(size_val) if size_val is not None and size_val >= 0 else None,
    }


def same_format(fmt: Mapping[str, object], wanted: Mapping[str, object]) -> bool:
    """判断 yt-dlp 枚举出的格式 `fmt` 是否与请求中的 `wanted` 完全一致。"""
    actual = key_of(fmt)
    expected = key_of(wanted)
    return actual == expected


def safe_is_dir(path: Path) -> bool:
    """判断目录是否存在，无权限或系统错误时返回 `False`。"""
    try:
        return path.is_dir()
    except OSError:
        return False


def safe_is_file(path: Path) -> bool:
    """判断文件是否存在，无权限或系统错误时返回 `False`。"""
    try:
        return path.is_file()
    except OSError:
        return False


def chromium_profiles(root: Path) -> list[tuple[Path, str, str | None]]:
    """读取 Chromium 系浏览器的 `Local State`，按浏览器内顺序返回 `(目录, 名称, 账号)`。"""
    state_file = root / "Local State"
    if not safe_is_file(state_file):
        return []
    state = mapping(json.loads(state_file.read_text(encoding="utf-8"))) or {}
    profile_obj = mapping(state.get("profile")) or {}
    cache = mapping(profile_obj.get("info_cache")) or {}
    if not cache:
        return []
    raw_order = [str(item) for item in items(profile_obj.get("profiles_order")) if isinstance(item, str)]
    order = [name for name in raw_order if name in cache]
    rest = sorted(name for name in cache if name not in order)
    results: list[tuple[Path, str, str | None]] = []
    for dir_name in [*order, *rest]:
        candidate = root / dir_name
        if not safe_is_dir(candidate):
            continue
        meta = mapping(cache.get(dir_name)) or {}
        label = text(meta.get("name")) or dir_name
        account = text(meta.get("user_name")) or None
        results.append((candidate, label, account))
    return results


def firefox_profiles(dir_path: Path) -> list[tuple[Path, str, str | None]]:
    """读取 Firefox 的 `profiles.ini`，返回存在的用户资料列表。"""
    root = dir_path.parent if dir_path.name == "Profiles" else dir_path
    ini_file = root / "profiles.ini"
    if not safe_is_file(ini_file):
        return []
    sections: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for raw_line in ini_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if line.startswith("[") and line.endswith("]"):
            if current is not None:
                sections.append(current)
            header = line[1:-1]
            current = {} if header.startswith("Profile") else None
        elif current is not None and "=" in line:
            k, v = line.split("=", 1)
            current[k.strip()] = v.strip()
    if current is not None:
        sections.append(current)

    results: list[tuple[Path, str, str | None]] = []
    for sec in sections:
        rel_or_abs = sec.get("Path")
        if not rel_or_abs:
            continue
        target = (root / rel_or_abs) if sec.get("IsRelative") == "1" else Path(rel_or_abs)
        if safe_is_dir(target):
            results.append((target, sec.get("Name") or rel_or_abs, None))
    return results


def _format_profile_options(
    code: str,
    label: str,
    profiles: list[tuple[Path, str, str | None]],
) -> list[InfoDict]:
    if not profiles:
        return [{"value": code, "label": label, "enabled": True, "reason": None}]
    if len(profiles) == 1:
        p_dir, p_name, account = profiles[0]
        suffix = f"（{account}）" if account else f"（{p_name}）"
        return [{"value": f"{code}:{p_dir}", "label": f"{label}{suffix}", "enabled": True, "reason": None}]
    return [
        {
            "value": f"{code}:{p_dir}",
            "label": f"{label} · {p_name} · {account}" if account else f"{label} · {p_name}",
            "enabled": True,
            "reason": None,
        }
        for p_dir, p_name, account in profiles
    ]


def _options_for_browser(code: str, label: str) -> list[InfoDict]:
    if sys.platform == "win32" and code in ("chrome", "edge", "brave"):
        return []
    dirs = browser_data_dirs(code)
    present = (sys.platform == "darwin") if code == "safari" else any(safe_is_dir(d) for d in dirs)
    if not present:
        return []
    if browser_access_denied(code) is not None:
        reason = (
            "需要在「系统设置 → 隐私与安全性 → 完全磁盘访问权限」中允许访问后重试"
            if sys.platform == "darwin"
            else f"无权访问 {label} 数据目录"
        )
        return [{"value": code, "label": label, "enabled": False, "reason": reason}]
    if code in ("safari", "opera"):
        return [{"value": code, "label": label, "enabled": True, "reason": None}]

    try:
        profiles = (
            [p for d in dirs for p in firefox_profiles(d)]
            if code == "firefox"
            else [p for d in dirs for p in chromium_profiles(d)]
        )
    except (OSError, ValueError) as error:
        reason = f"无法读取 {label} 的用户资料：{clean_str(str(error))}"
        return [{"value": code, "label": label, "enabled": False, "reason": reason}]
    return _format_profile_options(code, label, profiles)


def discover_browser_options() -> list[InfoDict]:
    """枚举当前系统上可读取登录信息的浏览器与用户资料候选项。"""
    options: list[InfoDict] = [{"value": "", "label": "不读取", "enabled": True, "reason": None}]
    for code, label in BROWSERS:
        options.extend(_options_for_browser(code, label))
    return options


@plugin.on_hello
def on_hello(ctx: Context) -> str:
    """导入依赖库、配置数据目录下的插件路径、校验内部白名单与 QuickJS-NG 运行时，返回规范化版本号。"""
    configure_plugin_dirs(ctx.data_dir)
    yt_dlp = importlib.import_module("yt_dlp")
    importlib.import_module("yt_dlp_ejs")
    remember_keychain()

    if safe_ext("mp4") != "mp4" or safe_ext("exe") is not None:
        fail("other", "yt-dlp 的扩展名白名单与当前插件不兼容")
    try:
        probe = (claim_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ"), claim_url("https://example.com/"))
    except (ImportError, AttributeError) as error:
        fail("other", f"yt-dlp 的解析器分类接口已变更：{error}", cause=error)
    if probe != ("claim", "none"):
        fail("other", f"yt-dlp 的解析器分类结果异常：{probe}")

    quickjs = ctx.runtimes.get("quickjs") or ""
    if not quickjs:
        fail("other", "未提供 quickjs 运行时路径")
    try:
        runtimes = yt_dlp.YoutubeDL({"quiet": True, "js_runtimes": {"quickjs": {"path": quickjs}}})._js_runtimes
        rt = runtimes.get("quickjs")
        rt_info = rt.info if rt is not None else None
    except AttributeError as error:
        fail("other", f"yt-dlp 的 JavaScript 运行时接口已变更：{error}", cause=error)
    if rt_info is None or not rt_info.supported:
        fail("other", f"yt-dlp 无法识别随带的 QuickJS-NG（{quickjs}）")

    completed = subprocess.run([quickjs, "-e", "print(6 * 7)"], capture_output=True, text=True, timeout=15, check=False)
    if completed.returncode != 0 or completed.stdout.strip() != "42":
        fail("other", f"QuickJS-NG 自检执行失败：{completed.stderr.strip()}")

    metadata = importlib.import_module("importlib.metadata")
    found = str(metadata.distribution("yt-dlp").version)
    try:
        pkg_version = importlib.import_module("pip._vendor.packaging.version")
        return str(pkg_version.Version(found))
    except ModuleNotFoundError:
        return found


@plugin.on("claim")
def on_claim(_ctx: Context, req: Mapping[str, object]) -> Mapping[str, object]:
    """不发网络请求返回 yt-dlp 对该网址的认领结论。"""
    return {"claim": claim_url(text(req.get("url")) or "")}


@plugin.on("options")
def on_options(_ctx: Context, req: Mapping[str, object]) -> Mapping[str, object]:
    """查询设置项 `browser` 的动态浏览器与用户资料列表。"""
    key = text(req.get("key")) or ""
    if key != "browser":
        fail("unsupported", f"未知设置项：{key}")
    return {"options": discover_browser_options()}


@plugin.on("resolve")
def on_resolve(ctx: Context, req: Mapping[str, object]) -> Mapping[str, object]:
    """解析网页媒体格式、直播流或播放列表条目。"""
    yt_dlp = importlib.import_module("yt_dlp")
    url = text(req.get("url")) or ""
    expected_id = text(req.get("expected_id"))
    if expected_id is None:
        claimed = claim_url(url)
        if claimed == "drm":
            fail("drm", "该网站的视频受 DRM 保护，无法下载")
        if claimed == "none":
            fail("unsupported", "没有支持该网址的专用解析器")

    logger = Logger()
    seen = HlsExtrasSeen()
    memory_jar = build_memory_cookiejar(req.get("cookies"))
    browser = None if memory_jar is not None else parse_browser_setting(ctx.settings.get("browser"), url)
    quickjs = ctx.runtimes.get("quickjs") or ""
    options = {**build_ydl_params(req, browser, quickjs, ctx.cache_dir, logger), "match_filter": seen}

    with yt_dlp.YoutubeDL(options) as ydl:
        if memory_jar is not None:
            ydl.cookiejar = memory_jar
        else:
            check_browser_cookies(ctx, yt_dlp, ydl, browser, logger)
        ctx.stage("resolving")
        try:
            raw_info = ydl.extract_info(url, download=False)
        except yt_dlp.utils.YoutubeDLError as error:
            kind, message = classify(error)
            fail(kind, message, cause=error)
        sanitized = yt_dlp.YoutubeDL.sanitize_info(raw_info)
        site = text(req.get("site")) or ""
        cookies_out = site_cookies(cast("Iterable[Cookie]", ydl.cookiejar), site)
        return to_resolve_output(sanitized, ydl.cookiejar, logger.warnings, seen, cookies_out)


def _enter_download_dir(out_dir: str) -> Path | None:
    """切换到目标下载目录，返回原工作目录；目标目录不可访问时抛出 `disk` 协议错误。"""
    try:
        prev = Path.cwd()
    except OSError:
        prev = None
    try:
        os.chdir(out_dir)
    except OSError as error:
        fail("disk", clean_str(str(error)), cause=error)
    return prev


def _restore_dir(prev_cwd: Path | None) -> None:
    if prev_cwd is None:
        return
    try:
        os.chdir(prev_cwd)
    except OSError:
        return


@plugin.on("download")
def on_download(ctx: Context, req: Mapping[str, object]) -> Mapping[str, object]:
    """使用 yt-dlp 自身下载器将指定 `FormatKey` 下载到目标目录，并上报字节进度。"""
    yt_dlp = importlib.import_module("yt_dlp")
    wanted = mapping(req.get("format")) or {}
    name = text(req.get("name")) or ""
    out_dir = text(req.get("dir")) or "."
    if not name or any(ch in name for ch in "$~/\\") or name in {".", ".."}:
        fail("other", f"输出文件名不合法：{name!r}")

    logger = Logger()
    quickjs = ctx.runtimes.get("quickjs") or ""
    last_report = [0.0]

    def hook(status: object) -> None:
        state = mapping(status) or {}
        now = time.monotonic()
        if state.get("status") != "downloading" or now - last_report[0] < PROGRESS_INTERVAL:
            return
        last_report[0] = now
        total = number(state.get("total_bytes")) or number(state.get("total_bytes_estimate"))
        ctx.progress(number(state.get("downloaded_bytes")), total)

    memory_jar = build_memory_cookiejar(req.get("cookies"))
    options = build_ydl_params(req, None, quickjs, ctx.cache_dir, logger)
    options.update(
        {
            "extract_flat": False,
            "outtmpl": {"default": name.replace("%", "%%")},
            "progress_hooks": [hook],
            "continuedl": True,
            "overwrites": False,
            "fixup": "never",
            "skip_unavailable_fragments": False,
            "external_downloader": {"default": "native"},
        }
    )

    picked: list[bool] = []

    def select(select_ctx: Mapping[str, object]) -> list[object]:
        chosen = [fmt for fmt in items(select_ctx.get("formats")) if same_format(mapping(fmt) or {}, wanted)][:1]
        picked.append(bool(chosen))
        return chosen

    options["format"] = select
    prev_cwd = _enter_download_dir(out_dir)
    try:
        with yt_dlp.YoutubeDL(options) as ydl:
            if memory_jar is not None:
                ydl.cookiejar = memory_jar
            try:
                ydl.extract_info(text(req.get("url")) or "", download=True)
            except yt_dlp.utils.YoutubeDLError as error:
                if picked == [False]:
                    fail("changed", f"站点未提供所选格式 {wanted.get('id')}", cause=error)
                kind, message = classify(error, downloading=picked == [True])
                if (
                    kind == "other"
                    and picked == [True]
                    and unwrapped(error) is error
                    and any(marker in message for marker in NO_DATA)
                ):
                    kind = "network"
                fail(kind, message, cause=error)
    finally:
        _restore_dir(prev_cwd)

    skipped = [warning for warning in logger.warnings if "Skipping fragment" in warning]
    if skipped:
        fail("network", clean_str("；".join(skipped)))
    return {}


if __name__ == "__main__":
    plugin.run()

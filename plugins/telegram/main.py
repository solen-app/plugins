"""Telegram Solen 协议第 2 版插件。

基于 Telegram API（TDLib / `solen_tdjson`）实现扫码与手机号验证码登录、两步验证、频道与已保存消息浏览、
单条消息解析、断点续传下载与缓存清理；遵循按账号多路复用会话（`session: multiplex / account`）契约。
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import copy
import datetime as dt
import hashlib
import importlib
import json
import os
import platform
import re
import shutil
import sqlite3
import threading
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NoReturn, Protocol, cast

import solen_plugin
import telegram_forum as forum

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Mapping, Sequence

PLUGIN_ID = "telegram"
MANIFEST_PATH = Path(__file__).resolve().parent / "plugin.json"

DEFAULT_API_ID = 2040
DEFAULT_API_HASH = "b18441a1ff607e10a989891a5462e627"

MIN_QR_EXPIRES_SECONDS = 60
QR_POLL_MS = 1500
TD_RECV_TIMEOUT_SECONDS = 0.1
TD_CALL_TIMEOUT_SECONDS = 25.0
TD_START_TIMEOUT_SECONDS = 15.0
TD_CONTROL_PROXY_TIMEOUT_SECONDS = 2.5
TD_CLOSE_TIMEOUT_SECONDS = 2.5
TD_LOGOUT_TIMEOUT_SECONDS = 4.0
TD_DOWNLOAD_POLL_INTERVAL = 0.2
TD_MSG_ID_SHIFT = 20
TD_MSG_ID_UNIT = 1 << TD_MSG_ID_SHIFT
MAX_SERVER_MESSAGE = (1 << 31) - 1
CHANNEL_BASE = 1_000_000_000_000
MAX_CHANNEL_NUMBER = 997_852_516_352
MIN_MONOFORUM_NUMBER = 1_002_147_483_649
MAX_MONOFORUM_NUMBER = 3_000_000_000_000
BROWSE_HOST = "telegram.solen.invalid"
BROWSE_PREFIX = f"https://{BROWSE_HOST}/"

MAX_LABEL_BYTES = 256
MAX_ACCOUNT_FIELD_BYTES = 128
MAX_NOTE_BYTES = 4096
MAX_TEXT_BYTES = 4096
MAX_LIST_ITEMS = 100
MAX_BROWSE_REPLY_BYTES = 256 * 1024
MAX_NAVIGATION_ITEMS = 10_000
MAX_NAVIGATION_BYTES = 32 * 1024 * 1024
# 首批与文件夹、提示等共用一行。后续只传新增行，保留外层协议字段空间。
CHAT_BATCH_SIZE = 20
FIRST_CHAT_BYTES = 128 * 1024
EXTEND_CHAT_BYTES = MAX_BROWSE_REPLY_BYTES - 1024
MAX_VISIBLE_AVATARS = 2
MEDIA_BATCH_SIZE = 20
MAX_MEDIA_BATCHES = 10_000
MIN_CHUNK_BYTES = 64 * 1024
MAX_CHUNK_BYTES = 256 * 1024
COPY_BUF_BYTES = 1024 * 1024
OTP_MIN_LENGTH = 4
OTP_DEFAULT_LENGTH = 6
OTP_MAX_LENGTH = 12
MIN_PORT = 1
MAX_PORT = 65535
ELLIPSIS_BYTES = 3
MAX_EXT_LEN = 16
TD_ERR_BAD_REQUEST = 400
TD_ERR_UNAUTHORIZED = 401
TD_ERR_TOO_MANY_REQUESTS = 429
TD_TRANSIENT_SERVER_ERRORS = frozenset({500, 502, 503, 504})
ERR_UNSUPPORTED = "unsupported"
ERR_OTHER = "other"
BYTES_PER_KIB = 1024
BYTES_PER_MIB = 1024 * 1024
BYTES_PER_GIB = 1024 * 1024 * 1024
SECONDS_PER_MINUTE = 60
SECONDS_PER_HOUR = 3600

TELEGRAM_HOSTS: frozenset[str] = frozenset({"t.me", "telegram.me", "telegram.dog"})
RESERVED_USERNAMES: frozenset[str] = frozenset(
    {
        "c",
        "s",
        "joinchat",
        "addstickers",
        "addemoji",
        "addtheme",
        "addlist",
        "proxy",
        "socks",
        "bg",
        "iv",
        "login",
        "invoice",
        "share",
        "boost",
        "giftcode",
        "nft",
        "m",
        "setlanguage",
        "confirmphone",
        "contact",
        "a",
        "k",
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
USERNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
DIGITS_RE = re.compile(r"^[0-9]+$")
MIME_TO_EXT: dict[str, str] = {
    "video/mp4": "mp4",
    "video/quicktime": "mov",
    "video/x-matroska": "mkv",
    "video/webm": "webm",
    "video/x-msvideo": "avi",
    "video/mpeg": "mpeg",
    "audio/mpeg": "mp3",
    "audio/mp4": "m4a",
    "audio/x-m4a": "m4a",
    "audio/aac": "aac",
    "audio/ogg": "ogg",
    "audio/opus": "opus",
    "audio/flac": "flac",
    "audio/wav": "wav",
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/webp": "webp",
    "image/gif": "gif",
    "application/pdf": "pdf",
    "application/zip": "zip",
    "application/x-7z-compressed": "7z",
    "application/x-rar-compressed": "rar",
    "application/gzip": "gz",
    "application/x-tar": "tar",
    "application/epub+zip": "epub",
}
MIME_AUDIO_CODEC: dict[str, str] = {
    "audio/mpeg": "mp3",
    "audio/mp4": "mp4a",
    "audio/x-m4a": "mp4a",
    "audio/aac": "mp4a",
    "audio/ogg": "opus",
    "audio/opus": "opus",
    "audio/flac": "flac",
    "audio/wav": "pcm",
}
EXPIRED_AUTH_STATES: frozenset[str] = frozenset(
    {
        "authorizationStateWaitPhoneNumber",
        "authorizationStateWaitEmailAddress",
        "authorizationStateWaitEmailCode",
        "authorizationStateWaitCode",
        "authorizationStateWaitOtherDeviceConfirmation",
        "authorizationStateWaitRegistration",
        "authorizationStateWaitPassword",
        "authorizationStateLoggingOut",
        "authorizationStateClosing",
        "authorizationStateClosed",
    }
)
FORBIDDEN_ERROR_MARKERS: tuple[str, ...] = (
    "CHANNEL_PRIVATE",
    "CHAT_ADMIN_REQUIRED",
    "USER_NOT_PARTICIPANT",
    "ACCESS_DENIED",
    "HAVE NO ACCESS",
    "CHAT_RESTRICTED",
    "CHANNEL_INVALID",
)
EXPIRED_ERROR_MARKERS: tuple[str, ...] = (
    "UNAUTHORIZED",
    "AUTH_KEY_UNREGISTERED",
    "AUTH_KEY_INVALID",
    "SESSION_REVOKED",
    "SESSION_EXPIRED",
    "USER_DEACTIVATED",
)
UNAVAILABLE_ERROR_MARKERS: tuple[str, ...] = (
    "MESSAGE_ID_INVALID",
    "MSG_ID_INVALID",
    "MESSAGE NOT FOUND",
    "MESSAGE_NOT_FOUND",
    "CHAT NOT FOUND",
    "CHAT_NOT_FOUND",
    "USERNAME_NOT_OCCUPIED",
    "USERNAME_INVALID",
    "PEER_ID_INVALID",
    "FILE_REFERENCE_EXPIRED",
)
MEDIA_TYPE_FILTERS: dict[str, str] = {
    "video": "searchMessagesFilterVideo",
    "photo": "searchMessagesFilterPhoto",
    "animation": "searchMessagesFilterAnimation",
    "audio": "searchMessagesFilterAudio",
    "document": "searchMessagesFilterDocument",
    "all": "searchMessagesFilterEmpty",
}


def _i18n(zh_hans: str, zh_hant: str, en: str) -> dict[str, str]:
    return {"zh-Hans": zh_hans, "zh-Hant": zh_hant, "en": en}


LINK_ERROR_MESSAGES: dict[str, dict[str, str]] = {
    "comment_invalid": _i18n(
        "Telegram 评论链接参数无效，请重新复制具体的评论消息链接。",
        "Telegram 評論連結參數無效，請重新複製具體的評論訊息連結。",
        "Invalid Telegram comment link parameter. Copy the link to a specific comment message and try again.",
    ),
    "thread_invalid": _i18n(
        "Telegram 话题链接参数无效，请重新复制具体的话题消息链接。",
        "Telegram 話題連結參數無效，請重新複製具體的話題訊息連結。",
        "Invalid Telegram topic or thread parameter. Copy the link to a specific topic message and try again.",
    ),
    "thread_conflict": _i18n(
        "Telegram 链接中的路径话题编号与 thread 参数不一致，请核对链接后重试。",
        "Telegram 連結中的路徑話題編號與 thread 參數不一致，請核對連結後重試。",
        "The topic ID in the Telegram link path conflicts with the thread query parameter.",
    ),
    "comment_forbidden": _i18n(
        "当前账号无权访问该频道的讨论组或评论区，请加入对应讨论组后重试。",
        "目前帳號無權存取該頻道的討論群組或評論區，請加入對應討論群組後重試。",
        "Your account does not have access to this channel's discussion group or comments. "
        "Join the discussion group and try again.",
    ),
    "comment_unavailable": _i18n(
        "未找到该评论消息：评论可能已删除、频道未开启评论区，或当前账号无法读取关联讨论组。",
        "找不到該評論訊息：評論可能已刪除、頻道未開啟評論區，或目前帳號無法讀取關聯討論群組。",
        "Comment message not found. It may have been deleted, comments may be disabled, "
        "or the linked discussion group is unavailable.",
    ),
    "topic_forbidden": _i18n(
        "当前账号无权访问该群组话题或消息，请确认已加入群组并拥有查看权限。",
        "目前帳號無權存取該群組話題或訊息，請確認已加入群組並擁有檢視權限。",
        "Your account does not have access to this group topic or message. "
        "Make sure you have joined the group and can view it.",
    ),
    "topic_unavailable": _i18n(
        "未找到该话题消息：话题或消息可能已删除，请核对链接后重试。",
        "找不到該話題訊息：話題或訊息可能已刪除，請核對連結後重試。",
        "Topic message not found. The topic or message may have been deleted.",
    ),
    "topic_mismatch": _i18n(
        "目标消息不属于链接指定的话题，请重新复制该消息的链接。",
        "目標訊息不屬於連結指定的話題，請重新複製該訊息的連結。",
        "The target message does not belong to the topic specified in the link.",
    ),
}


def _pick_locale_message(key: str, locale: str = "") -> str:
    table = LINK_ERROR_MESSAGES[key]
    normalized = locale.strip().lower().replace("_", "-")
    if normalized.startswith("en"):
        return table["en"]
    if any(tag in normalized for tag in ("zh-hant", "zh-tw", "zh-hk", "zh-mo")):
        return table["zh-Hant"]
    return table["zh-Hans"]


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


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    if max_bytes <= ELLIPSIS_BYTES:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    cut = encoded[: max_bytes - ELLIPSIS_BYTES].decode("utf-8", errors="ignore").rstrip()
    return f"{cut}..." if cut else "..."


def _is_control(ch: str) -> bool:
    return unicodedata.category(ch) == "Cc"


def _single_line(text: str, max_bytes: int = MAX_LABEL_BYTES, *, fallback: str = "—") -> str:
    cleaned = "".join(" " if _is_control(ch) else ch for ch in text)
    collapsed = " ".join(cleaned.split())
    if not collapsed:
        return fallback
    return _truncate_utf8(collapsed, max_bytes)


def _multiline_note(text: str, max_bytes: int = MAX_NOTE_BYTES) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = "".join(" " if _is_control(ch) and ch not in "\n\t" else ch for ch in normalized).strip()
    return _truncate_utf8(cleaned, max_bytes)


def _format_bytes(size: int) -> str:
    if size <= 0:
        return ""
    if size >= BYTES_PER_GIB:
        return f"{size / BYTES_PER_GIB:.2f} GB"
    if size >= BYTES_PER_MIB:
        return f"{size / BYTES_PER_MIB:.1f} MB"
    if size >= BYTES_PER_KIB:
        return f"{size / BYTES_PER_KIB:.1f} KB"
    return f"{size} B"


def _format_duration(seconds: float | None) -> str:
    if seconds is None or seconds <= 0:
        return ""
    total = round(seconds)
    hours, rem = divmod(total, SECONDS_PER_HOUR)
    minutes, secs = divmod(rem, SECONDS_PER_MINUTE)
    if hours > 0:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes}:{secs:02d}"


def _sanitize_ext(raw_ext: str | None) -> str | None:
    if not raw_ext:
        return None
    ext = raw_ext.strip().lstrip(".").lower()
    if not ext or len(ext) > MAX_EXT_LEN or not ext.isascii() or not ext.isalnum():
        return None
    if ext in UNSAFE_EXTENSIONS:
        return None
    return ext


def _ext_from_name_or_mime(file_name: str, mime_type: str, default: str | None = None) -> str | None:
    if file_name:
        suffix = Path(file_name).suffix
        clean = _sanitize_ext(suffix)
        if clean is not None:
            return clean
    if mime_type:
        mapped = MIME_TO_EXT.get(mime_type.lower().split(";")[0].strip())
        clean = _sanitize_ext(mapped)
        if clean is not None:
            return clean
    return _sanitize_ext(default)


def _to_telegram_msg_num(td_message_id: int) -> int:
    if td_message_id >= TD_MSG_ID_UNIT:
        return td_message_id >> TD_MSG_ID_SHIFT
    return td_message_id


def _system_version() -> str:
    sys_name = platform.system().strip()
    if sys_name == "Darwin":
        mac_ver = platform.mac_ver()[0].strip()
        return f"macOS {mac_ver}" if mac_ver else f"macOS {platform.release()}".strip()
    if sys_name == "Windows":
        win_ver = platform.version().strip()
        return f"Windows {win_ver}" if win_ver else "Windows"
    release = platform.release().strip()
    if sys_name and release:
        return f"{sys_name} {release}"
    return sys_name or "Desktop"


def _resolve_credentials(settings: Mapping[str, object]) -> tuple[int, str]:
    set_id = _as_str(settings.get("api_id")).strip()
    set_hash = _as_str(settings.get("api_hash")).strip()
    if set_id or set_hash:
        raw_id, raw_hash = set_id, set_hash
    else:
        raw_id = os.environ.get("SOLEN_TELEGRAM_API_ID", "").strip()
        raw_hash = os.environ.get("SOLEN_TELEGRAM_API_HASH", "").strip()
    if not raw_id and not raw_hash:
        return DEFAULT_API_ID, DEFAULT_API_HASH
    if not raw_id or not raw_hash:
        solen_plugin.fail(
            "other",
            "Telegram API 凭据未填写完整：请同时填写自定义 API ID 与 API Hash，或全部留空以使用内置凭据",
        )
    if not DIGITS_RE.match(raw_id) or int(raw_id) <= 0:
        solen_plugin.fail(
            "other",
            "Telegram API ID 格式无效：请填写正整数",
        )
    return int(raw_id), raw_hash


def parse_proxy_to_tdlib(proxy_url: str) -> dict[str, object]:
    """将宿主代理地址转换为 TDLib 1.8.72 嵌套 `addProxy` 或 `disableProxy` 请求。"""
    trimmed = proxy_url.strip()
    if not trimmed:
        return {"@type": "disableProxy"}
    try:
        parsed = urllib.parse.urlsplit(trimmed)
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("proxy", "代理地址或端口不合法", cause=err)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    if not host or port is None or not (MIN_PORT <= port <= MAX_PORT):
        solen_plugin.fail("proxy", "代理地址缺少有效主机或端口")
    username = urllib.parse.unquote(parsed.username or "")
    password = urllib.parse.unquote(parsed.password or "")
    if scheme in {"socks5", "socks5h"}:
        proxy_type: dict[str, object] = {
            "@type": "proxyTypeSocks5",
            "username": username,
            "password": password,
        }
    elif scheme in {"http", "https"}:
        proxy_type = {
            "@type": "proxyTypeHttp",
            "username": username,
            "password": password,
            "http_only": False,
        }
    else:
        solen_plugin.fail("proxy", f"TDLib 不支持代理协议：{scheme}")
    return {
        "@type": "addProxy",
        "proxy": {
            "@type": "proxy",
            "server": host,
            "port": port,
            "type": proxy_type,
        },
        "enable": True,
    }


@dataclass(frozen=True)
class ParsedLink:
    """message_id 始终使用 TDLib 的消息编号，公开用户名与评论链接需由 TDLib 确定会话。"""

    canonical_url: str
    message_id: int
    chat_id: int | None = None
    is_import: bool = False
    topic_id: int | None = None
    comment_id: int | None = None
    source_chat_id: int | None = None


def _is_channel_number(number: int) -> bool:
    # TDLib 为加密聊天预留了普通频道与频道私信（monoforum）之间的编号区间。
    return 0 < number <= MAX_CHANNEL_NUMBER or MIN_MONOFORUM_NUMBER <= number <= MAX_MONOFORUM_NUMBER


def _browse_prefix(account_id: str, media_id: str) -> str:
    # 续传解析先收到消息坐标，获取消息后才能核对附件。两个 128 位摘要分别约束这两步。
    return BROWSE_PREFIX + hashlib.sha256(f"{account_id}:{media_id}".encode()).hexdigest()[:32]


def _browse_url(account_id: str, media_id: str, file_uid: str) -> str:
    return (
        _browse_prefix(account_id, media_id)
        + hashlib.sha256(f"{account_id}:{media_id}:{file_uid}".encode()).hexdigest()[:32]
    )


@contextlib.contextmanager
def _import_index(ctx: solen_plugin.Context) -> Generator[sqlite3.Connection, None, None]:
    # 仅保存确认导入的坐标和文件标识，随宿主的账号目录一起清除。
    try:
        with contextlib.closing(sqlite3.connect(Path(ctx.data_dir) / "imports.sqlite3")) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS imports (url TEXT PRIMARY KEY, media_id TEXT NOT NULL, "
                "file_uid TEXT NOT NULL) WITHOUT ROWID"
            )
            yield db
    except sqlite3.Error as err:
        msg = f"无法读写 Telegram 账号的本地导入记录，请检查存储空间和目录权限后重试（{err}）"
        raise solen_plugin.PluginError(ERR_OTHER, msg) from err


def _parse_browse_link(url: str, ctx: solen_plugin.Context, media_id: str, file_uid: str | None) -> ParsedLink:
    if not ctx.account_id:
        solen_plugin.fail("account_required", "请使用导入时的 Telegram 账号登录", reason="missing")
    if not media_id:
        with _import_index(ctx) as db:
            row = db.execute("SELECT media_id, file_uid FROM imports WHERE url = ?", (url,)).fetchone()
        if row is None:
            solen_plugin.fail("unavailable", "本机没有这条预览记录。重新登录后，请从会话列表重新导入。")
        media_id, file_uid = row
    chat_id, message_id = _parse_media_id(media_id)
    if not url.startswith(_browse_prefix(ctx.account_id, media_id)):
        solen_plugin.fail("changed", "账号或消息与导入时不一致，请使用原账号重新选择媒体")
    if file_uid is not None and url != _browse_url(ctx.account_id, media_id, file_uid):
        solen_plugin.fail("changed", "附件与导入记录不一致，请从会话列表重新导入")
    return ParsedLink(url, message_id, chat_id, is_import=True)


def _parse_query_id(
    params: dict[str, list[str]],
    name: str,
    error_key: str,
    locale: str = "",
) -> int | None:
    values = [item.strip() for key, items in params.items() if key.lower() == name for item in items]
    if not values:
        return None
    parsed_nums: set[int] = set()
    for raw in values:
        if not raw or not DIGITS_RE.fullmatch(raw):
            solen_plugin.fail("unavailable", _pick_locale_message(error_key, locale))
        num = int(raw)
        if not 0 < num <= MAX_SERVER_MESSAGE:
            solen_plugin.fail("unavailable", _pick_locale_message(error_key, locale))
        parsed_nums.add(num)
    if len(parsed_nums) != 1:
        solen_plugin.fail("unavailable", _pick_locale_message(error_key, locale))
    return next(iter(parsed_nums))


@dataclass(frozen=True)
class _LinkQuery:
    comment_num: int | None = None
    thread_num: int | None = None
    locale: str = ""


def parse_telegram_url(
    raw_url: str,
    ctx: solen_plugin.Context,
    media_id: str,
    file_uid: str | None = None,
    *,
    locale: str = "",
) -> ParsedLink:
    """本机导入记录仅在当前账号中解析。Telegram 消息、话题与评论链接按公开或私有规则解析。"""
    parsed = urllib.parse.urlsplit(raw_url)
    host = (parsed.hostname or "").lower()
    if host == BROWSE_HOST:
        return _parse_browse_link(raw_url, ctx, media_id, file_uid)
    if parsed.scheme.lower() not in {"http", "https"} or host not in TELEGRAM_HOSTS:
        solen_plugin.fail("unsupported", "不支持的 Telegram 链接主机")
    query_params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    link_query = _LinkQuery(
        comment_num=_parse_query_id(query_params, "comment", "comment_invalid", locale),
        thread_num=_parse_query_id(query_params, "thread", "thread_invalid", locale),
        locale=locale,
    )
    path = parsed.path.removesuffix("/")
    private = re.fullmatch(r"/c/([0-9]{1,13})/(?:([0-9]{1,10})/)?([0-9]{1,10})", path)
    if private:
        ref, topic, number = private.groups()
        channel = int(ref)
        if not _is_channel_number(channel):
            solen_plugin.fail("unavailable", "无效的 Telegram 频道编号")
        return _server_link(f"c/{channel}", topic, number, -CHANNEL_BASE - channel, link_query)
    public = re.fullmatch(r"/([^/]+)/(?:([0-9]{1,10})/)?([0-9]{1,10})", path)
    preview = re.fullmatch(r"/s/([^/]+)/([0-9]{1,10})", path)
    if preview:
        username, number = preview.groups()
        topic = None
    elif public:
        username, topic, number = public.groups()
    else:
        solen_plugin.fail("unavailable", "请提供具体的 Telegram 单条消息链接")
    if username.lower() in RESERVED_USERNAMES or not USERNAME_RE.fullmatch(username):
        solen_plugin.fail("unsupported", "不支持的 Telegram 链接路径")
    return _server_link(username, topic, number, None, link_query)


def _server_link(
    source: str,
    topic: str | None,
    number: str,
    chat_id: int | None = None,
    query: _LinkQuery | None = None,
) -> ParsedLink:
    opts = query or _LinkQuery()
    message_num = int(number)
    if not 0 < message_num <= MAX_SERVER_MESSAGE:
        solen_plugin.fail("unavailable", "无效的 Telegram 话题或消息编号")
    path_topic: int | None = None
    if topic is not None:
        path_topic = int(topic)
        if not 0 < path_topic <= MAX_SERVER_MESSAGE:
            solen_plugin.fail("unavailable", _pick_locale_message("thread_invalid", opts.locale))
    if path_topic is not None and opts.thread_num is not None and path_topic != opts.thread_num:
        solen_plugin.fail("unavailable", _pick_locale_message("thread_conflict", opts.locale))
    resolved_topic = path_topic if path_topic is not None else opts.thread_num
    if opts.comment_num is not None:
        base_source = f"{source}/{path_topic}" if path_topic is not None else source
        query_str = f"comment={opts.comment_num}"
        if opts.thread_num is not None:
            query_str = f"{query_str}&thread={opts.thread_num}"
        return ParsedLink(
            f"https://t.me/{base_source}/{message_num}?{query_str}",
            opts.comment_num << TD_MSG_ID_SHIFT,
            chat_id=None,
            topic_id=resolved_topic,
            comment_id=opts.comment_num,
            source_chat_id=chat_id,
        )
    canonical_source = f"{source}/{resolved_topic}" if resolved_topic is not None else source
    return ParsedLink(
        f"https://t.me/{canonical_source}/{message_num}",
        message_num << TD_MSG_ID_SHIFT,
        chat_id,
        topic_id=resolved_topic,
    )


def _parse_media_id(media_id: str) -> tuple[int, int]:
    if not re.fullmatch(r"-?[1-9][0-9]{0,12}:[1-9][0-9]{0,15}", media_id):
        solen_plugin.fail("changed", "无法确认原消息编号，请重新选择媒体")
    left, right = media_id.split(":")
    return int(left), int(right)


class TdTransport(Protocol):
    """TDLib 底层 JSON 传输接口（隔离真实 `solen_tdjson` 与离线测试桩）。"""

    @property
    def version(self) -> str:
        """底层 `solen_tdjson` 版本号。"""
        ...

    def create_client_id(self) -> int:
        """创建新的 TDLib 客户端标识。"""
        ...

    def send(self, client_id: int, request: bytes) -> None:
        """异步发送 JSON 请求字节。"""
        ...

    def receive(self, timeout: float) -> bytes | None:
        """接收下一条响应或更新事件。"""
        ...

    def execute(self, request: bytes) -> bytes | None:
        """同步执行 TDLib 静态请求。"""
        ...


class RealTdTransport:
    """封装动态加载的 `solen_tdjson` 原生模块。"""

    def __init__(self, module: object) -> None:
        """验证并绑定 `solen_tdjson` 模块的四个核心导出函数与版本号。"""
        self._create = cast("Callable[[], int]", getattr(module, "td_create_client_id", None))
        self._send = cast("Callable[[int, bytes], None]", getattr(module, "td_send", None))
        self._receive = cast("Callable[[float], bytes | None]", getattr(module, "td_receive", None))
        self._execute = cast("Callable[[bytes], bytes | None]", getattr(module, "td_execute", None))
        if not all(callable(fn) for fn in (self._create, self._send, self._receive, self._execute)):
            solen_plugin.fail("other", "solen_tdjson 模块缺少必需的接口导出")
        raw_ver = getattr(module, "__version__", "")
        self._version = str(raw_ver) if raw_ver else "unknown"

    @property
    def version(self) -> str:
        """返回 `solen_tdjson.__version__`。"""
        return self._version

    def create_client_id(self) -> int:
        """调用 `solen_tdjson.td_create_client_id()`。"""
        return self._create()

    def send(self, client_id: int, request: bytes) -> None:
        """调用 `solen_tdjson.td_send()`。"""
        self._send(client_id, request)

    def receive(self, timeout: float) -> bytes | None:
        """调用 `solen_tdjson.td_receive()`。"""
        return self._receive(timeout)

    def execute(self, request: bytes) -> bytes | None:
        """调用 `solen_tdjson.td_execute()`。"""
        return self._execute(request)


def _load_real_transport() -> TdTransport:
    try:
        mod = importlib.import_module("solen_tdjson")
    except (ImportError, OSError) as err:
        solen_plugin.fail("other", f"无法加载 solen_tdjson 原生库：{err}", cause=err)
    transport = RealTdTransport(mod)
    try:
        raw = transport.execute(b'{"@type":"getOption","name":"version"}')
    except (OSError, AttributeError, RuntimeError, TypeError, ValueError) as err:
        solen_plugin.fail("other", f"无法加载 solen_tdjson 原生库：{err}", cause=err)
    if not raw:
        solen_plugin.fail("other", "solen_tdjson 原生库自检未返回版本信息")
    return transport


class TdCallError(RuntimeError):
    """TDLib 返回的 `@type == "error"` 结构化错误。"""

    def __init__(self, code: int, message: str) -> None:
        """记录 TDLib 错误码与错误说明。"""
        super().__init__(message)
        self.code = code
        self.message = message


def map_td_error(
    err: TdCallError,
    *,
    default_kind: str = "other",
    account_id: str | None = None,
    private_context: bool = False,
) -> solen_plugin.PluginError:
    """将 TDLib 错误映射为 Solen 协议 2 错误分类。"""
    upper = err.message.upper()
    if err.code == TD_ERR_UNAUTHORIZED or any(marker in upper for marker in EXPIRED_ERROR_MARKERS):
        return solen_plugin.AccountRequiredError(
            f"账号登录状态已失效，请重新登录（{err.message}）",
            reason="expired",
            account_id=account_id,
        )
    if any(marker in upper for marker in FORBIDDEN_ERROR_MARKERS) or (
        private_context and ("CHAT NOT FOUND" in upper or "CHAT_NOT_FOUND" in upper)
    ):
        return solen_plugin.AccountRequiredError(
            f"当前账号无权访问此频道或消息（{err.message}）",
            reason="forbidden",
            account_id=account_id,
        )
    if err.code == TD_ERR_TOO_MANY_REQUESTS or "FLOOD_WAIT" in upper or "TOO MANY REQUESTS" in upper:
        return solen_plugin.PluginError("rate_limited", f"Telegram 请求过于频繁，请稍后重试（{err.message}）")
    if any(marker in upper for marker in UNAVAILABLE_ERROR_MARKERS):
        return solen_plugin.PluginError("unavailable", f"目标消息或频道不存在（{err.message}）")
    kind = default_kind
    detail = err.message or f"TDLib 错误（{err.code}）"
    if "PROXY" in upper or "SOCKS" in upper:
        kind, detail = "proxy", f"代理连接失败：{err.message}"
    elif "TIMEOUT" in upper or "NETWORK" in upper or "CONNECTION" in upper:
        kind, detail = "network", f"Telegram 网络连接异常：{err.message}"
    return solen_plugin.PluginError(kind, detail)


@dataclass
class _PendingCall:
    event: threading.Event = field(default_factory=threading.Event)
    response: dict[str, object] | None = None


@dataclass(frozen=True)
class _TdStartConfig:
    data_dir: str
    cache_dir: str
    api_id: int
    api_hash: str
    proxy: str


class TdClient:
    """单客户端全双工 TDLib 调度器：后台接收线程路由响应、认证状态与文件下载更新。"""

    def __init__(self, transport: TdTransport) -> None:
        """保存传输后端并初始化内部同步原语（尚未打开任何数据库文件）。"""
        self._transport = transport
        self._client_id: int | None = None
        self._stop = threading.Event()
        self._recv_thread: threading.Thread | None = None

        self._seq_lock = threading.Lock()
        self._seq = 0
        self._pending: dict[str, _PendingCall] = {}

        self._auth_cond = threading.Condition()
        self._auth_state: dict[str, object] = {}

        self._folders_lock = threading.Lock()
        self._folders_update: dict[str, object] | None = None

        self._file_cond = threading.Condition()
        self._files: dict[int, dict[str, object]] = {}

        self._proxy_lock = threading.Lock()
        self._applied_proxy: str | None = None
        self._started = False

    @property
    def auth_state_type(self) -> str:
        """返回最近收到的 `authorizationState` 类型名。"""
        with self._auth_cond:
            return _as_str(self._auth_state.get("@type"))

    @property
    def auth_state(self) -> dict[str, object]:
        """返回最近收到的完整 `authorizationState` 快照。"""
        with self._auth_cond:
            return dict(self._auth_state)

    def start(self, config: _TdStartConfig, *, ctx: solen_plugin.Context | None = None) -> None:
        """初始化 TDLib 客户端、应用初始代理并等待离开 `WaitTdlibParameters` 状态；任一步失败均回收客户端与线程。"""
        if self._started:
            return
        normalized_proxy = config.proxy.strip()
        proxy_payload = parse_proxy_to_tdlib(normalized_proxy)
        with contextlib.suppress(Exception):
            self._transport.execute(
                json.dumps({"@type": "setLogVerbosityLevel", "new_verbosity_level": 0}).encode("utf-8")
            )
        db_dir = Path(config.data_dir) / "db"
        files_dir = Path(config.cache_dir) / "files"
        db_dir.mkdir(parents=True, exist_ok=True)
        files_dir.mkdir(parents=True, exist_ok=True)

        self._client_id = self._transport.create_client_id()
        self._stop.clear()
        self._recv_thread = threading.Thread(target=self._recv_loop, name="tdlib-recv", daemon=True)
        self._recv_thread.start()

        try:
            # TDLib 会从账号数据库恢复代理。直连也要显式下发，且必须等参数就绪后再等代理响应。
            proxy_extra, proxy_waiter = self._send_call(proxy_payload, ctx=ctx)
            self.call(
                {
                    "@type": "setTdlibParameters",
                    "use_test_dc": False,
                    "database_directory": str(db_dir),
                    "files_directory": str(files_dir),
                    "database_encryption_key": "",
                    "use_file_database": True,
                    "use_chat_info_database": True,
                    "use_message_database": True,
                    "use_secret_chats": False,
                    "api_id": config.api_id,
                    "api_hash": config.api_hash,
                    "system_language_code": "en",
                    "device_model": "Solen Desktop",
                    "system_version": _system_version(),
                    "application_version": str(PLUGIN_VERSION),
                },
                timeout=TD_START_TIMEOUT_SECONDS,
                ctx=ctx,
            )
            try:
                self._await_call(proxy_payload["@type"], proxy_extra, proxy_waiter, timeout=10.0, ctx=ctx)
            except TdCallError as err:
                raise map_td_error(err, default_kind="proxy") from err
            self._applied_proxy = normalized_proxy
            self._started = True
            self.wait_auth_not_in({"", "authorizationStateWaitTdlibParameters"}, timeout=TD_START_TIMEOUT_SECONDS)
        except BaseException:
            self.close(timeout=1.0)
            raise

    def apply_proxy(
        self,
        proxy_url: str,
        *,
        timeout: float = 10.0,
        ctx: solen_plugin.Context | None = None,
    ) -> None:
        """将代理配置应用到当前运行的 TDLib 实例（幂等去重）。"""
        normalized = proxy_url.strip()
        with self._proxy_lock:
            if self._applied_proxy == normalized:
                return
            # 超时并不代表 TDLib 没有执行请求。失败后不能再按旧线路发送业务请求。
            self._applied_proxy = None
            payload = parse_proxy_to_tdlib(normalized)
            try:
                extra, waiter = self._send_call(payload, ctx=ctx)
                self._await_call(payload["@type"], extra, waiter, timeout=timeout, ctx=ctx)
            except TdCallError as err:
                raise map_td_error(err, default_kind="proxy") from err
            self._applied_proxy = normalized

    def send_nowait(self, request: Mapping[str, object]) -> None:
        """向 TDLib 异步发包而不等待响应（用于 `ctx.on_cancel` 立即触发 `cancelDownloadFile`）。"""
        cid = self._client_id
        if cid is None:
            return
        raw = json.dumps(dict(request), ensure_ascii=False).encode("utf-8")
        with contextlib.suppress(Exception):
            self._transport.send(cid, raw)

    def _send_call(
        self,
        request: Mapping[str, object],
        *,
        ctx: solen_plugin.Context | None = None,
    ) -> tuple[str, _PendingCall]:
        if ctx is not None:
            ctx.check_cancelled()
        cid = self._client_id
        if cid is None:
            solen_plugin.fail("other", "TDLib 客户端尚未初始化")
        with self._seq_lock:
            self._seq += 1
            extra = f"req-{self._seq}"
            waiter = _PendingCall()
            self._pending[extra] = waiter

        if ctx is not None:
            ctx.on_cancel(waiter.event.set)

        wire = dict(request)
        wire["@extra"] = extra
        try:
            self._transport.send(cid, json.dumps(wire, ensure_ascii=False).encode("utf-8"))
        except (OSError, RuntimeError, TypeError, ValueError) as err:
            with self._seq_lock:
                self._pending.pop(extra, None)
            solen_plugin.fail("other", f"发送 TDLib 请求失败：{err}", cause=err)
        return extra, waiter

    def _await_call(
        self,
        req_type: object,
        extra: str,
        waiter: _PendingCall,
        *,
        timeout: float,
        ctx: solen_plugin.Context | None = None,
    ) -> dict[str, object]:
        signalled = waiter.event.wait(timeout=timeout)
        if not signalled or waiter.response is None:
            with self._seq_lock:
                self._pending.pop(extra, None)
            if ctx is not None:
                ctx.check_cancelled()
            if self._stop.is_set():
                raise solen_plugin.CancelledError
            solen_plugin.fail("network", f"TDLib 请求 {req_type} 超时（{timeout:.0f} 秒）")

        resp = waiter.response
        if resp.get("@type") == "error":
            raise TdCallError(_as_int(resp.get("code")), _as_str(resp.get("message")))
        return resp

    def call(
        self,
        request: Mapping[str, object],
        *,
        timeout: float = TD_CALL_TIMEOUT_SECONDS,
        ctx: solen_plugin.Context | None = None,
    ) -> dict[str, object]:
        """发送带唯一 `@extra` 的请求并阻塞等待匹配的 TDLib 响应（支持 `ctx` 协作取消即时唤醒）。"""
        # 与代理切换互斥的只有发包，等待响应时仍允许其他请求和控制帧并发。
        with self._proxy_lock:
            if self._started and self._applied_proxy is None:
                solen_plugin.fail("proxy", "代理切换失败，请检查代理设置后重试")
            extra, waiter = self._send_call(request, ctx=ctx)
        return self._await_call(request.get("@type"), extra, waiter, timeout=timeout, ctx=ctx)

    @property
    def cached_folders(self) -> dict[str, object] | None:
        """接收线程只替换整个账号快照，调用方只读。None 表示尚未收到文件夹信息。"""
        with self._folders_lock:
            return self._folders_update

    def folder_state(self, ctx: solen_plugin.Context) -> dict[str, object] | None:
        """仅在主动打开或刷新列表时读取缺少的初始快照。"""
        cached = self.cached_folders
        if cached is not None:
            return cached
        state = self.call({"@type": "getCurrentState"}, ctx=ctx)
        if not isinstance(state.get("updates"), list):
            solen_plugin.fail("other", "Telegram 未返回当前会话状态，请刷新文件夹")
        updates = (_as_dict(item) for item in reversed(_as_list(state["updates"])))
        snapshot = next((u for u in updates if u.get("@type") == "updateChatFolders"), None)
        with self._folders_lock:
            # 查询期间可能收到更新，过期快照不能覆盖新分组。
            if self._folders_update is None:
                self._folders_update = snapshot
            return self._folders_update

    def ensure_saved_chat(self, chat_id: int, ctx: solen_plugin.Context) -> None:
        """已核对账号的本人私聊在新数据库中可能尚未建立，先在本地初始化再读取消息。"""
        if str(chat_id) != ctx.account_id:
            return
        try:
            chat = self.call({"@type": "createPrivateChat", "user_id": chat_id, "force": True}, ctx=ctx)
        except TdCallError as err:
            raise map_td_error(err, account_id=ctx.account_id) from err
        kind = _as_dict(chat.get("type"))
        if chat.get("id") != chat_id or kind.get("@type") != "chatTypePrivate" or kind.get("user_id") != chat_id:
            solen_plugin.fail("changed", "无法确认当前账号的「已保存的消息」会话，请重新登录")

    def wait_auth_not_in(self, excluded: set[str], *, timeout: float) -> dict[str, object]:
        """等待 `authorizationState` 离开 `excluded` 集合或超时。"""
        deadline = time.monotonic() + timeout
        with self._auth_cond:
            while _as_str(self._auth_state.get("@type")) in excluded:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._stop.is_set():
                    break
                self._auth_cond.wait(timeout=min(remaining, 0.25))
            return dict(self._auth_state)

    def wait_auth_change(self, previous_state: Mapping[str, object], *, timeout: float) -> dict[str, object]:
        """等待 `authorizationState` 与 `previous_state` 不同或超时。"""
        deadline = time.monotonic() + timeout
        with self._auth_cond:
            while self._auth_state == previous_state:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._stop.is_set():
                    break
                self._auth_cond.wait(timeout=min(remaining, 0.25))
            return dict(self._auth_state)

    def wait_file_update(
        self,
        file_id: int,
        *,
        prev_snapshot: Mapping[str, object] | None,
        timeout: float,
    ) -> dict[str, object] | None:
        """等待指定 `file_id` 的文件状态更新并返回最新快照。"""
        deadline = time.monotonic() + timeout
        with self._file_cond:
            while True:
                if self._stop.is_set():
                    raise solen_plugin.CancelledError
                current = self._files.get(file_id)
                if current is not None and current != prev_snapshot:
                    return dict(current)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return dict(current) if current is not None else None
                self._file_cond.wait(timeout=min(remaining, TD_DOWNLOAD_POLL_INTERVAL))

    def _record_file_snapshot(self, file_obj: Mapping[str, object]) -> None:
        """仅接收线程写入快照，按接收顺序处理文件响应与 updateFile 事件。"""
        fid = _as_int(file_obj.get("id"))
        if fid <= 0:
            return
        with self._file_cond:
            self._files[fid] = dict(file_obj)
            self._file_cond.notify_all()

    def get_file_snapshot(self, file_id: int) -> dict[str, object] | None:
        """读取当前缓存的 `file_id` 状态快照。"""
        with self._file_cond:
            cur = self._files.get(file_id)
            return dict(cur) if cur is not None else None

    def logout_and_close(self, *, timeout: float = TD_LOGOUT_TIMEOUT_SECONDS) -> None:
        """通知 Telegram 服务端注销当前会话并等待 `authorizationStateClosed` 后停线程。"""
        if self._client_id is None:
            return
        if self.auth_state_type == "authorizationStateClosed":
            self._stop_receiver()
            return
        if self.auth_state_type == "authorizationStateReady":
            with contextlib.suppress(Exception):
                self.send_nowait({"@type": "logOut"})
            self._wait_closed(timeout)
        else:
            self.close(timeout=min(timeout, TD_CLOSE_TIMEOUT_SECONDS))
            return
        self._stop_receiver()

    def close(self, *, timeout: float = TD_CLOSE_TIMEOUT_SECONDS) -> None:
        """优雅关闭 TDLib 实例并等待 `authorizationStateClosed`，避免退出时 C++ 析构崩溃。"""
        if self._client_id is None:
            return
        if self.auth_state_type != "authorizationStateClosed":
            self.send_nowait({"@type": "close"})
            self._wait_closed(timeout)
        self._stop_receiver()

    def _wait_closed(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        with self._auth_cond:
            while _as_str(self._auth_state.get("@type")) != "authorizationStateClosed":
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._stop.is_set():
                    break
                self._auth_cond.wait(timeout=min(remaining, 0.1))

    def _stop_receiver(self) -> None:
        self._stop.set()
        with self._auth_cond:
            self._auth_cond.notify_all()
        with self._file_cond:
            self._file_cond.notify_all()
        with self._seq_lock:
            for waiter in self._pending.values():
                waiter.event.set()
            self._pending.clear()
        thread = self._recv_thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=0.3)
        self._recv_thread = None
        self._client_id = None
        self._started = False

    def _recv_loop(self) -> None:
        while not self._stop.is_set():
            try:
                raw = self._transport.receive(TD_RECV_TIMEOUT_SECONDS)
            except (OSError, RuntimeError):
                time.sleep(0.05)
                continue
            if not raw:
                continue
            try:
                event = _as_dict(json.loads(raw.decode("utf-8")))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not event:
                continue
            cid = event.get("@client_id")
            if cid is not None and self._client_id is not None and _as_int(cid, -1) != self._client_id:
                continue
            self._dispatch_event(event)

    def _dispatch_event(self, event: dict[str, object]) -> None:
        ev_type = _as_str(event.get("@type"))
        if ev_type in {"file", "updateFile"}:
            # 先更新快照再唤醒请求线程，避免调用方回写旧响应覆盖后续的完成事件。
            self._record_file_snapshot(event if ev_type == "file" else _as_dict(event.get("file")))

        extra = _as_str(event.get("@extra"))
        if extra:
            with self._seq_lock:
                waiter = self._pending.pop(extra, None)
            if waiter is not None:
                waiter.response = event
                waiter.event.set()

        if ev_type == "updateAuthorizationState":
            state = _as_dict(event.get("authorization_state"))
            if state:
                with self._auth_cond:
                    self._auth_state = state
                    self._auth_cond.notify_all()
        elif ev_type == "updateChatFolders":
            with self._folders_lock:
                self._folders_update = event


type MediaKind = Literal["video", "audio", "document", "photo", "animation", "voice_note", "video_note"]


@dataclass(frozen=True)
class ExtractedMedia:
    """从单条 TDLib 消息提取出的可下载文件与元数据。"""

    file_id: int
    unique_id: str
    title: str
    ext: str | None
    video: str | None
    audio: str | None
    width: int | None
    height: int | None
    duration: float | None
    size: int | None
    exact_size: bool
    kind: MediaKind


def _extract_caption(content: Mapping[str, object]) -> str:
    caption = _as_dict(content.get("caption"))
    text = _as_str(caption.get("text")).strip()
    if not text:
        return ""
    first_line = text.splitlines()[0].strip()
    return _single_line(first_line, MAX_LABEL_BYTES, fallback="")


def _file_size_info(file_obj: Mapping[str, object]) -> tuple[int | None, bool]:
    size = _as_int(file_obj.get("size"))
    if size > 0:
        return size, True
    expected = _as_int(file_obj.get("expected_size"))
    if expected > 0:
        return expected, False
    return None, False


def _file_unique_id(file_obj: Mapping[str, object]) -> str:
    remote = _as_dict(file_obj.get("remote"))
    uid = _as_str(remote.get("unique_id")).strip()
    if not uid:
        solen_plugin.fail("unavailable", "无法确认 Telegram 附件标识，请在原消息上传完成后重试")
    return uid


def _title_from(file_name: str, caption: str, fallback: str) -> str:
    if file_name.strip():
        stem = Path(file_name.strip()).stem.strip()
        if stem:
            return _single_line(stem, MAX_LABEL_BYTES, fallback=fallback)
    if caption:
        return _single_line(caption, MAX_LABEL_BYTES, fallback=fallback)
    return _single_line(fallback, MAX_LABEL_BYTES)


def extract_media_from_message(message: Mapping[str, object]) -> ExtractedMedia | None:
    """从 TDLib `message` 对象提取可下载附件；无媒体内容时返回 `None`。"""
    chat_id = _as_int(message.get("chat_id"))
    message_id = _as_int(message.get("id"))
    content = _as_dict(message.get("content"))
    ctype = _as_str(content.get("@type"))
    caption = _extract_caption(content)
    fallback_title = f"telegram_{chat_id}_{_to_telegram_msg_num(message_id)}"

    extractors: dict[str, Callable[[Mapping[str, object], str, str], ExtractedMedia | None]] = {
        "messageVideo": _extract_video,
        "messageDocument": _extract_document,
        "messageAudio": _extract_audio,
        "messageAnimation": _extract_animation,
        "messageVoiceNote": _extract_voice_note,
        "messageVideoNote": _extract_video_note,
        "messagePhoto": _extract_photo,
    }
    extractor = extractors.get(ctype)
    if extractor is None:
        return None
    return extractor(content, caption, fallback_title)


def _extract_video(
    content: Mapping[str, object],
    caption: str,
    fallback: str,
) -> ExtractedMedia | None:
    video = _as_dict(content.get("video"))
    fobj = _as_dict(video.get("video"))
    fid = _as_int(fobj.get("id"))
    if fid <= 0:
        return None
    file_name = _as_str(video.get("file_name"))
    mime = _as_str(video.get("mime_type"))
    size, exact = _file_size_info(fobj)
    dur = _as_int(video.get("duration"))
    width = _as_int(video.get("width"))
    height = _as_int(video.get("height"))
    return ExtractedMedia(
        file_id=fid,
        unique_id=_file_unique_id(fobj),
        title=_title_from(file_name, caption, fallback),
        ext=_ext_from_name_or_mime(file_name, mime, "mp4"),
        video=None,
        audio=None,
        width=width if width > 0 else None,
        height=height if height > 0 else None,
        duration=float(dur) if dur > 0 else None,
        size=size,
        exact_size=exact,
        kind="video",
    )


def _extract_document(
    content: Mapping[str, object],
    caption: str,
    fallback: str,
) -> ExtractedMedia | None:
    doc = _as_dict(content.get("document"))
    fobj = _as_dict(doc.get("document"))
    fid = _as_int(fobj.get("id"))
    if fid <= 0:
        return None
    file_name = _as_str(doc.get("file_name"))
    mime = _as_str(doc.get("mime_type")).lower().split(";")[0].strip()
    size, exact = _file_size_info(fobj)
    if mime.startswith("video/"):
        video_track: str | None = None
        audio_track: str | None = None
        kind: MediaKind = "video"
    elif mime.startswith("audio/"):
        video_track = "none"
        audio_track = MIME_AUDIO_CODEC.get(mime)
        kind = "audio"
    else:
        # 协议 2 单文件通用资产约定：非音视频文档显式标记 video="none", audio="none"
        video_track = "none"
        audio_track = "none"
        kind = "document"
    return ExtractedMedia(
        file_id=fid,
        unique_id=_file_unique_id(fobj),
        title=_title_from(file_name, caption, fallback),
        ext=_ext_from_name_or_mime(file_name, mime),
        video=video_track,
        audio=audio_track,
        width=None,
        height=None,
        duration=None,
        size=size,
        exact_size=exact,
        kind=kind,
    )


def _extract_audio(
    content: Mapping[str, object],
    caption: str,
    fallback: str,
) -> ExtractedMedia | None:
    audio = _as_dict(content.get("audio"))
    fobj = _as_dict(audio.get("audio"))
    fid = _as_int(fobj.get("id"))
    if fid <= 0:
        return None
    file_name = _as_str(audio.get("file_name"))
    mime = _as_str(audio.get("mime_type")).lower().split(";")[0].strip()
    performer = _as_str(audio.get("performer")).strip()
    track_title = _as_str(audio.get("title")).strip()
    if performer and track_title:
        title = _single_line(f"{performer} - {track_title}", MAX_LABEL_BYTES, fallback=fallback)
    elif track_title:
        title = _single_line(track_title, MAX_LABEL_BYTES, fallback=fallback)
    else:
        title = _title_from(file_name, caption, fallback)
    size, exact = _file_size_info(fobj)
    dur = _as_int(audio.get("duration"))
    return ExtractedMedia(
        file_id=fid,
        unique_id=_file_unique_id(fobj),
        title=title,
        ext=_ext_from_name_or_mime(file_name, mime, "mp3"),
        video="none",
        audio=MIME_AUDIO_CODEC.get(mime, "mp3"),
        width=None,
        height=None,
        duration=float(dur) if dur > 0 else None,
        size=size,
        exact_size=exact,
        kind="audio",
    )


def _extract_animation(
    content: Mapping[str, object],
    caption: str,
    fallback: str,
) -> ExtractedMedia | None:
    anim = _as_dict(content.get("animation"))
    fobj = _as_dict(anim.get("animation"))
    fid = _as_int(fobj.get("id"))
    if fid <= 0:
        return None
    file_name = _as_str(anim.get("file_name"))
    mime = _as_str(anim.get("mime_type"))
    size, exact = _file_size_info(fobj)
    dur = _as_int(anim.get("duration"))
    width = _as_int(anim.get("width"))
    height = _as_int(anim.get("height"))
    return ExtractedMedia(
        file_id=fid,
        unique_id=_file_unique_id(fobj),
        title=_title_from(file_name, caption, fallback),
        ext=_ext_from_name_or_mime(file_name, mime, "mp4"),
        video=None,
        audio="none",
        width=width if width > 0 else None,
        height=height if height > 0 else None,
        duration=float(dur) if dur > 0 else None,
        size=size,
        exact_size=exact,
        kind="animation",
    )


def _extract_voice_note(
    content: Mapping[str, object],
    caption: str,
    fallback: str,
) -> ExtractedMedia | None:
    voice = _as_dict(content.get("voice_note"))
    fobj = _as_dict(voice.get("voice"))
    fid = _as_int(fobj.get("id"))
    if fid <= 0:
        return None
    mime = _as_str(voice.get("mime_type"))
    size, exact = _file_size_info(fobj)
    dur = _as_int(voice.get("duration"))
    return ExtractedMedia(
        file_id=fid,
        unique_id=_file_unique_id(fobj),
        title=_title_from("", caption, fallback),
        ext=_ext_from_name_or_mime("", mime, "ogg"),
        video="none",
        audio="opus",
        width=None,
        height=None,
        duration=float(dur) if dur > 0 else None,
        size=size,
        exact_size=exact,
        kind="voice_note",
    )


def _extract_video_note(
    content: Mapping[str, object],
    caption: str,
    fallback: str,
) -> ExtractedMedia | None:
    vnote = _as_dict(content.get("video_note"))
    fobj = _as_dict(vnote.get("video"))
    fid = _as_int(fobj.get("id"))
    if fid <= 0:
        return None
    size, exact = _file_size_info(fobj)
    dur = _as_int(vnote.get("duration"))
    length = _as_int(vnote.get("length"))
    return ExtractedMedia(
        file_id=fid,
        unique_id=_file_unique_id(fobj),
        title=_title_from("", caption, fallback),
        ext="mp4",
        video=None,
        audio=None,
        width=length if length > 0 else None,
        height=length if length > 0 else None,
        duration=float(dur) if dur > 0 else None,
        size=size,
        exact_size=exact,
        kind="video_note",
    )


def _extract_photo(
    content: Mapping[str, object],
    caption: str,
    fallback: str,
) -> ExtractedMedia | None:
    photo = _as_dict(content.get("photo"))
    sizes = [_as_dict(s) for s in _as_list(photo.get("sizes"))]
    best: dict[str, object] = {}
    best_score = -1
    for item in sizes:
        fobj = _as_dict(item.get("photo"))
        if _as_int(fobj.get("id")) <= 0:
            continue
        area = _as_int(item.get("width")) * _as_int(item.get("height"))
        fsize = _as_int(fobj.get("size")) or _as_int(fobj.get("expected_size"))
        score = area if area > 0 else fsize
        if score >= best_score:
            best_score = score
            best = item
    fobj = _as_dict(best.get("photo"))
    fid = _as_int(fobj.get("id"))
    if fid <= 0:
        return None
    size, exact = _file_size_info(fobj)
    return ExtractedMedia(
        file_id=fid,
        unique_id=_file_unique_id(fobj),
        title=_title_from("", caption, fallback),
        ext="jpg",
        video="none",
        audio="none",
        width=None,
        height=None,
        duration=None,
        size=size,
        exact_size=exact,
        kind="photo",
    )


def build_account_meta(me: Mapping[str, object]) -> dict[str, object]:
    """从 TDLib `getMe` 结果构造不含任何敏感凭据的协议 2 `account` 对象。"""
    uid = _as_int(me.get("id"))
    if uid <= 0:
        solen_plugin.fail("other", "未能从 Telegram 获取有效的账号编号")
    first = _as_str(me.get("first_name")).strip()
    last = _as_str(me.get("last_name")).strip()
    full_name = " ".join(part for part in (first, last) if part)
    usernames = _as_dict(me.get("usernames"))
    editable = _as_str(usernames.get("editable_username")).strip()
    active_list = [_as_str(u).strip() for u in _as_list(usernames.get("active_usernames")) if _as_str(u).strip()]
    legacy_username = _as_str(me.get("username")).strip()
    username = editable or (active_list[0] if active_list else "") or legacy_username

    display_name = _single_line(full_name or username or f"User {uid}", MAX_ACCOUNT_FIELD_BYTES)
    account: dict[str, object] = {"id": str(uid), "name": display_name}
    if username:
        account["handle"] = _single_line(f"@{username.lstrip('@')}", MAX_ACCOUNT_FIELD_BYTES)
    return account


def _extract_sponsored_text(sponsored_msg: Mapping[str, object]) -> str:
    content = _as_dict(sponsored_msg.get("content"))
    text_obj = _as_dict(content.get("text"))
    body = _as_str(text_obj.get("text")).strip()
    if not body:
        caption_obj = _as_dict(content.get("caption"))
        body = _as_str(caption_obj.get("text")).strip()
    sponsor = _as_dict(sponsored_msg.get("sponsor"))
    sponsor_info = _as_str(sponsored_msg.get("additional_info")).strip()
    title = _as_str(sponsored_msg.get("title")).strip()
    sponsor_url = _as_str(sponsor.get("url")).strip()
    parts = [p for p in (title, body, sponsor_url, sponsor_info) if p]
    return " · ".join(parts)


@dataclass
class _LoginFlowState:
    rev: int = 0
    mode: str = "qr"
    last_qr_link: str = ""
    phone: str = ""
    password_hint: str = ""
    code_type: str = ""
    next_code_type: str = ""
    code_length: int = OTP_DEFAULT_LENGTH


_OTP_CHANNEL_HINTS: dict[str, tuple[str, str, str]] = {
    "authenticationCodeTypeTelegramMessage": (
        "验证码已发送至你已登录的其他 Telegram 设备（请查看 Telegram 官方服务通知）。",
        "驗證碼已傳送至你已登入的其他 Telegram 裝置（請查看 Telegram 官方服務通知）。",
        "A verification code has been sent to your other Telegram app (check Telegram service notifications).",
    ),
    "authenticationCodeTypeSms": (
        "验证码已通过手机短信发送，请查收并输入。",
        "驗證碼已透過手機簡訊傳送，請查收並輸入。",
        "A verification code has been sent via SMS. Please check your messages.",
    ),
    "authenticationCodeTypeCall": (
        "Telegram 正在通过语音电话播报验证码，请接听后输入。",
        "Telegram 正在透過語音電話播報驗證碼，請接聽後輸入。",
        "Telegram is calling your phone to read the verification code.",
    ),
    "authenticationCodeTypeFlashCall": (
        "Telegram 正在通过闪拨来电发送验证码，请输入来电号码中的验证数字。",
        "Telegram 正在透過閃撥來電傳送驗證碼，請輸入來電號碼中的驗證數字。",
        "Telegram is placing a flash call. Enter the digits from the incoming phone number.",
    ),
    "authenticationCodeTypeMissedCall": (
        "Telegram 正在通过未接来电发送验证码，请输入来电号码末尾的验证数字。",
        "Telegram 正在透過未接來電傳送驗證碼，請輸入來電號碼末尾的驗證數字。",
        "Telegram is placing a missed call. Enter the last digits of the incoming phone number.",
    ),
    "authenticationCodeTypeFragment": (
        "验证码已发送至 Fragment 平台，请在 Fragment 查看并输入。",
        "驗證碼已傳送至 Fragment 平台，請在 Fragment 查看並輸入。",
        "A verification code has been sent via Fragment.",
    ),
    "authenticationCodeTypeFirebaseAndroid": (
        "验证码已通过手机短信发送，请查收并输入。",
        "驗證碼已透過手機簡訊傳送，請查收並輸入。",
        "A verification code has been sent via SMS. Please check your messages.",
    ),
    "authenticationCodeTypeFirebaseIos": (
        "验证码已通过手机短信发送，请查收并输入。",
        "驗證碼已透過手機簡訊傳送，請查收並輸入。",
        "A verification code has been sent via SMS. Please check your messages.",
    ),
}
_OTP_DEFAULT_HINT: tuple[str, str, str] = (
    "验证码已发送，请查看已登录的 Telegram 客户端或手机短信。",
    "驗證碼已傳送，請查看已登入的 Telegram 用戶端或手機簡訊。",
    "A verification code has been sent. Check your Telegram app or SMS.",
)


def _update_flow_code_info(flow: _LoginFlowState, state: Mapping[str, object]) -> None:
    code_info = _as_dict(state.get("code_info"))
    cur_type = _as_dict(code_info.get("type"))
    next_type = _as_dict(code_info.get("next_type"))
    flow.code_type = _as_str(cur_type.get("@type"))
    flow.next_code_type = _as_str(next_type.get("@type"))
    raw_len = _as_int(cur_type.get("length"), 0)
    if raw_len > OTP_MAX_LENGTH:
        flow.code_length = OTP_MAX_LENGTH
    elif raw_len >= OTP_MIN_LENGTH:
        flow.code_length = raw_len
    elif flow.code_type == "authenticationCodeTypeFlashCall":
        flow.code_length = OTP_MAX_LENGTH
    else:
        flow.code_length = OTP_DEFAULT_LENGTH


def _rmtree_with_retry(path: Path) -> None:
    max_attempts = 5
    last_err: OSError | None = None
    for attempt in range(max_attempts):
        if not path.exists():
            return
        try:
            shutil.rmtree(path)
        except OSError as err:
            last_err = err
            if attempt + 1 < max_attempts:
                time.sleep(0.05)
        else:
            return
    if path.exists():
        solen_plugin.fail("other", f"重置临时登录状态目录失败：{last_err}")


def _otp_delivery_hint(code_type: str, *, resent: bool = False) -> tuple[str, str, str]:
    zh_hans, zh_hant, en = _OTP_CHANNEL_HINTS.get(code_type, _OTP_DEFAULT_HINT)
    if not resent:
        return zh_hans, zh_hant, en
    return (
        f"已重新发送验证码。{zh_hans}",
        f"已重新傳送驗證碼。{zh_hant}",
        f"Verification code resent. {en}",
    )


def _login_error(err: TdCallError, *, qr: bool = False) -> dict[str, str]:
    # Telegram 的错误消息可能带用户输入，仅显示可操作的原因与状态码。
    reason = err.message.upper()
    if err.code == TD_ERR_TOO_MANY_REQUESTS or "FLOOD_WAIT" in reason:
        return _i18n("请求过于频繁，请稍后重试。", "請求過於頻繁，請稍後重試。", "Too many attempts. Try again later.")
    if qr:
        return _i18n(
            f"二维码加载失败（{err.code}），请改用手机号登录或检查代理设置。",
            f"QR 碼載入失敗（{err.code}），請改用手機號碼登入或檢查代理設定。",
            f"Could not load the QR code ({err.code}). Sign in by phone or check your proxy.",
        )
    return _verification_error(err.code, reason)


def _verification_error(code: int, reason: str) -> dict[str, str]:
    if "PHONE_CODE_EXPIRED" in reason:
        return _i18n(
            "验证码已过期，请重新获取。", "驗證碼已過期，請重新取得。", "Your code expired. Request a new one."
        )
    if "PHONE_CODE_INVALID" in reason:
        return _i18n(
            "验证码不正确，请输入最新收到的验证码。",
            "驗證碼不正確，請輸入最新收到的驗證碼。",
            "Incorrect code. Enter the most recent code you received.",
        )
    if "PASSWORD_HASH_INVALID" in reason:
        return _i18n(
            "两步验证密码不正确，请重试。",
            "兩步驟驗證密碼不正確，請重試。",
            "Incorrect two-step verification password. Try again.",
        )
    if "PHONE_NUMBER_INVALID" in reason:
        return _i18n("请检查手机号和国际区号。", "請檢查手機號碼和國碼。", "Check your phone number and country code.")
    return _i18n(
        f"Telegram 未能完成验证（{code}），请稍后重试。",
        f"Telegram 未能完成驗證（{code}），請稍後重試。",
        f"Telegram could not verify your request ({code}). Try again later.",
    )


def _error_note(message: dict[str, str]) -> dict[str, object]:
    return {"type": "note", "text": message["zh-Hans"], "text_i18n": message, "tone": "error"}


def _chat_folders(update: dict[str, object] | None) -> dict[str, dict[str, str]]:
    custom: dict[str, dict[str, str]] = {}
    position = 0
    if update is not None:
        if not isinstance(update.get("chat_folders"), list):
            solen_plugin.fail("other", "Telegram 未返回文件夹列表，请刷新")
        for item in _as_list(update["chat_folders"]):
            folder = _as_dict(item)
            key = _as_int(folder.get("id"))
            formatted = _as_dict(_as_dict(folder.get("name")).get("text"))
            title = _single_line(_as_str(formatted.get("text")), fallback="")
            if key <= 0 or str(key) in custom or not title:
                solen_plugin.fail("other", "Telegram 文件夹信息不完整，请刷新")
            custom[str(key)] = _i18n(title, title, title)
        position = _as_int(update.get("main_chat_list_position"))
    if len(custom) + 2 > MAX_LIST_ITEMS or not 0 <= position <= len(custom):
        solen_plugin.fail("other", "Telegram 文件夹数量或顺序异常，请刷新")
    ordered = list(custom.items())
    ordered.insert(position, ("main", _i18n("所有聊天", "所有聊天", "All chats")))
    ordered.append(("archive", _i18n("已归档", "已封存", "Archived")))
    return dict(ordered)


def _folder_items(folders: dict[str, dict[str, str]]) -> list[dict[str, object]]:
    items: list[dict[str, object]] = []
    for index, (key, label) in enumerate(folders.items(), 1):
        item: dict[str, object] = {"id": key, "title": label["zh-Hans"]}
        if key in {"main", "archive"}:
            item["title_i18n"] = label
        if any(
            other != key and any(name[lang] == text for lang, text in label.items()) for other, name in folders.items()
        ):
            if key == "archive":
                detail = _i18n("Telegram 归档会话", "Telegram 封存對話", "Telegram archive")
            elif key == "main":
                detail = _i18n("Telegram 默认列表", "Telegram 預設清單", "Telegram main list")
            else:
                detail = _i18n(
                    f"Telegram 中第 {index} 个标签页", f"Telegram 中第 {index} 個分頁", f"Tab {index} in Telegram"
                )
            item.update(detail=detail["zh-Hans"], detail_i18n=detail)
        items.append(item)
    return items


def _chat_list(key: str) -> dict[str, object]:
    if key == "main":
        return {"@type": "chatListMain"}
    if key == "archive":
        return {"@type": "chatListArchive"}
    return {"@type": "chatListFolder", "chat_folder_id": int(key)}


def _chat_in_list(chat: Mapping[str, object], key: str) -> bool:
    # chat.positions 只描述排序，实际成员资格由 chat_lists 决定。
    if not isinstance(chat.get("chat_lists"), list):
        solen_plugin.fail("other", "无法确认会话所属的文件夹，请刷新")
    return _chat_list(key) in _as_list(chat["chat_lists"])


def _browse_action(key: str, label: dict[str, str], send: list[str]) -> dict[str, object]:
    return {"id": key, "label": label["zh-Hans"], "label_i18n": label, "send": send}


@dataclass
class _BrowseChatInfo:
    chat_id: int
    title: str
    detail: dict[str, str]
    is_channel: bool
    is_saved: bool = False
    supergroup_id: int | None = None
    is_forum: bool = False
    avatar: str | None = None
    small: forum.SmallAvatar | None = None
    avatar_error: str | None = None

    def load_avatar(self, chat: Mapping[str, object]) -> None:
        """首屏只读取内嵌缩略图和小图元数据，文件请求等待宿主报告可见会话。"""
        try:
            photo = _as_dict(chat.get("photo"))
            small = _as_dict(photo.get("small"))
            self.small = forum.small_source(small) if small else None
            self.avatar = forum.jpeg_data(_as_dict(photo.get("minithumbnail")).get("data"))
        except solen_plugin.PluginError as err:
            if err.kind not in {"network", "other", "changed"}:
                raise
            self.avatar_error = err.kind

    def item(self) -> dict[str, object]:
        """会话编号在不同分组中保持一致，标题和头像只用于显示。"""
        item: dict[str, object] = {
            "id": str(self.chat_id),
            "title": self.title,
            "detail": self.detail["zh-Hans"],
            "detail_i18n": self.detail,
        }
        if self.is_saved:
            item["title_i18n"] = SAVED_TITLE
        if self.avatar:
            item["avatar_jpeg"] = self.avatar
        if self.small:
            item["avatar_pending"] = True
        elif self.avatar_error:
            # 追加批次只包含条目，错误需要随该条目显示。
            retry = _i18n("头像未加载，请刷新", "頭像未載入，請重新整理", "Refresh to retry avatar")
            detail = {lang: _single_line(f"{label} · {retry[lang]}") for lang, label in self.detail.items()}
            item.update(detail=detail["zh-Hans"], detail_i18n=detail)
        return item


SAVED_TITLE = _i18n("已保存的消息", "已儲存的訊息", "Saved Messages")
DEFAULT_TOPIC_LABEL = _i18n("默认话题", "預設話題", "Default topic")
DEFAULT_TOPIC_SHORT = _i18n("默认", "預設", "Default")
REFRESH = _i18n("刷新", "重新整理", "Refresh")


def _supergroup_info(
    client: TdClient, ctx: solen_plugin.Context, group_id: int, *, is_channel: bool
) -> dict[str, object]:
    if group_id <= 0:
        solen_plugin.fail("changed", "无法确认超级群编号，请刷新列表")
    group = client.call({"@type": "getSupergroup", "supergroup_id": group_id}, ctx=ctx)
    if group.get("id") != group_id:
        solen_plugin.fail("changed", "无法确认超级群信息，请刷新列表")
    if not is_channel and not isinstance(group.get("is_forum"), bool):
        solen_plugin.fail("other", "无法确认群组是否包含话题，请刷新列表")
    return group


def _chat_detail(ctype: Mapping[str, object], *, is_channel: bool, is_forum: bool) -> dict[str, str]:
    if is_channel:
        detail = _i18n("频道", "頻道", "Channel")
    elif is_forum:
        detail = _i18n("话题群", "話題群組", "Forum")
    elif ctype.get("@type") == "chatTypeSupergroup":
        detail = _i18n("超级群", "超級群組", "Supergroup")
    elif ctype.get("@type") == "chatTypeBasicGroup":
        detail = _i18n("群组", "群組", "Group")
    elif ctype.get("@type") == "chatTypePrivate":
        detail = _i18n("私聊", "私人對話", "Private chat")
    else:
        detail = _i18n("会话", "對話", "Chat")
    return detail


def _saved_chat_info(cid: int) -> _BrowseChatInfo:
    return _BrowseChatInfo(
        cid,
        SAVED_TITLE["zh-Hans"],
        _i18n("发给自己的文件", "傳給自己的檔案", "Files you sent to yourself"),
        is_channel=False,
        is_saved=True,
    )


@dataclass(frozen=True)
class _CachedChat:
    """同一会话只保留一份信息，只有核验过成员资格的文件夹才可复用。"""

    info: _BrowseChatInfo
    folders: frozenset[str]


@dataclass
class _ChatList:
    """按 Telegram 返回顺序记录已展示的会话，另记被过滤掉的 ID，避免排序变化后重复读取。"""

    chats: dict[int, _BrowseChatInfo] = field(default_factory=dict)
    skipped: set[int] = field(default_factory=set)
    more: bool = False
    size: int = 0


@dataclass
class _TopicList:
    """返回话题时重新发送已读取的批次，只有到达原列表末尾才继续请求 Telegram。"""

    pages: tuple[forum.Page, ...]
    shown: int = 1
    size: int = 0

    @property
    def more(self) -> bool:
        return self.shown < len(self.pages) or self.pages[-1].next_cursor is not None

    @property
    def visible(self) -> tuple[forum.Topic, ...]:
        return tuple(t for p in self.pages[: self.shown] for t in p.topics)

    def batch(self) -> list[dict[str, object]]:
        previous = {_single_line(t.name) for p in self.pages[: self.shown - 1] for t in p.topics}
        return _topic_items(self.pages[self.shown - 1].topics, previous)

    def extend(self, client: TdClient, ctx: solen_plugin.Context, chat_id: int) -> None:
        if self.shown < len(self.pages):
            self.shown += 1
            return
        seen = {t.id for t in self.visible}
        cursors = {p.next_cursor for p in self.pages}
        cursor = self.pages[-1].next_cursor
        # 置顶或移位可能使相邻批次完全重叠，最多多读一批，以免阻塞用户的下一次点击。
        for _ in range(2):
            if cursor is None:
                solen_plugin.fail("other", "话题列表已加载完成")
            page = forum.topics(client, ctx, chat_id, cursor)
            fresh = tuple(t for t in page.topics if t.id not in seen)
            cursor = page.next_cursor
            if cursor is not None and cursor in cursors:
                solen_plugin.fail("changed", "话题顺序已变更，请刷新话题列表")
            if fresh or cursor is None:
                self.pages += (forum.Page(fresh, cursor),)
                self.shown += 1
                return
            cursors.add(cursor)
        solen_plugin.fail("changed", "话题顺序已变更，请刷新话题列表")


def _items_size(items: list[dict[str, object]]) -> int:
    return sum(len(json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) for row in items)


@dataclass(frozen=True)
class _Preview:
    key: str
    media: ExtractedMedia
    caption: str

    def item(self) -> dict[str, object]:
        row = _make_preview_item(self.key, self.media)
        if self.caption:
            row["caption"] = self.caption
        return row


@dataclass
class _MediaList:
    """只有已经送达宿主的条目可以导入。长附文超出单行预算时留到下一批。"""

    entries: dict[str, _Preview] = field(default_factory=dict)
    pending: tuple[_Preview, ...] = ()
    next_id: int = 0
    cursors: frozenset[int] = frozenset()
    progress: int = 0
    size: int = 2

    def emit(self, budget: int) -> dict[str, object]:
        items: list[dict[str, object]] = []
        for row in self.pending[:MAX_LIST_ITEMS]:
            item = row.item()
            cost = len(json.dumps(item)) + 2
            if cost > EXTEND_CHAT_BYTES:
                solen_plugin.fail("changed", "媒体说明超过界面大小限制")
            # 首屏与导航和筛选共用一行。首条放不下时，宿主可以从偏移量 0 继续追加。
            if cost > budget:
                break
            budget -= cost
            items.append(item)
        if items:
            self.size += _items_size(items) + len(items) - int(not self.entries)
            if len(self.entries) + len(items) > MAX_NAVIGATION_ITEMS or self.size > MAX_NAVIGATION_BYTES:
                solen_plugin.fail("changed", "媒体结果过多，请缩小搜索范围")
            self.entries = {**self.entries, **{row.key: row for row in self.pending[: len(items)]}}
            self.pending = self.pending[len(items) :]
        return {"items": items, "more": bool(self.pending or self.next_id)}


def _caption_text(message: Mapping[str, object]) -> str:
    content = _as_dict(message.get("content"))
    return _as_str(_as_dict(content.get("caption")).get("text")).strip()


def _album_id(message: Mapping[str, object]) -> int:
    value = message.get("media_album_id")
    # TDLib 的 int64 以十进制字符串发送，0 和缺失字段都代表独立消息。
    if isinstance(value, str) and re.fullmatch(r"-?[1-9][0-9]{0,18}", value):
        value = int(value)
    return value if isinstance(value, int) and not isinstance(value, bool) and -(1 << 63) <= value < (1 << 63) else 0


def _preview_caption(title: str, text: str) -> str:
    text = _multiline_note(text)
    first, sep, rest = text.partition("\n")
    first_line = _single_line(first, MAX_NOTE_BYTES, fallback="")
    if first_line == title:
        return rest.strip()
    if _truncate_utf8(first_line, MAX_LABEL_BYTES) == title:
        return "…" + first_line[len(title) - ELLIPSIS_BYTES :] + sep + rest
    return text


@dataclass
class _BrowseFlowState:
    rev: int = 0
    folders: dict[str, dict[str, str]] = field(default_factory=dict)
    folder: str = ""
    listing: _ChatList = field(default_factory=_ChatList)
    chat_cache: dict[int, _CachedChat] = field(default_factory=dict)
    cache_size: int = 0
    avatar_started: frozenset[int] = frozenset()
    reuse_chats: bool = False
    last_extension: tuple[str, int, int | None, dict[str, object]] | None = None
    chat: _BrowseChatInfo | None = None
    topics: _TopicList | None = None
    topic: forum.Topic | None = None
    media_type: str = "video"
    keyword: str = ""
    media: _MediaList = field(default_factory=_MediaList)
    sponsored_notes: list[dict[str, object]] = field(default_factory=list)

    @property
    def selected(self) -> _BrowseChatInfo:
        """内容区动作必须属于当前已选会话。"""
        if self.chat is None:
            solen_plugin.fail("other", "请先选择会话")
        return self.chat

    def require_media(self) -> None:
        """话题群不允许将未选话题的请求发往整个群组。"""
        if self.selected.is_forum != (self.topic is not None):
            solen_plugin.fail("other", "请先选择群组话题")

    def clear_media(self) -> None:
        """切换浏览范围时清空旧结果与游标。"""
        self.topic = None
        self.media = _MediaList()
        self.sponsored_notes = []
        self.keyword = ""
        self.media_type = "video"

    def apply_filters(self, values: Mapping[str, object]) -> None:
        """媒体类型切换和关键词搜索共用同一组筛选条件。"""
        media_type = _as_str(values.get("media_type"))
        if media_type not in MEDIA_TYPE_FILTERS:
            solen_plugin.fail("other", "媒体类型无效")
        self.media_type = media_type
        self.keyword = _as_str(values.get("keyword")).strip()

    def cached_chat(self, cid: int) -> _BrowseChatInfo | None:
        cached = self.chat_cache.get(cid)
        return cached.info if cached and self.folder in cached.folders else None

    def remember_chat(self, info: _BrowseChatInfo) -> None:
        cid = info.chat_id
        old = self.chat_cache.pop(cid, None)
        if old and old.info == info:
            self.chat_cache[cid] = _CachedChat(info, old.folders | {self.folder})
            return
        if old:
            self.cache_size -= _items_size([old.info.item()])
        if info.avatar_error:
            return
        # 改名、类型变化和头像更新都要求其余文件夹在下次访问时重新核验。
        size = _items_size([info.item()])
        if self.cache_size + size > MAX_NAVIGATION_BYTES:
            self.chat_cache = {}
            self.cache_size = 0
        self.chat_cache[cid] = _CachedChat(info, frozenset({self.folder}))
        self.cache_size += size

    def append_chat_notices(self, blocks: list[dict[str, object]]) -> None:
        # reuse 的列表仍由宿主持有，不能在同一个响应中替换其中一行。
        shown = self.listing.chats.get(self.chat.chat_id) if self.chat else None
        if shown and self.chat and (shown.title, shown.detail) != (self.chat.title, self.chat.detail):
            label = _i18n(
                "群组信息已变更，刷新文件夹可更新会话列表。",
                "群組資訊已變更，重新整理資料夾可更新對話清單。",
                "Group details changed. Refresh folders to update the chat list.",
            )
            blocks.append({"type": "note", "text": label["zh-Hans"], "text_i18n": label})
        errors = {c.avatar_error for c in self.listing.chats.values() if c.avatar_error}
        if self.chat and self.chat.avatar_error:
            errors.add(self.chat.avatar_error)
        if not errors:
            return
        codes = ", ".join(sorted(errors))
        label = _i18n(
            f"部分头像加载失败（{codes}）。请刷新会话列表重试。",
            f"部分頭像載入失敗（{codes}）。請重新整理對話清單再試。",
            f"Some avatars failed to load ({codes}). Refresh the chat list to retry.",
        )
        blocks.append({"type": "note", "tone": "error", "text": label["zh-Hans"], "text_i18n": label})

    @property
    def pending_folders(self) -> bool:
        """首次同步可能先推送空列表。独立的收藏入口没有文件夹导航。"""
        return self.folders.keys() == {"main", "archive"}

    def add_folder_navigation(self, client: TdClient, result: dict[str, object]) -> None:
        """内容加载期间仍可能收到分组。生成首栏时仅合并等待中的初始分组，不切换会话。"""
        if not self.folders or "view" not in result:
            return
        if self.pending_folders:
            self.folders = _chat_folders(client.cached_folders)
        folder = _navigation(
            "folder",
            _i18n("文件夹", "資料夾", "Folders"),
            _folder_items(self.folders),
            value=self.folder,
            tools=[_browse_action("refresh_chats", REFRESH, [])],
        )
        if self.pending_folders:
            folder["pending"] = True
        blocks = _as_list(_as_dict(result["view"])["blocks"])
        blocks.insert(0, folder)

    def chat_navigation(self) -> list[dict[str, object]]:
        if not self.folder:
            return []
        chat = _navigation(
            "chat",
            self.folders[self.folder],
            [] if self.reuse_chats else [c.item() for c in self.listing.chats.values()],
            value=str(self.chat.chat_id) if self.chat else "",
            tools=[],
        )
        chat["more"] = self.listing.more
        if self.reuse_chats:
            chat["reuse"] = True
        return [chat]

    def _navigation_usage(self) -> tuple[int, int]:
        count = len(self.listing.chats)
        # 每栏紧凑 JSON 数组占用条目本身、分隔逗号和一对方括号。
        size = self.listing.size + max(count, 1) + 1
        if self.topics and self.topic is None:
            topic_count = len(self.topics.visible)
            count += topic_count
            size += self.topics.size + max(topic_count, 1) + 1
        return count, size

    def navigation_fits(self) -> bool:
        count, size = self._navigation_usage()
        return count <= MAX_NAVIGATION_ITEMS and size <= MAX_NAVIGATION_BYTES

    def check_navigation_size(self) -> None:
        if not self.navigation_fits():
            solen_plugin.fail("changed", "会话与话题列表过大，请切换到较小的文件夹")

    def finish_avatar(self, chat: _BrowseChatInfo, image: str | None) -> bool:
        """按剩余容量替换小图。失败仅清除该行的等待状态，宿主保留缩略图。"""
        updated = copy.copy(chat)
        updated.small = None
        updated.avatar_error = None
        old_size = _items_size([chat.item()])
        if image:
            updated.avatar = image
        delta = _items_size([updated.item()]) - old_size
        if delta > 0:
            count, size = self._navigation_usage()
            # 未展示行按每条话题的标题、三语状态等预留 1 KiB。会话尚未加载完时再为缩略图预留 1 KiB。
            # 至少留出一批追加响应的空间。实际追加时仍按紧凑 JSON 精确计量。
            per_row = 2 * BYTES_PER_KIB if self.listing.more else BYTES_PER_KIB
            reserve = max(MAX_BROWSE_REPLY_BYTES, (MAX_NAVIGATION_ITEMS - count) * per_row)
            if size + delta + reserve > MAX_NAVIGATION_BYTES:
                updated.avatar = chat.avatar
                delta = _items_size([updated.item()]) - old_size
                image = None
        self.listing.size += delta
        self.listing.chats[chat.chat_id] = updated
        return image is not None


def _navigation(
    key: str, label: dict[str, str], items: list[dict[str, object]], *, value: str = "", tools: list[dict[str, object]]
) -> dict[str, object]:
    block: dict[str, object] = {
        "type": "navigation",
        "key": key,
        "action": f"open_{key}",
        "label": label["zh-Hans"],
        "label_i18n": label,
        "items": items,
        "tools": tools,
    }
    if value:
        block["value"] = value
    return block


def _fit_browse_reply(req_id: int, result: dict[str, object], flow: _BrowseFlowState) -> None:
    """与 SDK 的 _ReplyChannel 一样按 ASCII 转义并包含编号、分隔符和换行。"""

    def size() -> int:
        return len(json.dumps({"id": req_id, "ok": result}, ensure_ascii=True, allow_nan=False)) + 1

    for raw in _as_list(_as_dict(result.get("view")).get("blocks")):
        if _as_dict(raw).get("key") == "preview":
            cast("dict[str, object]", raw).update(flow.media.emit(MAX_BROWSE_REPLY_BYTES - size()))
    if size() > MAX_BROWSE_REPLY_BYTES:
        solen_plugin.fail("other", "内容超过界面大小限制")


def _render_navigation(flow: _BrowseFlowState, *, notice: dict[str, str] | None = None) -> dict[str, object]:
    blocks = flow.chat_navigation()
    title = _i18n("频道与会话", "頻道與對話", "Chats and channels")
    if flow.topics:
        topics = flow.topics
        items = topics.batch()
        topics.size = _items_size(items)
        title = dict.fromkeys(title, flow.selected.title)
        if flow.navigation_fits():
            topic = _navigation(
                "topic",
                _i18n("群组话题", "群組話題", "Group topics"),
                items,
                tools=[_browse_action("refresh_topics", REFRESH, [])],
            )
            topic["more"] = topics.more
            blocks.append(topic)
            if not items:
                notice = _i18n("暂无话题。", "暫無話題。", "No topics yet.")
        else:
            # 导航点击和返回操作提交新视图。超限时只显示已经加载的会话，不能提交未显示的话题。
            flow.topics = None
            message = _i18n(
                "会话与话题列表已达上限。请从会话较少的文件夹打开此群，或直接粘贴消息链接。",
                "對話與話題清單已達上限。請從對話較少的資料夾開啟此群組，或直接貼上訊息連結。",
                "The chat and topic list is full. Open this group from a smaller folder or paste a message link.",
            )
            blocks.append(_error_note(message))
    elif notice is None and flow.folder:
        if flow.listing.chats:
            notice = _i18n("选择会话查看媒体。", "選擇對話查看媒體。", "Choose a chat to view media.")
        elif not flow.listing.more:
            notice = _i18n("此文件夹中没有会话。", "此資料夾中沒有對話。", "This folder is empty.")
    flow.append_chat_notices(blocks)
    if notice is not None:
        blocks.append({"type": "note", "text": notice["zh-Hans"], "text_i18n": notice})
    flow.rev += 1
    return {"view": {"rev": flow.rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": []}}


def _topic_items(topics: tuple[forum.Topic, ...], previous: set[str]) -> list[dict[str, object]]:
    items: list[dict[str, object]] = []
    titles = [_single_line(topic.name) for topic in topics]
    for title, topic in zip(titles, topics, strict=True):
        item: dict[str, object] = {"id": str(topic.id), "title": title}
        flags: list[dict[str, str]] = []
        if topic.is_general:
            flags.append(
                {
                    lang: DEFAULT_TOPIC_SHORT[lang] if title.casefold() == label.casefold() else label
                    for lang, label in DEFAULT_TOPIC_LABEL.items()
                }
            )
        if topic.is_closed:
            flags.append(_i18n("已关闭", "已關閉", "Closed"))
        if topic.is_hidden:
            flags.append(_i18n("已隐藏", "已隱藏", "Hidden"))
        if title in previous or titles.count(title) > 1:
            tag = f"#{topic.id}"
            flags.append(_i18n(tag, tag, tag))
        if flags:
            detail = {lang: " · ".join(part[lang] for part in flags) for lang in SAVED_TITLE}
            item.update(detail=detail["zh-Hans"], detail_i18n=detail)
        items.append(item)
    return items


def _removed_folder(flow: _BrowseFlowState) -> dict[str, object]:
    flow.folder = ""
    flow.listing = _ChatList()
    flow.chat = None
    flow.topics = None
    flow.clear_media()
    return _render_navigation(
        flow,
        notice=_i18n(
            "文件夹已移除，请重新选择。", "資料夾已移除，請重新選擇。", "This folder was removed. Choose another."
        ),
    )


class TelegramService:
    """管理本进程内唯一的 TDLib 客户端、`login` / `browse` 会话状态与下载任务。"""

    def __init__(self, transport_factory: Callable[[], TdTransport] | None = None) -> None:
        """初始化服务状态（在收到需要通信的业务请求前不创建 TDLib 实例）。"""
        self._transport_factory = transport_factory or _load_real_transport
        self._state_lock = threading.Lock()
        self._init_lock = threading.Lock()
        self._client: TdClient | None = None
        self._starting_client: TdClient | None = None
        self._closing_client: TdClient | None = None
        self._shutting_down = False
        self._data_dir = ""
        self._cache_dir = ""
        self._settings: dict[str, object] = {}
        self._session_role = "worker"
        self._account_id: str | None = None
        self._route_lock = threading.Lock()
        self._proxy = ""
        self._control_proxy = ""
        self._active_requests = 0
        self._last_request = 0

        self._login_flows: dict[str, _LoginFlowState] = {}
        self._browse_flows: dict[str, _BrowseFlowState] = {}
        self._me_cache: dict[str, object] | None = None
        self._file_refs: dict[int, int] = {}

    def configure_hello(self, ctx: solen_plugin.Context) -> str:
        """响应 `hello` 自检：仅验证 `solen_tdjson` 可加载并记录环境，`quick` 槽零锁不开库。"""
        transport = self._transport_factory()
        with self._state_lock:
            self._data_dir = ctx.data_dir
            self._cache_dir = ctx.cache_dir
            self._settings = dict(ctx.settings)
            self._session_role = ctx.session_role
            self._account_id = ctx.account_id
            self._proxy = ctx.proxy
            self._control_proxy = ctx.proxy
            self._shutting_down = False
        return transport.version

    def handle_control(self, update: solen_plugin.ControlUpdate) -> None:
        """SDK 也会在仅调速时传入上次的进程代理快照，不能覆盖按站点选取的请求代理。"""
        with self._route_lock:
            if update.proxy == self._control_proxy:
                return
            # SDK 即使在插件拒绝代理后也保留该值。它只表示最后收到的控制快照。
            self._control_proxy = update.proxy
            self._set_proxy(update.proxy)

    def _set_proxy(self, proxy: str) -> None:
        with self._state_lock:
            self._proxy = proxy
            client = self._client
        if client is None:
            parse_proxy_to_tdlib(proxy)
            return
        try:
            client.apply_proxy(proxy, timeout=TD_CONTROL_PROXY_TIMEOUT_SECONDS)
        except BaseException:
            # TDLib 还会在后台拉取已发起的下载。配置失败时关闭会话，不能留用旧线路。
            with self._state_lock:
                if self._client is client:
                    self._client = None
                    self._me_cache = None
            client.close(timeout=1.0)
            raise

    @contextlib.contextmanager
    def route(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> Generator[None, None, None]:
        """同一账号共享一条 TDLib 线路。只有宿主主动切换代理时，才允许改动在途请求的线路。"""
        if self._session_role == "account" and ctx.account_id != self._account_id:
            solen_plugin.fail(
                "account_required", "请求账号与当前会话不一致", reason="forbidden", account_id=ctx.account_id
            )
        op, event = req.get("op"), req.get("event")
        if (op in ("login", "browse") and event == "cancel") or (op == "browse" and event == "poll"):
            # 只操作本地状态，不等待或变更下载中的账号代理。
            yield
            return
        with self._route_lock:
            ctx.check_cancelled()
            target = req.get("proxy", self._proxy)
            if not isinstance(target, str):
                solen_plugin.fail("proxy", "代理地址必须是字符串")
            if target != self._proxy:
                if self._active_requests or ctx.req_id < self._last_request:
                    solen_plugin.fail("proxy", "此账号已有请求使用不同的代理，请稍后重试")
                self._set_proxy(target)
            self._last_request = max(self._last_request, ctx.req_id)
            self._active_requests += 1
        try:
            yield
        finally:
            with self._route_lock:
                self._active_requests -= 1

    def handle_shutdown(self) -> None:
        """响应宿主 `op: "shutdown"` 或断连，立即中断启动中、关闭中或运行中客户端并等待 `authorizationStateClosed`。"""
        with self._state_lock:
            self._shutting_down = True
            client = self._client
            starting = self._starting_client
            closing = self._closing_client
            self._client = None
            self._starting_client = None
            self._closing_client = None
            self._login_flows.clear()
            self._browse_flows.clear()
            self._me_cache = None
            self._file_refs.clear()
        if client is not None:
            client.close(timeout=TD_CLOSE_TIMEOUT_SECONDS)
        if starting is not None and starting is not client:
            starting.close(timeout=min(1.0, TD_CLOSE_TIMEOUT_SECONDS))
        if closing is not None and closing not in {client, starting}:
            closing.close(timeout=TD_CLOSE_TIMEOUT_SECONDS)

    def _ensure_client(self, ctx: solen_plugin.Context) -> TdClient:
        if ctx.session_role == "quick":
            solen_plugin.fail("unsupported", "快速查询槽不打开 TDLib 会话")
        with self._state_lock:
            if self._shutting_down:
                raise solen_plugin.CancelledError
            if self._client is not None:
                return self._client
            settings_snapshot = dict(ctx.settings or self._settings)

        api_id, api_hash = _resolve_credentials(settings_snapshot)
        with self._init_lock:
            return self._start_client_locked(ctx, api_id, api_hash)

    def _reset_ephemeral_login_client(self, ctx: solen_plugin.Context) -> TdClient:
        """在临时 `login` 槽内关闭旧客户端、清空临时 `db/` 并重启至 `authorizationStateWaitPhoneNumber`。"""
        with self._state_lock:
            if self._shutting_down:
                raise solen_plugin.CancelledError
            role = ctx.session_role or self._session_role
            if role != "login":
                solen_plugin.fail("other", "仅临时登录槽允许重置认证状态机")
            settings_snapshot = dict(ctx.settings or self._settings)
            data_dir = ctx.data_dir or self._data_dir

        api_id, api_hash = _resolve_credentials(settings_snapshot)
        with self._init_lock:
            with self._state_lock:
                if self._shutting_down:
                    raise solen_plugin.CancelledError
                old_client = self._client
                self._client = None
                self._closing_client = old_client
                self._me_cache = None
            try:
                if old_client is not None:
                    old_client.close(timeout=TD_CLOSE_TIMEOUT_SECONDS)
            finally:
                with self._state_lock:
                    if self._closing_client is old_client:
                        self._closing_client = None
            _rmtree_with_retry(Path(data_dir) / "db")
            return self._start_client_locked(ctx, api_id, api_hash)

    def _start_client_locked(
        self,
        ctx: solen_plugin.Context,
        api_id: int,
        api_hash: str,
    ) -> TdClient:
        with self._state_lock:
            if self._shutting_down:
                raise solen_plugin.CancelledError
            if self._client is not None:
                return self._client
            config = _TdStartConfig(
                data_dir=ctx.data_dir or self._data_dir,
                cache_dir=ctx.cache_dir or self._cache_dir,
                api_id=api_id,
                api_hash=api_hash,
                proxy=self._proxy,
            )
            client = TdClient(self._transport_factory())
            self._starting_client = client

        try:
            client.start(config, ctx=ctx)
            return self._commit_started_client(client, config.proxy, ctx)
        except BaseException:
            client.close(timeout=1.0)
            with self._state_lock:
                if self._starting_client is client:
                    self._starting_client = None
            raise

    def _commit_started_client(self, client: TdClient, applied_proxy: str, ctx: solen_plugin.Context) -> TdClient:
        # 启动期间 control 可多次变更代理。同步到当前配置后再向并发请求公开客户端。
        while True:
            with self._state_lock:
                if self._shutting_down:
                    raise solen_plugin.CancelledError
                latest_proxy = self._proxy
                if applied_proxy == latest_proxy:
                    self._starting_client = None
                    self._client = client
                    return client
            client.apply_proxy(latest_proxy, timeout=TD_CONTROL_PROXY_TIMEOUT_SECONDS, ctx=ctx)
            applied_proxy = latest_proxy

    def _require_ready_client(self, ctx: solen_plugin.Context) -> TdClient:
        if ctx.account_id is None:
            solen_plugin.fail("account_required", "此内容需要登录 Telegram 账号后才能访问", reason="missing")
        client = self._ensure_client(ctx)
        state = client.auth_state_type
        if state != "authorizationStateReady":
            # 若刚启动仍在过渡态，短等片刻确认是否能进入 Ready
            settled = client.wait_auth_not_in({"", "authorizationStateWaitTdlibParameters"}, timeout=5.0)
            state = _as_str(settled.get("@type"))
        if state != "authorizationStateReady":
            solen_plugin.fail(
                "account_required",
                "当前 Telegram 账号登录状态已失效，请重新登录",
                reason="expired",
                account_id=ctx.account_id,
            )
        self._check_account(client, ctx)
        return client

    def _check_account(self, client: TdClient, ctx: solen_plugin.Context, *, refresh: bool = False) -> None:
        me = self._get_me(client, ctx.account_id, ctx=ctx, refresh=refresh)
        if not ctx.account_id or str(me.get("id")) != ctx.account_id:
            self._close_account_client(client)
            solen_plugin.fail(
                "account_required",
                "Telegram 会话与当前账号不一致，请重新登录",
                reason="expired",
                account_id=ctx.account_id,
            )

    def _close_account_client(self, client: TdClient, *, revoke: bool = False) -> None:
        with self._init_lock:
            with self._state_lock:
                if self._client is not client:
                    return
                self._client = None
                self._me_cache = None
                self._browse_flows.clear()
                self._closing_client = client
            try:
                if revoke:
                    client.logout_and_close(timeout=TD_LOGOUT_TIMEOUT_SECONDS)
                else:
                    client.close()
            finally:
                with self._state_lock:
                    if self._closing_client is client:
                        self._closing_client = None

    def _get_me(
        self,
        client: TdClient,
        account_id: str | None,
        *,
        ctx: solen_plugin.Context | None = None,
        refresh: bool = False,
    ) -> dict[str, object]:
        with self._state_lock:
            if self._client is not client:
                raise solen_plugin.CancelledError
            if not refresh and self._me_cache is not None:
                return dict(self._me_cache)
        try:
            # 宿主为注销和清理共留 5 秒，核对后仍需等待 TDLib 关闭或释放文件。
            me = client.call({"@type": "getMe"}, timeout=1.0 if refresh else TD_CALL_TIMEOUT_SECONDS, ctx=ctx)
        except TdCallError as err:
            raise map_td_error(err, account_id=account_id) from err
        with self._state_lock:
            if self._client is not client:
                raise solen_plugin.CancelledError
            self._me_cache = dict(me)
        return me

    def _acquire_file_ref(self, file_id: int) -> int:
        with self._state_lock:
            count = self._file_refs.get(file_id, 0) + 1
            self._file_refs[file_id] = count
            return count

    def _release_file_ref(self, file_id: int) -> int:
        with self._state_lock:
            count = max(0, self._file_refs.get(file_id, 1) - 1)
            if count == 0:
                self._file_refs.pop(file_id, None)
            else:
                self._file_refs[file_id] = count
            return count

    def _file_ref_count(self, file_id: int) -> int:
        with self._state_lock:
            return self._file_refs.get(file_id, 0)

    # --- login / logout ---

    def handle_logout(self, ctx: solen_plugin.Context) -> dict[str, object]:
        """注销服务端会话并等待 `authorizationStateClosed`。"""
        with self._state_lock:
            client = self._client
            data_dir = ctx.data_dir or self._data_dir
        if client is None:
            # 账号目录存在且有有效凭据时尝试按需拉起以便通知服务端吊销会话
            db_dir = Path(data_dir) / "db"
            if db_dir.is_dir():
                client = self._ensure_client(ctx)
        if client is not None:
            revoke = False
            try:
                if client.auth_state_type == "authorizationStateReady":
                    self._check_account(client, ctx, refresh=True)
                    revoke = True
            finally:
                self._close_account_client(client, revoke=revoke)
        return {}

    def handle_login(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """分步登录入口：`open`、`poll`、`submit`、`cancel`。"""
        flow_id = _as_str(req.get("flow")).strip()
        event = _as_str(req.get("event")).strip()
        if not flow_id:
            solen_plugin.fail("other", "login 请求缺少 flow")
        if event == "cancel":
            with self._state_lock:
                self._login_flows.pop(flow_id, None)
            return {"cancelled": True}
        if event == "open":
            result = self._login_open(ctx, flow_id)
            if "view" in result:
                reminder = _i18n(
                    "重新登录后，请从会话列表重新导入预览中尚未解析的项目。",
                    "重新登入後，請從對話清單重新匯入預覽中尚未解析的項目。",
                    "After signing in again, reimport any unresolved preview items from your chat list.",
                )
                view = cast("dict[str, object]", result["view"])
                blocks = cast("list[object]", view["blocks"])
                blocks.append({"type": "note", "text": reminder["zh-Hans"], "text_i18n": reminder})
            return result
        if event == "poll":
            return self._login_poll(ctx, req, flow_id)
        if event == "submit":
            return self._login_submit(ctx, req, flow_id)
        msg = f"未知的 login 事件：{event}"
        raise solen_plugin.PluginError(ERR_OTHER, msg)

    def _login_open(self, ctx: solen_plugin.Context, flow_id: str) -> dict[str, object]:
        client = self._ensure_client(ctx)
        flow = _LoginFlowState()
        with self._state_lock:
            self._login_flows[flow_id] = flow

        state = client.auth_state
        stype = _as_str(state.get("@type"))
        if stype == "authorizationStateReady":
            return self._finish_login(client, flow_id, ctx)
        if stype == "authorizationStateWaitPassword":
            flow.password_hint = _as_str(state.get("password_hint"))
            return self._render_password_view(flow)
        return self._enter_qr_mode(client, flow, flow_id, ctx)

    def _login_poll(self, ctx: solen_plugin.Context, req: Mapping[str, object], flow_id: str) -> dict[str, object]:
        flow = self._require_login_flow(flow_id, req)
        client = self._ensure_client(ctx)
        state = client.auth_state
        stype = _as_str(state.get("@type"))

        if stype == "authorizationStateReady":
            return self._finish_login(client, flow_id, ctx)
        if stype == "authorizationStateWaitPassword":
            flow.password_hint = _as_str(state.get("password_hint"))
            return self._render_password_view(flow)
        if stype == "authorizationStateWaitOtherDeviceConfirmation" and flow.mode == "qr":
            link = _as_str(state.get("link")).strip()
            if link and link != flow.last_qr_link:
                flow.last_qr_link = link
                return self._render_qr_view(flow, link)
            return {"pending": True}
        if stype == "authorizationStateWaitPhoneNumber" and flow.mode == "qr":
            return self._enter_qr_mode(client, flow, flow_id, ctx)
        return {"pending": True}

    def _login_submit(self, ctx: solen_plugin.Context, req: Mapping[str, object], flow_id: str) -> dict[str, object]:
        flow = self._require_login_flow(flow_id, req)
        action = _as_str(req.get("action")).strip()
        values = _as_dict(req.get("values"))
        client = self._ensure_client(ctx)

        if action in {"use_phone", "back_phone"}:
            flow.mode = "phone"
            return self._render_phone_view(flow)
        if action == "use_qr":
            flow.mode = "qr"
            return self._enter_qr_mode(client, flow, flow_id, ctx)
        if action == "send_code":
            return self._submit_phone(client, flow, flow_id, _as_str(values.get("phone")).strip(), ctx)
        if action == "resend_code":
            return self._resend_otp(client, flow, ctx)
        if action == "verify_code":
            return self._submit_otp(client, flow, flow_id, _as_str(values.get("code")).strip(), ctx)
        if action == "verify_password":
            # 协议约束：密码绝不 strip 首尾空格
            return self._submit_password(client, flow, flow_id, _as_str(values.get("password")), ctx)
        msg = f"未知的 login 动作：{action}"
        raise solen_plugin.PluginError(ERR_OTHER, msg)

    def _require_login_flow(self, flow_id: str, req: Mapping[str, object]) -> _LoginFlowState:
        with self._state_lock:
            flow = self._login_flows.get(flow_id)
        if flow is None:
            solen_plugin.fail("other", "登录会话不存在或已结束")
        rev = _as_int(req.get("rev"), -1)
        if rev >= 0 and rev != flow.rev:
            solen_plugin.fail("other", f"登录视图版本不匹配（期望 {flow.rev}，收到 {rev}）")
        return flow

    def _call_wait_phone_auth(
        self,
        client: TdClient,
        request: Mapping[str, object],
        ctx: solen_plugin.Context,
    ) -> tuple[TdClient, dict[str, object], TdCallError | None]:
        prev = client.auth_state
        if _as_str(prev.get("@type")) != "authorizationStateWaitPhoneNumber" and ctx.session_role == "login":
            client = self._reset_ephemeral_login_client(ctx)
            prev = client.auth_state
        try:
            client.call(request, ctx=ctx)
        except TdCallError as err:
            if "unexpected" not in err.message.lower() or ctx.session_role != "login":
                return client, prev, err
            client = self._reset_ephemeral_login_client(ctx)
            prev = client.auth_state
            try:
                client.call(request, ctx=ctx)
            except TdCallError as retry_err:
                return client, prev, retry_err
        return client, prev, None

    def _resume_terminal_or_qr_state(
        self,
        client: TdClient,
        flow: _LoginFlowState,
        flow_id: str,
        ctx: solen_plugin.Context,
    ) -> dict[str, object] | None:
        state = client.auth_state
        stype = _as_str(state.get("@type"))
        if stype == "authorizationStateReady":
            return self._finish_login(client, flow_id, ctx)
        if stype == "authorizationStateWaitPassword":
            flow.password_hint = _as_str(state.get("password_hint"))
            return self._render_password_view(flow)
        if stype == "authorizationStateWaitOtherDeviceConfirmation":
            existing_link = _as_str(state.get("link")).strip()
            if existing_link:
                flow.mode = "qr"
                flow.last_qr_link = existing_link
                return self._render_qr_view(flow, existing_link)
        return None

    def _enter_qr_mode(
        self,
        client: TdClient,
        flow: _LoginFlowState,
        flow_id: str,
        ctx: solen_plugin.Context,
    ) -> dict[str, object]:
        resumed = self._resume_terminal_or_qr_state(client, flow, flow_id, ctx)
        if resumed is not None:
            return resumed
        client, prev, failure = self._call_wait_phone_auth(
            client,
            {"@type": "requestQrCodeAuthentication", "other_user_ids": []},
            ctx,
        )
        if failure is not None:
            flow.mode = "phone"
            return self._render_phone_view(flow, error_msg=_login_error(failure, qr=True))
        state = client.wait_auth_change(prev, timeout=10.0)
        stype = _as_str(state.get("@type"))
        if stype == "authorizationStateReady":
            return self._finish_login(client, flow_id, ctx)
        if stype == "authorizationStateWaitPassword":
            flow.password_hint = _as_str(state.get("password_hint"))
            return self._render_password_view(flow)
        link = _as_str(state.get("link")).strip()
        if not link:
            flow.mode = "phone"
            return self._render_phone_view(
                flow,
                error_msg=_i18n(
                    "未能获取二维码，请改用手机号登录或检查代理设置。",
                    "無法取得 QR 碼，請改用手機號碼登入或檢查代理設定。",
                    "Could not load the QR code. Sign in by phone or check your proxy.",
                ),
            )
        flow.mode = "qr"
        flow.last_qr_link = link
        return self._render_qr_view(flow, link)

    def _submit_phone(
        self,
        client: TdClient,
        flow: _LoginFlowState,
        flow_id: str,
        phone: str,
        ctx: solen_plugin.Context,
    ) -> dict[str, object]:
        flow.phone = phone
        client, prev, failure = self._call_wait_phone_auth(
            client,
            {"@type": "setAuthenticationPhoneNumber", "phone_number": phone},
            ctx,
        )
        if failure is not None:
            return self._render_phone_view(flow, error_msg=_login_error(failure))
        state = client.wait_auth_change(prev, timeout=15.0)
        stype = _as_str(state.get("@type"))
        if stype == "authorizationStateReady":
            return self._finish_login(client, flow_id, ctx)
        if stype == "authorizationStateWaitPassword":
            flow.password_hint = _as_str(state.get("password_hint"))
            return self._render_password_view(flow)
        if stype == "authorizationStateWaitCode":
            _update_flow_code_info(flow, state)
            return self._render_otp_view(flow)
        return self._render_phone_view(
            flow,
            error_msg=_i18n(
                "未能发送验证码，请检查手机号和国际区号。",
                "無法傳送驗證碼，請檢查手機號碼和國碼。",
                "Could not send a code. Check your phone number and country code.",
            ),
        )

    def _otp_error_view(self, flow: _LoginFlowState, err: TdCallError) -> dict[str, object]:
        if "PHONE_CODE_EXPIRED" in err.message.upper():
            return self._render_phone_view(flow, error_msg=_login_error(err))
        return self._render_otp_view(flow, error_msg=_login_error(err))

    def _resend_otp(
        self,
        client: TdClient,
        flow: _LoginFlowState,
        ctx: solen_plugin.Context,
    ) -> dict[str, object]:
        prev = client.auth_state
        try:
            client.call(
                {
                    "@type": "resendAuthenticationCode",
                    "reason": {"@type": "resendCodeReasonUserRequest"},
                },
                ctx=ctx,
            )
        except TdCallError as err:
            return self._otp_error_view(flow, err)
        state = client.wait_auth_change(prev, timeout=5.0)
        if _as_str(state.get("@type")) == "authorizationStateWaitCode":
            _update_flow_code_info(flow, state)
        return self._render_otp_view(flow, resent=True)

    def _submit_otp(
        self,
        client: TdClient,
        flow: _LoginFlowState,
        flow_id: str,
        code: str,
        ctx: solen_plugin.Context,
    ) -> dict[str, object]:
        prev = client.auth_state
        try:
            client.call({"@type": "checkAuthenticationCode", "code": code}, ctx=ctx)
        except TdCallError as err:
            return self._otp_error_view(flow, err)
        state = client.wait_auth_change(prev, timeout=15.0)
        stype = _as_str(state.get("@type"))
        if stype == "authorizationStateReady":
            return self._finish_login(client, flow_id, ctx)
        if stype == "authorizationStateWaitPassword":
            flow.password_hint = _as_str(state.get("password_hint"))
            return self._render_password_view(flow)
        return self._render_otp_view(
            flow,
            error_msg=_i18n("验证未完成，请重试。", "驗證未完成，請重試。", "Verification did not finish. Try again."),
        )

    def _submit_password(
        self,
        client: TdClient,
        flow: _LoginFlowState,
        flow_id: str,
        password: str,
        ctx: solen_plugin.Context,
    ) -> dict[str, object]:
        prev = client.auth_state
        try:
            client.call({"@type": "checkAuthenticationPassword", "password": password}, ctx=ctx)
        except TdCallError as err:
            return self._render_password_view(flow, error_msg=_login_error(err))
        state = client.wait_auth_change(prev, timeout=15.0)
        if _as_str(state.get("@type")) == "authorizationStateReady":
            return self._finish_login(client, flow_id, ctx)
        return self._render_password_view(
            flow,
            error_msg=_i18n(
                "两步验证未完成，请重试。",
                "兩步驟驗證未完成，請重試。",
                "Two-step verification did not finish. Try again.",
            ),
        )

    def _finish_login(self, client: TdClient, flow_id: str, ctx: solen_plugin.Context) -> dict[str, object]:
        me = self._get_me(client, account_id=None, ctx=ctx)
        account = build_account_meta(me)
        with self._state_lock:
            self._login_flows.pop(flow_id, None)
        return {"account": account}

    def _render_qr_view(self, flow: _LoginFlowState, link: str) -> dict[str, object]:
        flow.rev += 1
        return {
            "view": {
                "rev": flow.rev,
                "title": "扫码登录 Telegram",
                "title_i18n": _i18n(
                    "扫码登录 Telegram",
                    "掃碼登入 Telegram",
                    "Scan QR to sign in to Telegram",
                ),
                "blocks": [
                    {
                        "type": "qr",
                        "payload": link,
                        "expires_in": MIN_QR_EXPIRES_SECONDS,
                        "poll_ms": QR_POLL_MS,
                        "caption": "请使用手机端 Telegram 扫描二维码",
                        "caption_i18n": _i18n(
                            "请使用手机端 Telegram 扫描二维码",
                            "請使用手機端 Telegram 掃描二維碼",
                            "Scan with Telegram on your mobile device",
                        ),
                    },
                    {
                        "type": "note",
                        "text": "在手机 Telegram 中打开「设置 → 设备 → 连接桌面设备」。二维码会自动刷新。",
                        "text_i18n": _i18n(
                            "在手机 Telegram 中打开「设置 → 设备 → 连接桌面设备」。二维码会自动刷新。",
                            "在手機 Telegram 中開啟「設定 → 裝置 → 連結桌面裝置」。QR 碼會自動更新。",
                            "On your phone, open Telegram → Settings → Devices → Link Desktop Device. "
                            "The QR code refreshes automatically.",
                        ),
                    },
                ],
                "actions": [
                    {
                        "id": "use_phone",
                        "label": "使用手机号登录",
                        "label_i18n": _i18n("使用手机号登录", "使用手機號碼登入", "Sign in with phone number"),
                        "send": [],
                    }
                ],
            }
        }

    def _render_phone_view(
        self, flow: _LoginFlowState, *, error_msg: dict[str, str] | None = None
    ) -> dict[str, object]:
        flow.rev += 1
        blocks: list[dict[str, object]] = []
        if error_msg:
            blocks.append(_error_note(error_msg))
        blocks.append(
            {
                "type": "form",
                "fields": [
                    {
                        "type": "text",
                        "key": "phone",
                        "label": "手机号（含国际区号）",
                        "label_i18n": _i18n(
                            "手机号（含国际区号）",
                            "手機號碼（含國碼）",
                            "Phone number (with country code)",
                        ),
                        "placeholder": "+86 13800138000",
                        "value": flow.phone,
                        "required": True,
                    }
                ],
            }
        )
        return {
            "view": {
                "rev": flow.rev,
                "title": "手机号登录 Telegram",
                "title_i18n": _i18n(
                    "手机号登录 Telegram",
                    "手機號碼登入 Telegram",
                    "Sign in with phone number",
                ),
                "blocks": blocks,
                "actions": [
                    {
                        "id": "send_code",
                        "label": "发送验证码",
                        "label_i18n": _i18n("发送验证码", "傳送驗證碼", "Send code"),
                        "send": ["phone"],
                    },
                    {
                        "id": "use_qr",
                        "label": "改用扫码登录",
                        "label_i18n": _i18n("改用扫码登录", "改用掃碼登入", "Use QR code"),
                        "send": [],
                    },
                ],
            }
        }

    def _render_otp_view(
        self,
        flow: _LoginFlowState,
        *,
        error_msg: dict[str, str] | None = None,
        resent: bool = False,
    ) -> dict[str, object]:
        flow.rev += 1
        blocks: list[dict[str, object]] = []
        if error_msg:
            blocks.append(_error_note(error_msg))
        else:
            zh_hans, zh_hant, en = _otp_delivery_hint(flow.code_type, resent=resent)
            blocks.append({"type": "note", "text": zh_hans, "text_i18n": _i18n(zh_hans, zh_hant, en)})
        blocks.append(
            {
                "type": "form",
                "fields": [
                    {
                        "type": "otp",
                        "key": "code",
                        "label": "验证码",
                        "label_i18n": _i18n("验证码", "驗證碼", "Verification code"),
                        "length": flow.code_length,
                        "required": True,
                    }
                ],
            }
        )
        actions: list[dict[str, object]] = [
            {
                "id": "verify_code",
                "label": "验证并登录",
                "label_i18n": _i18n("验证并登录", "驗證並登入", "Verify"),
                "send": ["code"],
            },
        ]
        if flow.next_code_type:
            actions.append(
                {
                    "id": "resend_code",
                    "label": "重新发送验证码",
                    "label_i18n": _i18n("重新发送验证码", "重新傳送驗證碼", "Resend code"),
                    "send": [],
                }
            )
        actions.append(
            {
                "id": "back_phone",
                "label": "返回修改手机号",
                "label_i18n": _i18n("返回修改手机号", "返回修改手機號碼", "Change phone"),
                "send": [],
            }
        )
        return {
            "view": {
                "rev": flow.rev,
                "title": "输入验证码",
                "title_i18n": _i18n("输入验证码", "輸入驗證碼", "Enter verification code"),
                "blocks": blocks,
                "actions": actions,
            }
        }

    def _render_password_view(
        self, flow: _LoginFlowState, *, error_msg: dict[str, str] | None = None
    ) -> dict[str, object]:
        flow.rev += 1
        blocks: list[dict[str, object]] = []
        if error_msg:
            blocks.append(_error_note(error_msg))
        if flow.password_hint:
            hint_safe = _single_line(flow.password_hint, MAX_LABEL_BYTES)
            blocks.append(
                {
                    "type": "note",
                    "text": f"密码提示：{hint_safe}",
                    "text_i18n": _i18n(f"密码提示：{hint_safe}", f"密碼提示：{hint_safe}", f"Hint: {hint_safe}"),
                }
            )
        blocks.append(
            {
                "type": "form",
                "fields": [
                    {
                        "type": "password",
                        "key": "password",
                        "label": "两步验证密码",
                        "label_i18n": _i18n("两步验证密码", "兩步驟驗證密碼", "Two-step verification password"),
                        "required": True,
                    }
                ],
            }
        )
        return {
            "view": {
                "rev": flow.rev,
                "title": "两步验证",
                "title_i18n": _i18n("两步验证", "兩步驟驗證", "Two-step verification"),
                "blocks": blocks,
                "actions": [
                    {
                        "id": "verify_password",
                        "label": "验证",
                        "label_i18n": _i18n("验证", "驗證", "Verify"),
                        "send": ["password"],
                    }
                ],
            }
        }

    # --- resolve ---

    def handle_resolve(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """解析单条 Telegram 消息链接，产出跨进程稳定的 `media.id` 与 `format.id`。"""
        raw_url = _as_str(req.get("url")).strip()
        if not raw_url:
            solen_plugin.fail("unsupported", "resolve 请求缺少 url")
        expected_id = _as_str(req.get("expected_id")).strip()
        locale = _as_str(req.get("locale")).strip()
        link = parse_telegram_url(raw_url, ctx, expected_id, locale=locale)
        client = self._require_ready_client(ctx)
        media_id, extracted, chat_info = self._resolve_message(client, ctx, link, expected_id, locale=locale)
        fmt = _build_wire_format(extracted, link.canonical_url)
        media_out: dict[str, object] = {
            "source": PLUGIN_ID,
            "id": media_id,
            "title": extracted.title,
            "page_url": link.canonical_url,
            "formats": [fmt],
        }
        if extracted.duration is not None:
            media_out["duration"] = extracted.duration
        chat_title = _as_str(chat_info.get("title")).strip()
        if chat_title:
            media_out["uploader"] = _single_line(chat_title, MAX_LABEL_BYTES)
        return {"media": media_out}

    def _map_link_error(
        self,
        err: TdCallError,
        *,
        ctx: solen_plugin.Context,
        link: ParsedLink,
        locale: str = "",
    ) -> solen_plugin.PluginError:
        mapped = map_td_error(
            err,
            account_id=ctx.account_id,
            private_context=link.chat_id is not None or link.source_chat_id is not None,
        )
        if link.comment_id is not None:
            if mapped.kind == "account_required" and mapped.reason == "forbidden":
                return solen_plugin.AccountRequiredError(
                    _pick_locale_message("comment_forbidden", locale),
                    reason="forbidden",
                    account_id=ctx.account_id,
                )
            if mapped.kind == "unavailable" or "CHAT NOT FOUND" in err.message.upper():
                return solen_plugin.PluginError("unavailable", _pick_locale_message("comment_unavailable", locale))
        elif link.topic_id is not None:
            if mapped.kind == "account_required" and mapped.reason == "forbidden":
                return solen_plugin.AccountRequiredError(
                    _pick_locale_message("topic_forbidden", locale),
                    reason="forbidden",
                    account_id=ctx.account_id,
                )
            if mapped.kind == "unavailable" or "CHAT NOT FOUND" in err.message.upper():
                return solen_plugin.PluginError("unavailable", _pick_locale_message("topic_unavailable", locale))
        return mapped

    def _resolve_message(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        link: ParsedLink,
        expected_id: str,
        *,
        locale: str = "",
    ) -> tuple[str, ExtractedMedia, dict[str, object]]:
        try:
            chat_id, message = self._locate_message(client, ctx, link, expected_id, locale=locale)
            chat = client.call({"@type": "getChat", "chat_id": chat_id}, ctx=ctx)
        except TdCallError as err:
            raise self._map_link_error(err, ctx=ctx, link=link, locale=locale) from err
        if chat.get("id") != chat_id:
            solen_plugin.fail("changed", "无法确认 Telegram 会话，请重新选择媒体")
        self._enforce_protected_policy(client, ctx, message, chat)
        extracted = extract_media_from_message(message)
        if extracted is None:
            solen_plugin.fail("unavailable", "此消息不包含可下载的媒体文件")
        media_id = f"{chat_id}:{link.message_id}"
        if link.is_import and (
            not ctx.account_id or _browse_url(ctx.account_id, media_id, extracted.unique_id) != link.canonical_url
        ):
            solen_plugin.fail("changed", "原消息的附件已更换，请从插件重新选择媒体")
        return media_id, extracted, chat

    def _resolve_chat_from_expected(self, link: ParsedLink, expected_id: str) -> int:
        saved_chat_id, saved_mid = _parse_media_id(expected_id)
        if link.message_id != saved_mid or (link.chat_id is not None and link.chat_id != saved_chat_id):
            solen_plugin.fail("changed", "消息链接与原任务不匹配，请重新选择媒体")
        if link.comment_id is not None and link.source_chat_id is not None and saved_chat_id == link.source_chat_id:
            solen_plugin.fail("changed", "评论链接与原任务会话不匹配，请重新解析")
        return saved_chat_id

    def _validate_located_message(
        self,
        chat_id: int,
        message: Mapping[str, object],
        link: ParsedLink,
        locale: str,
    ) -> None:
        if message.get("chat_id") != chat_id or message.get("id") != link.message_id:
            if link.comment_id is not None:
                solen_plugin.fail("unavailable", _pick_locale_message("comment_unavailable", locale))
            solen_plugin.fail("changed", "返回的会话或消息编号不匹配，请重新选择媒体")
        if link.comment_id is not None and message.get("is_channel_post") is True:
            solen_plugin.fail("unavailable", _pick_locale_message("comment_unavailable", locale))
        if link.topic_id is not None and link.comment_id is None:
            topic_obj = _as_dict(message.get("topic_id"))
            if topic_obj.get("@type") == "messageTopicForum":
                actual_topic = _as_int(topic_obj.get("forum_topic_id"))
                if actual_topic > 0 and actual_topic != link.topic_id:
                    solen_plugin.fail("unavailable", _pick_locale_message("topic_mismatch", locale))

    def _fail_missing_chat(self, link: ParsedLink, locale: str) -> NoReturn:
        if link.comment_id is not None:
            solen_plugin.fail("unavailable", _pick_locale_message("comment_unavailable", locale))
        if link.topic_id is not None:
            solen_plugin.fail("unavailable", _pick_locale_message("topic_unavailable", locale))
        solen_plugin.fail("unavailable", "无法确认消息所属的频道或超级群，请在插件中选择会话")

    def _locate_message(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        link: ParsedLink,
        expected_id: str,
        *,
        locale: str = "",
    ) -> tuple[int, dict[str, object]]:
        # 续传按已确认的会话定位，公开用户名可能改名或转让。
        chat_id = link.chat_id
        message: dict[str, object] = {}
        if expected_id:
            chat_id = self._resolve_chat_from_expected(link, expected_id)
        elif not link.is_import:
            info = client.call({"@type": "getMessageLinkInfo", "url": link.canonical_url}, ctx=ctx)
            resolved_id = _as_int(info.get("chat_id"))
            if chat_id is not None and chat_id != resolved_id:
                solen_plugin.fail("unavailable", "无法确认链接对应的 Telegram 频道或超级群")
            if link.comment_id is not None and (
                not resolved_id or (link.source_chat_id is not None and resolved_id == link.source_chat_id)
            ):
                solen_plugin.fail("unavailable", _pick_locale_message("comment_unavailable", locale))
            chat_id = resolved_id
            message = _as_dict(info.get("message"))
        if not chat_id or (not link.is_import and not _is_channel_number(-CHANNEL_BASE - chat_id)):
            self._fail_missing_chat(link, locale)
        if not message:
            client.ensure_saved_chat(chat_id, ctx)
            message = client.call({"@type": "getMessage", "chat_id": chat_id, "message_id": link.message_id}, ctx=ctx)
        self._validate_located_message(chat_id, message, link, locale)
        return chat_id, message

    def _enforce_protected_policy(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        message: Mapping[str, object],
        chat_info: Mapping[str, object],
    ) -> None:
        settings = ctx.settings or self._settings
        if bool(settings.get("save_protected", False)):
            return
        chat_protected = bool(chat_info.get("has_protected_content", False))
        msg_can_save = message.get("can_be_saved")
        if msg_can_save is False:
            protected = True
        else:
            protected = chat_protected
            chat_id = _as_int(message.get("chat_id"))
            msg_id = _as_int(message.get("id"))
            if not protected and chat_id != 0 and msg_id != 0:
                with contextlib.suppress(TdCallError):
                    props = client.call(
                        {"@type": "getMessageProperties", "chat_id": chat_id, "message_id": msg_id},
                        ctx=ctx,
                    )
                    if props.get("can_be_saved") is False:
                        protected = True
        if protected:
            solen_plugin.fail(
                "blocked",
                "此消息所在频道或群组限制保存内容；若你拥有合法下载权限，可在插件设置中开启「允许下载受保存限制的内容」（需自行承担相应责任与账号风险）",
            )

    # --- browse ---

    def handle_browse(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """浏览频道和已保存的消息，连续加载筛选结果，展示频道官方赞助消息并导出 `entries`。"""
        flow_id = _as_str(req.get("flow")).strip()
        event = _as_str(req.get("event")).strip()
        if not flow_id:
            solen_plugin.fail("other", "browse 请求缺少 flow")
        if event == "cancel":
            with self._state_lock:
                self._browse_flows.pop(flow_id, None)
            return {"cancelled": True}
        try:
            if event == "open":
                return self._browse_open(ctx, req, flow_id)
            if event == "poll":
                return self._browse_poll(ctx, req, flow_id)
            if event in {"submit", "extend", "avatars"}:
                return self._browse_submit(ctx, req, flow_id)
        except TdCallError as err:
            # 追加列表是只读操作，临时服务故障时仍可从原游标重试。
            retry = event == "extend" and err.code in TD_TRANSIENT_SERVER_ERRORS
            raise map_td_error(err, default_kind="network" if retry else "other", account_id=ctx.account_id) from err
        msg = f"未知的 browse 事件：{event}"
        raise solen_plugin.PluginError(ERR_OTHER, msg)

    def _browse_open(self, ctx: solen_plugin.Context, req: Mapping[str, object], flow_id: str) -> dict[str, object]:
        client = self._require_ready_client(ctx)
        entry = _as_str(req.get("entry")).strip() or "channels"
        if entry not in {"channels", "saved"}:
            solen_plugin.fail("other", f"未知的 browse 入口：{entry}")
        flow = _BrowseFlowState()
        if entry == "saved":
            flow.chat = _saved_chat_info(_as_int(ctx.account_id))
            result = self._load_media(client, ctx, flow)
        else:
            result = self._navigate_chats(client, ctx, flow, "refresh_chats", {})
        flow.add_folder_navigation(client, result)
        _fit_browse_reply(ctx.req_id, result, flow)
        with self._state_lock:
            ctx.check_cancelled()
            if self._client is not client:
                raise solen_plugin.CancelledError
            self._browse_flows[flow_id] = flow
        return result

    def _browse_flow_locked(self, flow_id: str, rev: object) -> _BrowseFlowState:
        flow = self._browse_flows.get(flow_id)
        if flow is None:
            solen_plugin.fail("other", "浏览会话不存在或已结束")
        if not isinstance(rev, int) or isinstance(rev, bool) or rev != flow.rev:
            solen_plugin.fail("other", "浏览内容已更新，请重新选择")
        return flow

    def _browse_poll(self, ctx: solen_plugin.Context, req: Mapping[str, object], flow_id: str) -> dict[str, object]:
        """仅检查绑定账号已收到的更新，重复读取不消费快照或推进视图版本。"""
        with self._state_lock:
            ctx.check_cancelled()
            flow = self._browse_flow_locked(flow_id, req.get("rev"))
            if not flow.pending_folders:
                solen_plugin.fail("other", "当前视图未在等待文件夹")
            client = self._client
            if (
                client is None
                or client.auth_state_type != "authorizationStateReady"
                or not ctx.account_id
                or not self._me_cache
                or str(self._me_cache.get("id")) != ctx.account_id
            ):
                solen_plugin.fail(
                    "account_required",
                    "当前 Telegram 账号登录状态已失效，请重新登录",
                    reason="expired",
                    account_id=ctx.account_id,
                )
            cached = client.cached_folders
        folders = _chat_folders(cached)
        if folders.keys() == flow.folders.keys():
            return {"pending": True}
        return {"items": _folder_items(folders)}

    def _browse_submit(self, ctx: solen_plugin.Context, req: Mapping[str, object], flow_id: str) -> dict[str, object]:
        with self._state_lock:
            previous = self._browse_flow_locked(flow_id, req.get("rev"))
        # 成功后才替换整个视图，避免加载失败时旧媒体仍可按新话题的状态提交。
        client = self._require_ready_client(ctx)
        # 已发布的会话、话题和媒体记录只读。复制被修改的索引，避免用户单击时深拷贝整组头像。
        flow = copy.copy(previous)
        flow.topics = copy.copy(previous.topics)
        flow.media = copy.copy(previous.media)
        if req.get("event") == "extend":
            result = self._extend_navigation(client, ctx, flow, req)
        elif req.get("event") == "avatars":
            result = self._browse_avatars(client, ctx, flow, req)
        else:
            flow.last_extension = None
            flow.reuse_chats = True
            action = _as_str(req.get("action"))
            values = _as_dict(req.get("values"))
            result = self._browse_action(client, ctx, flow, action, values)
            flow.add_folder_navigation(client, result)
        _fit_browse_reply(ctx.req_id, result, flow)
        with self._state_lock:
            ctx.check_cancelled()
            if self._browse_flows.get(flow_id) is not previous:
                raise solen_plugin.CancelledError
            if "entries" in result:
                del self._browse_flows[flow_id]
            else:
                self._browse_flows[flow_id] = flow
        return result

    def _browse_avatars(
        self, client: TdClient, ctx: solen_plugin.Context, flow: _BrowseFlowState, req: Mapping[str, object]
    ) -> dict[str, object]:
        ids = _as_list(req.get("ids"))
        if req.get("key") != "chat" or not 1 <= len(ids) <= MAX_VISIBLE_AVATARS:
            solen_plugin.fail("other", "头像请求无效")
        visible: dict[str, _BrowseChatInfo] = {}
        for raw in ids:
            key = _as_str(raw)
            chat = flow.listing.chats.get(_as_int(key))
            if not chat or not chat.small or str(chat.chat_id) != key or key in visible:
                solen_plugin.fail("changed", "会话头像已变更，请刷新")
            visible[key] = chat
        flow.listing = copy.copy(flow.listing)
        flow.listing.chats = flow.listing.chats.copy()
        updates = [self._visible_avatar(client, ctx, flow, chat) for chat in visible.values()]
        flow.check_navigation_size()
        return {"items": updates}

    def _visible_avatar(
        self, client: TdClient, ctx: solen_plugin.Context, flow: _BrowseFlowState, chat: _BrowseChatInfo
    ) -> dict[str, object]:
        small = chat.small
        if small is None:
            solen_plugin.fail("other", "会话没有待加载的小图")
        result: dict[str, object] = {"id": str(chat.chat_id)}
        source = forum.PendingAvatar(small.file_id) if small.file_id in flow.avatar_started else small
        image: str | forum.PendingAvatar | None = None
        try:
            image = forum.avatar(client, ctx, source)
        except TdCallError as err:
            failure = map_td_error(err, account_id=ctx.account_id)
            if failure.kind not in {"network", "other", "unavailable"}:
                raise failure from err
            result["error"] = f"TDLib {err.code}"
        except solen_plugin.PluginError as err:
            if err.kind not in {"network", "other", "changed"}:
                raise
            result["error"] = "JPEG" if err.kind == "other" else err.kind
        if isinstance(image, forum.PendingAvatar):
            flow.avatar_started = flow.avatar_started | {small.file_id}
            result["pending"] = True
            return result
        if flow.finish_avatar(chat, image):
            result["avatar_jpeg"] = image
        elif "error" not in result:
            result["error"] = "32 MiB" if image else "JPEG > 64 KiB"
        return result

    def _extend_navigation(
        self, client: TdClient, ctx: solen_plugin.Context, flow: _BrowseFlowState, req: Mapping[str, object]
    ) -> dict[str, object]:
        key, offset = _as_str(req.get("key")), req.get("offset")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            solen_plugin.fail("other", "列表位置无效")
        progress = req.get("progress")
        if key == "preview":
            if not isinstance(progress, int) or isinstance(progress, bool) or progress < 0:
                solen_plugin.fail("other", "媒体加载进度无效")
        elif progress is not None:
            solen_plugin.fail("other", "列表加载进度无效")
        if flow.last_extension and flow.last_extension[:3] == (key, offset, progress):
            return flow.last_extension[3]
        if key == "preview":
            flow.require_media()
            media = flow.media
            if progress != media.progress or len(media.entries) != offset or not (media.pending or media.next_id):
                solen_plugin.fail("other", "媒体结果已更新，请重新选择")
            if not media.pending:
                self._fill_media(client, ctx, flow)
            result = media.emit(EXTEND_CHAT_BYTES)
            media.progress += 1
            if media.progress >= MAX_MEDIA_BATCHES and result["more"]:
                solen_plugin.fail("changed", "历史消息过多，请缩小搜索范围")
        else:
            result = self._extend_column(client, ctx, flow, key, offset)
        flow.last_extension = (key, offset, progress, result)
        return result

    def _extend_column(
        self, client: TdClient, ctx: solen_plugin.Context, flow: _BrowseFlowState, key: str, offset: int
    ) -> dict[str, object]:
        if key == "chat" and flow.listing.more and len(flow.listing.chats) == offset:
            listing = flow.listing
            flow.listing = _ChatList(listing.chats.copy(), listing.skipped.copy(), size=listing.size)
            items = self._append_chats(client, ctx, flow)
            more = flow.listing.more
        elif (
            key == "topic"
            and flow.topic is None
            and flow.topics
            and flow.topics.more
            and len(flow.topics.visible) == offset
        ):
            flow.topics.extend(client, ctx, flow.selected.chat_id)
            items = flow.topics.batch()
            flow.topics.size += _items_size(items)
            more = flow.topics.more
        else:
            solen_plugin.fail("other", "列表位置已变更，请刷新")
        flow.check_navigation_size()
        return {"items": items, "more": more}

    def _browse_action(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        flow: _BrowseFlowState,
        action: str,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        if action == "open_chat":
            return self._browse_open_selected_chat(client, ctx, flow, _as_str(values.get("chat")))
        if action in {"open_topic", "back_topics", "refresh_topics"}:
            return self._navigate_topics(client, ctx, flow, action, values)
        if action in {"open_folder", "refresh_chats"} and flow.folders:
            return self._navigate_chats(client, ctx, flow, action, values)
        flow.require_media()
        return self._media_action(client, ctx, flow, action, values)

    def _media_action(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        flow: _BrowseFlowState,
        action: str,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        if action == "search":
            notice = _keyword_problem(_as_str(values.get("keyword")))
            if notice:
                # 仅重新展示已经读取的结果，不发送非法关键词，不改变原搜索游标。
                media = flow.media
                flow.media = _MediaList(
                    pending=(*media.entries.values(), *media.pending), next_id=media.next_id, cursors=media.cursors
                )
                return self._render_media_results(flow, notice=notice, error_notice=True)
            flow.apply_filters(values)
            return self._load_media(client, ctx, flow)
        if action == "import_page":
            return self._browse_import_page(ctx, flow, values)
        msg = "无效的浏览操作，请重新选择"
        raise solen_plugin.PluginError(ERR_OTHER, msg)

    def _browse_import_page(
        self, ctx: solen_plugin.Context, flow: _BrowseFlowState, values: Mapping[str, object]
    ) -> dict[str, object]:
        picked = _as_list(values.get("preview"))
        ids = {i for i in picked if isinstance(i, str) and i in flow.media.entries}
        if not ids or len(ids) != len(picked) or len(ids) > MAX_LIST_ITEMS:
            solen_plugin.fail("other", "请从当前结果中选择 1 到 100 条媒体")
        entries = {key: row.media for key, row in flow.media.entries.items() if key in ids}
        if not ctx.account_id:
            solen_plugin.fail("account_required", "请先登录 Telegram 账号", reason="missing")
        rows: list[tuple[str, str, str]] = []
        selected: list[dict[str, object]] = []
        for media_id, media in entries.items():
            url = _browse_url(ctx.account_id, media_id, media.unique_id)
            rows.append((url, media_id, media.unique_id))
            entry: dict[str, object] = {"id": media_id, "title": media.title, "url": url}
            if media.duration is not None:
                entry["duration"] = media.duration
            if media.size is not None:
                entry["size"] = media.size
            selected.append(entry)
        with _import_index(ctx) as db:
            db.executemany(
                "INSERT INTO imports(url, media_id, file_uid) VALUES (?, ?, ?) ON CONFLICT(url) DO NOTHING", rows
            )
        return {"entries": selected}

    def _browse_open_selected_chat(
        self, client: TdClient, ctx: solen_plugin.Context, flow: _BrowseFlowState, selected: str
    ) -> dict[str, object]:
        chosen = flow.listing.chats.get(_as_int(selected))
        if chosen is None or str(chosen.chat_id) != selected:
            solen_plugin.fail("other", "未找到选中的会话，请刷新列表")
        if chosen.supergroup_id is not None:
            # 管理员可能在会话列表加载后启用或关闭话题。进入时重新读取成员关系和群组信息。
            current = self._browse_chat_info(client, ctx, chosen.chat_id, flow.folder)
            if current is None:
                solen_plugin.fail("changed", "所选群组不在当前列表，请刷新后重新选择")
            if current != flow.cached_chat(chosen.chat_id):
                flow.chat_cache = flow.chat_cache.copy()
                flow.remember_chat(current)
            chosen = current
        return self._activate_chat(client, ctx, flow, chosen)

    def _activate_chat(
        self, client: TdClient, ctx: solen_plugin.Context, flow: _BrowseFlowState, chosen: _BrowseChatInfo
    ) -> dict[str, object]:
        flow.clear_media()
        flow.chat = chosen
        flow.topics = None
        if chosen.is_forum:
            flow.topics = _TopicList((forum.topics(client, ctx, chosen.chat_id),))
            return _render_navigation(flow)
        return self._load_media(client, ctx, flow)

    def _navigate_topics(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        flow: _BrowseFlowState,
        action: str,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        if not flow.selected.is_forum or not flow.topics:
            solen_plugin.fail("other", "请重新选择话题群")
        topics = flow.topics
        if action == "back_topics" and flow.topic is not None:
            topics.shown = 1
            flow.clear_media()
            return _render_navigation(flow)
        if flow.topic is not None:
            solen_plugin.fail("other", "请先返回话题列表")
        if action == "open_topic":
            selected = values.get("topic")
            topic = next((t for t in topics.visible if str(t.id) == selected), None)
            if topic is None:
                solen_plugin.fail("other", "话题已变更，请重新选择")
            flow.topic = topic
            return self._load_media(client, ctx, flow)
        if action != "refresh_topics":
            solen_plugin.fail("other", "话题列表已更新，请重新选择")
        flow.topics = _TopicList((forum.topics(client, ctx, flow.selected.chat_id),))
        return _render_navigation(flow)

    def _navigate_chats(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        flow: _BrowseFlowState,
        action: str,
        values: Mapping[str, object],
    ) -> dict[str, object]:
        key = flow.folder or "main"
        if action == "open_folder":
            key = _as_str(values.get("folder"))
            # 轮询只补充宿主首栏，点新分组时仍使用同一版视图。
            if flow.pending_folders:
                flow.folders = _chat_folders(client.cached_folders)
            if key not in flow.folders:
                solen_plugin.fail("other", "请重新选择文件夹")
        try:
            flow.folders = _chat_folders(client.folder_state(ctx))
            if key not in flow.folders:
                return _removed_folder(flow)
            if action == "refresh_chats":
                flow.chat_cache = {}
                flow.cache_size = 0
                flow.avatar_started = frozenset()
            flow.listing = _ChatList()
            flow.folder = key
            flow.chat = None
            flow.topics = None
            flow.reuse_chats = False
            flow.clear_media()
            self._append_chats(client, ctx, flow)
            # 加载会话期间可能收到首批分组，也可能有文件夹被改名或删除。
            flow.folders = _chat_folders(client.cached_folders)
            if key not in flow.folders:
                return _removed_folder(flow)
        except TdCallError as err:
            if (
                key not in {"main", "archive"}
                and err.code == TD_ERR_BAD_REQUEST
                and err.message == "Chat list not found"
            ):
                flow.folders = _chat_folders(client.cached_folders)
                if key not in flow.folders:
                    return _removed_folder(flow)
            raise

        return _render_navigation(flow)

    def _append_chats(
        self, client: TdClient, ctx: solen_plugin.Context, flow: _BrowseFlowState
    ) -> list[dict[str, object]]:
        listing = flow.listing
        seen = listing.chats.keys() | listing.skipped
        # getChats 按当前顺序返回前缀。列表可能在两次读取之间重排，因此按 ID 过滤，不按下标跳过。
        ids, more = self._chat_ids(client, ctx, flow.folder, len(seen) + CHAT_BATCH_SIZE + 1)
        remaining = FIRST_CHAT_BYTES if not seen else EXTEND_CHAT_BYTES
        items: list[dict[str, object]] = []
        flow.chat_cache = flow.chat_cache.copy()
        listing.more = more
        for cid in ids:
            if cid in seen:
                continue
            if len(items) == CHAT_BATCH_SIZE:
                listing.more = True
                break
            info = self._cached_chat(client, ctx, flow, cid)
            if info is None:
                listing.skipped.add(cid)
                continue
            item = info.item()
            remaining -= len(json.dumps(item)) + 2
            if remaining < 0:
                listing.more = True
                break
            listing.chats[cid] = info
            items.append(item)
        if listing.more and not items:
            solen_plugin.fail("changed", "Telegram 会话列表尚未更新，请稍后重试")
        listing.size += _items_size(items)
        return items

    def _cached_chat(
        self, client: TdClient, ctx: solen_plugin.Context, flow: _BrowseFlowState, cid: int
    ) -> _BrowseChatInfo | None:
        cached = flow.cached_chat(cid)
        if cached:
            return cached
        info = self._browse_chat_info(client, ctx, cid, flow.folder)
        if info is not None:
            flow.remember_chat(info)
        return info

    def _chat_ids(self, client: TdClient, ctx: solen_plugin.Context, key: str, limit: int) -> tuple[list[int], bool]:
        res = client.call({"@type": "getChats", "chat_list": _chat_list(key), "limit": limit}, ctx=ctx)
        if not isinstance(res.get("chat_ids"), list):
            solen_plugin.fail("other", "Telegram 未返回会话列表，请刷新")
        raw = _as_list(res["chat_ids"])
        # total_count 是估算值，不能据此跳过一段会话或截断后续查询。
        more = len(raw) == limit or _as_int(res.get("total_count")) > len(raw)
        ids = [_as_int(ctx.account_id)] if key == "main" else []
        ids.extend(_as_int(cid) for cid in raw)
        if 0 in ids:
            solen_plugin.fail("other", "Telegram 会话编号无效，请刷新")
        return list(dict.fromkeys(ids)), more

    def _browse_chat_info(
        self, client: TdClient, ctx: solen_plugin.Context, cid: int, key: str
    ) -> _BrowseChatInfo | None:
        saved = str(cid) == ctx.account_id
        if saved and key == "main":
            return _saved_chat_info(cid)
        chat_obj = client.call({"@type": "getChat", "chat_id": cid}, ctx=ctx)
        if chat_obj.get("id") != cid:
            solen_plugin.fail("changed", "Telegram 会话已变更，请刷新列表")
        if not _chat_in_list(chat_obj, key):
            return None
        if saved:
            return _saved_chat_info(cid)
        ctype = _as_dict(chat_obj.get("type"))
        is_supergroup = ctype.get("@type") == "chatTypeSupergroup"
        is_channel = is_supergroup and bool(ctype.get("is_channel"))
        username = _chat_username(chat_obj)
        sg_id = _as_int(ctype.get("supergroup_id"))
        is_forum = False
        if is_supergroup:
            group = _supergroup_info(client, ctx, sg_id, is_channel=is_channel)
            username = username or _chat_username(group)
            is_forum = not is_channel and group.get("is_forum") is True
        title = _single_line(_as_str(chat_obj.get("title")) or f"Chat {cid}")
        detail = _chat_detail(ctype, is_channel=is_channel, is_forum=is_forum)
        if username:
            detail = {lang: _single_line(f"{kind} · @{username}") for lang, kind in detail.items()}
        info = _BrowseChatInfo(
            cid,
            title,
            detail,
            is_channel=is_channel,
            supergroup_id=sg_id if is_supergroup and not is_channel else None,
            is_forum=is_forum,
        )
        info.load_avatar(chat_obj)
        return info

    def _fetch_sponsored_notes(
        self,
        client: TdClient,
        chat_id: int,
        *,
        ctx: solen_plugin.Context | None = None,
    ) -> list[dict[str, object]]:
        """遵守 Telegram API 条款第 3.3 条：频道浏览必须调用并如实展示官方赞助消息。"""
        notes: list[dict[str, object]] = []
        resp = client.call({"@type": "getChatSponsoredMessages", "chat_id": chat_id}, ctx=ctx)
        for raw in _as_list(resp.get("messages")):
            msg = _as_dict(raw)
            text = _extract_sponsored_text(msg)
            if not text:
                continue
            notes.append({"type": "note", "text": _single_line(text, MAX_NOTE_BYTES)})
        return notes

    def _load_media(self, client: TdClient, ctx: solen_plugin.Context, flow: _BrowseFlowState) -> dict[str, object]:
        flow.require_media()
        chat = flow.selected
        client.ensure_saved_chat(chat.chat_id, ctx)
        flow.sponsored_notes = self._fetch_sponsored_notes(client, chat.chat_id, ctx=ctx) if chat.is_channel else []
        flow.media = _MediaList()
        self._fill_media(client, ctx, flow)
        return self._render_media_results(flow)

    def _fill_media(self, client: TdClient, ctx: solen_plugin.Context, flow: _BrowseFlowState) -> None:
        media = flow.media
        messages, next_id = self._fetch_browse_messages(client, ctx, flow, media.next_id)
        if next_id and next_id in media.cursors:
            solen_plugin.fail("changed", "消息顺序已变更，请重新搜索")
        if next_id:
            media.cursors = media.cursors | {next_id}
        media.next_id = next_id
        media.pending = self._build_browse_entries(flow, messages)

    def _fetch_browse_messages(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        flow: _BrowseFlowState,
        from_message_id: int,
    ) -> tuple[list[dict[str, object]], int]:
        cid = flow.selected.chat_id
        search = forum.Search(
            cid,
            flow.topic.id if flow.topic else None,
            MEDIA_BATCH_SIZE,
            flow.keyword,
            MEDIA_TYPE_FILTERS[flow.media_type],
        )
        messages, next_id = forum.messages(client, ctx, search, from_message_id)
        # 群组关闭话题后，历史消息仍可能带话题标记。只在全群查询遇到标记时核对一次当前设置。
        group_id = flow.selected.supergroup_id
        if (
            group_id is not None
            and flow.topic is None
            and any(
                _as_dict(msg.get("topic_id")).get("@type") == "messageTopicForum"
                or _as_dict(msg.get("content")).get("@type") == "messageForumTopicCreated"
                for msg in messages
            )
        ):
            group = _supergroup_info(client, ctx, group_id, is_channel=False)
            if group["is_forum"]:
                solen_plugin.fail("changed", "群组话题设置已更改，请刷新会话列表后重新选择话题")
        return messages, next_id

    def _build_browse_entries(
        self,
        flow: _BrowseFlowState,
        messages: Sequence[Mapping[str, object]],
    ) -> tuple[_Preview, ...]:
        # 消息已逐条核对会话和话题。按完整附文去重，避免截断后把不同附文误认成同一段。
        albums: dict[int, set[str]] = {}
        for message in messages:
            album = _album_id(message)
            text = _caption_text(message)
            if album and text:
                albums.setdefault(album, set()).add(text)
        entries: dict[str, _Preview] = {}
        for message in messages:
            key = f"{flow.selected.chat_id}:{message['id']}"
            if key in flow.media.entries or key in entries:
                continue
            extracted = extract_media_from_message(message)
            if extracted is None:
                continue
            text = _caption_text(message)
            siblings = albums.get(_album_id(message))
            if not text and siblings and len(siblings) == 1:
                text = next(iter(siblings))
            entries[key] = _Preview(key, extracted, _preview_caption(extracted.title, text))
        return tuple(entries.values())

    def _render_media_results(
        self,
        flow: _BrowseFlowState,
        *,
        notice: dict[str, str] | None = None,
        error_notice: bool = False,
    ) -> dict[str, object]:
        flow.rev += 1
        blocks = flow.chat_navigation()
        flow.append_chat_notices(blocks)
        # 赞助消息正文由 Telegram 提供。仅标题需要翻译，避免重复传输正文。
        if flow.sponsored_notes:
            heading = _i18n("官方赞助消息", "官方贊助訊息", "Sponsored messages")
            blocks.append({"type": "note", "text": heading["zh-Hans"], "text_i18n": heading})
            blocks.extend(flow.sponsored_notes[:4])

        if notice:
            note_block: dict[str, object] = {"type": "note", "text": notice["zh-Hans"], "text_i18n": notice}
            if error_notice:
                note_block["tone"] = "error"
            blocks.append(note_block)

        blocks.append({"type": "form", "fields": _filter_form_fields(flow)})
        label = _i18n("媒体", "媒體", "Media")
        blocks.append(
            {
                "type": "multi_list",
                "key": "preview",
                "label": label["zh-Hans"],
                "label_i18n": label,
                "items": [],
                "value": [],
                "more": False,
            }
        )
        actions = [
            _browse_action("search", _i18n("搜索", "搜尋", "Search"), ["media_type", "keyword"]),
            _browse_action("import_page", _i18n("预览下载", "預覽下載", "Review"), ["preview"]),
        ]
        title = flow.selected.title
        if flow.topic is not None:
            actions.append(_browse_action("back_topics", _i18n("返回话题", "返回話題", "Topics"), []))
            title = _single_line(f"{_single_line(title, 120)} / {_single_line(flow.topic.name, 128)}")
        return {
            "view": {
                "rev": flow.rev,
                "title": title,
                **({"title_i18n": SAVED_TITLE} if flow.selected.is_saved else {}),
                "blocks": blocks,
                "actions": actions,
            }
        }

    # --- download / cleanup ---

    def handle_download(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """经 TDLib 下载或续传文件：刷新 `file_id`、限速与协作取消、落盘并释放内部缓存确保 `nlink == 1`。"""
        raw_url = _as_str(req.get("url")).strip()
        fmt = _as_dict(req.get("format"))
        expected_uid = _as_str(fmt.get("id")).strip()
        media_id = _as_str(req.get("media_id")).strip()
        locale = _as_str(req.get("locale")).strip()
        link = parse_telegram_url(raw_url, ctx, media_id, expected_uid, locale=locale)
        client = self._require_ready_client(ctx)
        out_dir = Path(_as_str(req.get("dir")))
        out_name = _as_str(req.get("name"))
        if not out_name:
            solen_plugin.fail("other", "download 请求缺少输出文件名")

        _, extracted, _ = self._resolve_message(client, ctx, link, media_id, locale=locale)
        if extracted.unique_id != expected_uid:
            solen_plugin.fail("changed", "远端消息关联的文件已变更，请重新解析")

        file_id = extracted.file_id
        self._acquire_file_ref(file_id)

        def _on_cancel_download() -> None:
            if self._file_ref_count(file_id) <= 1:
                client.send_nowait({"@type": "cancelDownloadFile", "file_id": file_id, "only_if_pending": False})

        ctx.on_cancel(_on_cancel_download)
        try:
            ctx.stage("downloading")
            local_path = self._pull_file_with_throttle(client, ctx, extracted)
            shared_active = self._file_ref_count(file_id) > 1
            self._materialize_and_release_cache(
                client,
                file_id,
                Path(local_path),
                out_dir / out_name,
                keep_cache=shared_active,
            )
            return {}
        finally:
            self._release_file_ref(file_id)

    def _pull_file_with_throttle(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        media: ExtractedMedia,
    ) -> str:
        ctx.check_cancelled()
        current = self._query_file_state(client, media.file_id, ctx)
        local = _as_dict(current.get("local"))
        transfer = _TransferState(
            file_id=media.file_id,
            total_size=media.size,
            current=current,
            last_reported=_downloaded_bytes(local),
        )
        eff_total = _effective_total(transfer.current, transfer.total_size)
        if transfer.last_reported > 0:
            ctx.progress(float(transfer.last_reported), float(eff_total) if eff_total else None)

        while not bool(local.get("is_downloading_completed", False)):
            ctx.check_cancelled()
            speed_limit = ctx.speed_limit
            if speed_limit is not None:
                self._pull_throttled_chunk(client, ctx, transfer, speed_limit)
            else:
                self._pull_unthrottled_until_done_or_limited(client, ctx, transfer)
            local = _as_dict(transfer.current.get("local"))

        if transfer.current.get("id") != media.file_id or _file_unique_id(transfer.current) != media.unique_id:
            solen_plugin.fail("changed", "下载的附件与已选文件不匹配，请重新选择媒体")
        local_path = _as_str(local.get("path")).strip()
        if not local_path or not Path(local_path).is_file():
            solen_plugin.fail("disk", "TDLib 报告下载完成但本地缓存文件不存在")
        final_total = _effective_total(transfer.current, transfer.total_size) or Path(local_path).stat().st_size
        ctx.progress(float(final_total), float(final_total))
        return local_path

    def _pull_throttled_chunk(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        transfer: _TransferState,
        speed_limit: int,
    ) -> None:
        local = _as_dict(transfer.current.get("local"))
        cur_offset = _as_int(local.get("download_offset"))
        cur_prefix = _as_int(local.get("downloaded_prefix_size"))
        # 始终保持 offset=0 按前缀上限递增 limit，避免 download_offset 非 0 时重复请求旧区间
        zero_prefix = cur_prefix if cur_offset == 0 else _as_int(local.get("downloaded_size"))
        chunk = max(MIN_CHUNK_BYTES, min(MAX_CHUNK_BYTES, max(speed_limit // 2, MIN_CHUNK_BYTES)))
        eff_total = _effective_total(transfer.current, transfer.total_size)
        target_end = zero_prefix + chunk
        req_limit = 0 if (eff_total is not None and target_end >= eff_total) else target_end
        try:
            updated = client.call(
                {
                    "@type": "downloadFile",
                    "file_id": transfer.file_id,
                    "priority": 32,
                    "offset": 0,
                    "limit": req_limit,
                    "synchronous": True,
                },
                timeout=120.0,
                ctx=ctx,
            )
        except TdCallError as err:
            ctx.check_cancelled()
            raise map_td_error(err, default_kind="network", account_id=ctx.account_id) from err
        transfer.current = updated
        new_local = _as_dict(updated.get("local"))
        done = _downloaded_bytes(new_local)
        delta = max(0, done - transfer.last_reported)
        if delta > 0:
            eff_total = _effective_total(updated, transfer.total_size)
            ctx.progress(float(done), float(eff_total) if eff_total else None)
            ctx.throttle(delta)
            transfer.last_reported = done
        elif not bool(new_local.get("is_downloading_completed", False)):
            ctx.check_cancelled()
            time.sleep(0.05)

    def _pull_unthrottled_until_done_or_limited(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        transfer: _TransferState,
    ) -> None:
        try:
            started = client.call(
                {
                    "@type": "downloadFile",
                    "file_id": transfer.file_id,
                    "priority": 32,
                    "offset": 0,
                    "limit": 0,
                    "synchronous": False,
                },
                ctx=ctx,
            )
        except TdCallError as err:
            ctx.check_cancelled()
            raise map_td_error(err, default_kind="network", account_id=ctx.account_id) from err
        snapshot = started
        while True:
            ctx.check_cancelled()
            local = _as_dict(snapshot.get("local"))
            done = _downloaded_bytes(local)
            eff_total = _effective_total(snapshot, transfer.total_size)
            if done > transfer.last_reported:
                ctx.progress(float(done), float(eff_total) if eff_total else None)
                transfer.last_reported = done
            if bool(local.get("is_downloading_completed", False)):
                transfer.current = snapshot
                return
            # 运行中途宿主开启限速时，协作取消无限制拉取并切回分块限速模式
            if ctx.speed_limit is not None:
                if self._file_ref_count(transfer.file_id) <= 1:
                    client.send_nowait(
                        {"@type": "cancelDownloadFile", "file_id": transfer.file_id, "only_if_pending": False}
                    )
                transfer.current = self._query_file_state(client, transfer.file_id, ctx)
                return
            if not bool(local.get("is_downloading_active", False)):
                snapshot, finished = self._recover_inactive_download(client, ctx, transfer)
                if finished:
                    return
                continue
            updated = client.wait_file_update(
                transfer.file_id,
                prev_snapshot=snapshot,
                timeout=TD_DOWNLOAD_POLL_INTERVAL,
            )
            if updated is not None:
                snapshot = updated

    def _recover_inactive_download(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        transfer: _TransferState,
    ) -> tuple[dict[str, object], bool]:
        refreshed = self._query_file_state(client, transfer.file_id, ctx)
        ref_local = _as_dict(refreshed.get("local"))
        if bool(ref_local.get("is_downloading_completed", False)):
            transfer.current = refreshed
            transfer.last_reported = max(transfer.last_reported, _downloaded_bytes(ref_local))
            return refreshed, True
        if not bool(ref_local.get("is_downloading_active", False)):
            ctx.check_cancelled()
            solen_plugin.fail("network", "TDLib 文件下载意外中断")
        return refreshed, False

    def _query_file_state(self, client: TdClient, file_id: int, ctx: solen_plugin.Context) -> dict[str, object]:
        try:
            return client.call({"@type": "getFile", "file_id": file_id}, ctx=ctx)
        except TdCallError as err:
            raise map_td_error(err, default_kind="network", account_id=ctx.account_id) from err

    def _materialize_and_release_cache(
        self,
        client: TdClient,
        file_id: int,
        src: Path,
        dst: Path,
        *,
        keep_cache: bool,
    ) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists() or dst.is_symlink():
            dst.unlink()
        if keep_cache:
            # 同 file_id 仍有并发兄弟任务在途，直接复制独立副本（nlink == 1）且保留 TDLib 缓存供兄弟任务使用
            _copy_atomic(src, dst)
            return

        linked = False
        try:
            os.link(src, dst)
            linked = True
        except OSError:
            _copy_atomic(src, dst)

        # 返回 ok 之前通知 TDLib 释放内部缓存，避免双份占盘并保证 nlink == 1
        with contextlib.suppress(Exception):
            client.call({"@type": "deleteFile", "file_id": file_id}, timeout=5.0)

        if linked and dst.stat().st_nlink > 1:
            # 兜底：若 TDLib 尚未删除旧目录项导致 nlink > 1，复制出独立 inode 以严格满足宿主同句柄校验
            _copy_atomic(dst, dst)
            if src.exists() and not src.samefile(dst):
                with contextlib.suppress(OSError):
                    src.unlink()

    def handle_cleanup(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """放弃未完成任务时尽最大努力清理 TDLib 内部未完成缓存文件。"""
        if ctx.session_role == "quick":
            return {}
        with self._state_lock:
            client = self._client
        if client is None or client.auth_state_type != "authorizationStateReady":
            return {}
        media_id = _as_str(req.get("media_id")).strip()
        if not media_id:
            return {}
        self._check_account(client, ctx, refresh=True)
        url = _as_str(req.get("url")).strip()
        if url.startswith(BROWSE_PREFIX):
            _parse_browse_link(url, ctx, media_id, _as_str(req.get("format_id")))
        chat_id, message_id = _parse_media_id(media_id)
        client.ensure_saved_chat(chat_id, ctx)
        with contextlib.suppress(Exception):
            msg = client.call(
                {"@type": "getMessage", "chat_id": chat_id, "message_id": message_id},
                timeout=3.0,
                ctx=ctx,
            )
            if msg.get("chat_id") != chat_id or msg.get("id") != message_id:
                return {}
            extracted = extract_media_from_message(msg)
            if (
                extracted is not None
                and extracted.unique_id == req.get("format_id")
                and self._file_ref_count(extracted.file_id) == 0
            ):
                client.send_nowait(
                    {"@type": "cancelDownloadFile", "file_id": extracted.file_id, "only_if_pending": False}
                )
                client.call({"@type": "deleteFile", "file_id": extracted.file_id}, timeout=3.0, ctx=ctx)
        return {}

    # --- 协议第 3 版：storage / claims ---

    @staticmethod
    def _storage_mime_for(media: ExtractedMedia) -> str:
        ext = (media.ext or "").lower()
        mime_map = {
            "mp4": "video/mp4",
            "mkv": "video/x-matroska",
            "mov": "video/quicktime",
            "webm": "video/webm",
            "mp3": "audio/mpeg",
            "m4a": "audio/mp4",
            "ogg": "audio/ogg",
            "flac": "audio/flac",
            "jpg": "image/jpeg",
            "jpeg": "image/jpeg",
            "png": "image/png",
            "webp": "image/webp",
            "pdf": "application/pdf",
            "zip": "application/zip",
        }
        if ext in mime_map:
            return mime_map[ext]
        kind_map = {
            "video": "video/mp4",
            "audio": "audio/mpeg",
            "photo": "image/jpeg",
            "document": "application/octet-stream",
        }
        return kind_map.get(media.kind, "application/octet-stream")

    @staticmethod
    def _write_cache_image(ctx: solen_plugin.Context, subdir: str, stem: str, raw: bytes) -> str | None:
        max_bytes = 512 * 1024
        webp_header_bytes = 12
        if not raw or len(raw) > max_bytes:
            return None
        if raw.startswith(b"\xff\xd8\xff"):
            ext = "jpg"
        elif raw.startswith(b"\x89PNG\r\n\x1a\n"):
            ext = "png"
        elif len(raw) >= webp_header_bytes and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
            ext = "webp"
        else:
            return None
        target_dir = Path(ctx.cache_dir) / subdir
        with contextlib.suppress(OSError):
            target_dir.mkdir(parents=True, exist_ok=True)
            dst = target_dir / f"{stem}.{ext}"
            if not (dst.is_file() and dst.stat().st_size == len(raw)):
                tmp = target_dir / f".{stem}.{os.getpid()}.tmp"
                tmp.write_bytes(raw)
                tmp.replace(dst)
            return f"cache://{subdir}/{stem}.{ext}"
        return None

    @staticmethod
    def _decode_minithumb_bytes(container: Mapping[str, object]) -> bytes | None:
        max_b64_chars = 65_536
        mini = _as_dict(container.get("minithumbnail"))
        data = mini.get("data")
        if not isinstance(data, str) or not data or len(data) > max_b64_chars:
            return None
        with contextlib.suppress(binascii.Error, ValueError):
            return base64.b64decode(data, validate=True)
        return None

    @staticmethod
    def _extract_td_thumb_file(file_obj: Mapping[str, object]) -> tuple[int, Path | None]:
        local = _as_dict(file_obj.get("local"))
        path_str = _as_str(local.get("path"))
        if bool(local.get("is_downloading_completed")) and path_str:
            p = Path(path_str)
            with contextlib.suppress(OSError):
                if p.is_file() and 0 < p.stat().st_size <= 512 * 1024:
                    return 0, p
        fid = _as_int(file_obj.get("id"))
        return max(0, fid), None

    @staticmethod
    def _read_td_completed_bytes(
        client: TdClient,
        ctx: solen_plugin.Context,
        file_obj: Mapping[str, object],
    ) -> bytes | None:
        max_bytes = 512 * 1024
        local = _as_dict(file_obj.get("local"))
        if not bool(local.get("is_downloading_completed")):
            return None
        path_str = _as_str(local.get("path"))
        if path_str:
            p = Path(path_str)
            with contextlib.suppress(OSError):
                if p.is_file() and 0 < p.stat().st_size <= max_bytes:
                    return p.read_bytes()
        fid = _as_int(file_obj.get("id"))
        size = _as_int(file_obj.get("size")) or _as_int(local.get("downloaded_size"))
        if fid > 0 and 0 < size <= max_bytes:
            with contextlib.suppress(TdCallError, binascii.Error, ValueError):
                part = client.call(
                    {"@type": "readFilePart", "file_id": fid, "offset": 0, "count": size},
                    ctx=ctx,
                    timeout=2.0,
                )
                data = part.get("data")
                if isinstance(data, str) and data:
                    return base64.b64decode(data, validate=True)
        return None

    @staticmethod
    def _prefetch_td_files(
        client: TdClient,
        ctx: solen_plugin.Context,
        file_ids: list[int],
        *,
        budget_sec: float = 3.5,
    ) -> dict[int, bytes]:
        max_prefetch = 24
        max_bytes = 512 * 1024
        pending = list(dict.fromkeys(fid for fid in file_ids if fid > 0))[:max_prefetch]
        if not pending:
            return {}
        resolved: dict[int, bytes] = {}
        remaining: list[int] = []
        for fid in pending:
            with contextlib.suppress(TdCallError):
                started = client.call(
                    {
                        "@type": "downloadFile",
                        "file_id": fid,
                        "priority": 16,
                        "offset": 0,
                        "limit": max_bytes,
                        "synchronous": False,
                    },
                    ctx=ctx,
                    timeout=2.0,
                )
                raw = TelegramService._read_td_completed_bytes(client, ctx, started)
                if raw is not None:
                    resolved[fid] = raw
                    continue
                remaining.append(fid)
        deadline = time.monotonic() + budget_sec
        poll_interval = 0.05
        while remaining and time.monotonic() < deadline:
            still: list[int] = []
            for fid in remaining:
                snap = client.get_file_snapshot(fid)
                if snap is not None:
                    raw = TelegramService._read_td_completed_bytes(client, ctx, snap)
                    if raw is not None:
                        resolved[fid] = raw
                        continue
                still.append(fid)
            remaining = still
            if remaining and time.monotonic() < deadline:
                time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))
        return resolved

    @staticmethod
    def _message_thumb_file_obj(message: Mapping[str, object]) -> tuple[Mapping[str, object], Mapping[str, object]]:
        content = _as_dict(message.get("content"))
        ctype = _as_str(content.get("@type"))
        if ctype in {"messageVideo", "messageAnimation", "messageDocument"}:
            media_key = {"messageVideo": "video", "messageAnimation": "animation", "messageDocument": "document"}[ctype]
            media_obj = _as_dict(content.get(media_key))
            thumb_obj = _as_dict(media_obj.get("thumbnail"))
            return _as_dict(thumb_obj.get("file")), media_obj
        if ctype == "messagePhoto":
            photo = _as_dict(content.get("photo"))
            sizes = [_as_dict(s) for s in _as_list(photo.get("sizes"))]
            if sizes:
                # 优先取中等尺寸（如第 2 档或末档）用于清晰 16:9 预览
                pick = sizes[min(1, len(sizes) - 1)]
                return _as_dict(pick.get("photo")), photo
            return {}, photo
        return {}, {}

    def _chat_thumb_ref(
        self,
        ctx: solen_plugin.Context,
        chat_id: int,
        chat: Mapping[str, object],
        prefetched: Mapping[int, bytes],
    ) -> str | None:
        photo = _as_dict(chat.get("photo"))
        if not photo:
            return None
        fid, local_path = self._extract_td_thumb_file(_as_dict(photo.get("small")))
        if local_path is not None:
            with contextlib.suppress(OSError):
                return self._write_cache_image(ctx, "avatars", f"chat_{abs(chat_id)}_hd", local_path.read_bytes())
        if fid > 0 and (hd_bytes := prefetched.get(fid)) is not None:
            return self._write_cache_image(ctx, "avatars", f"chat_{abs(chat_id)}_hd", hd_bytes)
        raw = self._decode_minithumb_bytes(photo)
        if raw is None:
            return None
        return self._write_cache_image(ctx, "avatars", f"chat_{abs(chat_id)}_mini", raw)

    def _message_thumb_ref(
        self,
        ctx: solen_plugin.Context,
        chat_id: int,
        message: Mapping[str, object],
        prefetched: Mapping[int, bytes],
    ) -> str | None:
        msg_id = _as_int(message.get("id"))
        if msg_id <= 0:
            return None
        file_obj, mini_container = self._message_thumb_file_obj(message)
        fid, local_path = self._extract_td_thumb_file(file_obj)
        if local_path is not None:
            with contextlib.suppress(OSError):
                return self._write_cache_image(
                    ctx, "thumbs", f"msg_{abs(chat_id)}_{msg_id}_hd", local_path.read_bytes()
                )
        if fid > 0 and (hd_bytes := prefetched.get(fid)) is not None:
            return self._write_cache_image(ctx, "thumbs", f"msg_{abs(chat_id)}_{msg_id}_hd", hd_bytes)
        raw = self._decode_minithumb_bytes(mini_container)
        if raw is None:
            return None
        return self._write_cache_image(ctx, "thumbs", f"msg_{abs(chat_id)}_{msg_id}_mini", raw)

    @staticmethod
    def _storage_media_entry(
        chat_id: int,
        message: Mapping[str, object],
        *,
        thumb: str | None = None,
    ) -> dict[str, object] | None:
        extracted = extract_media_from_message(message)
        if extracted is None:
            return None
        msg_id = _as_int(message.get("id"))
        if msg_id <= 0:
            return None
        base_name = extracted.title
        if extracted.ext and not base_name.lower().endswith(f".{extracted.ext.lower()}"):
            base_name = f"{base_name}.{extracted.ext}"
        entry: dict[str, object] = {
            "name": _single_line(base_name, 256, fallback=f"media_{msg_id}"),
            "path": f"msg:{chat_id}:{msg_id}",
            "dir": False,
            "mime": TelegramService._storage_mime_for(extracted),
        }
        if extracted.size is not None and extracted.size >= 0:
            entry["size"] = extracted.size
        msg_date = _as_int(message.get("date"))
        if msg_date > 0:
            ts = dt.datetime.fromtimestamp(msg_date, tz=dt.UTC)
            entry["mtime"] = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
        if extracted.duration is not None and extracted.duration >= 0:
            entry["duration"] = int(extracted.duration)
        if extracted.height is not None and extracted.height > 0:
            entry["resolution"] = f"{extracted.height}p"
        if thumb:
            entry["thumb"] = thumb
        return entry

    @staticmethod
    def _chat_kind_for_storage(chat: Mapping[str, object]) -> str:
        ctype = _as_str(_as_dict(chat.get("type")).get("@type"))
        if ctype in {"chatTypeSupergroup", "chatTypeBasicGroup"}:
            return "group"
        return "chat"

    def handle_storage_roots(self, ctx: solen_plugin.Context, _req: Mapping[str, object]) -> dict[str, object]:
        """返回 Telegram 账号的文件夹、已保存消息及顶层频道/群组根节点。"""
        client = self._require_ready_client(ctx)
        roots: list[dict[str, object]] = []
        seen_ids: set[str] = set()

        def _add_root(rid: str, name: str, kind: str, thumb: str | None = None) -> None:
            if rid not in seen_ids:
                seen_ids.add(rid)
                item: dict[str, object] = {"id": rid, "name": _single_line(name, 256), "kind": kind}
                if thumb:
                    item["thumb"] = thumb
                roots.append(item)

        folders = _chat_folders(client.folder_state(ctx))
        for fkey, flabel in folders.items():
            _add_root(f"folder:{fkey}", flabel["zh-Hans"], "folder")
        _add_root("saved", SAVED_TITLE["zh-Hans"], "chat")

        chat_ids, _ = self._chat_ids(client, ctx, "main", CHAT_BATCH_SIZE)
        chats: list[tuple[int, dict[str, object]]] = []
        avatar_fids: list[int] = []
        for cid in chat_ids:
            if str(cid) == ctx.account_id:
                continue
            with contextlib.suppress(TdCallError):
                chat = client.call({"@type": "getChat", "chat_id": cid}, ctx=ctx)
                chats.append((cid, chat))
                fid, local_path = self._extract_td_thumb_file(_as_dict(_as_dict(chat.get("photo")).get("small")))
                if local_path is None and fid > 0:
                    avatar_fids.append(fid)
        prefetched = self._prefetch_td_files(client, ctx, avatar_fids, budget_sec=2.0)
        for cid, chat in chats:
            title = _single_line(_as_str(chat.get("title")), 256, fallback=str(cid))
            thumb = self._chat_thumb_ref(ctx, cid, chat, prefetched)
            _add_root(f"chat:{cid}", title, self._chat_kind_for_storage(chat), thumb)
        return {"roots": roots}

    def _storage_list_folder_chats(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        folder_key: str,
        cursor: str,
    ) -> dict[str, object]:
        offset = int(cursor) if cursor.isascii() and cursor.isdigit() else 0
        ids, more = self._chat_ids(client, ctx, folder_key, offset + CHAT_BATCH_SIZE + 1)
        page_ids = ids[offset : offset + CHAT_BATCH_SIZE]
        chats: list[tuple[int, dict[str, object]]] = []
        avatar_fids: list[int] = []
        for cid in page_ids:
            client.ensure_saved_chat(cid, ctx)
            with contextlib.suppress(TdCallError):
                chat = client.call({"@type": "getChat", "chat_id": cid}, ctx=ctx)
                chats.append((cid, chat))
                fid, local_path = self._extract_td_thumb_file(_as_dict(_as_dict(chat.get("photo")).get("small")))
                if local_path is None and fid > 0:
                    avatar_fids.append(fid)
        prefetched = self._prefetch_td_files(client, ctx, avatar_fids, budget_sec=2.0)
        entries: list[dict[str, object]] = []
        for cid, chat in chats:
            title = _single_line(_as_str(chat.get("title")), 256, fallback=str(cid))
            entry: dict[str, object] = {"name": title, "path": f"chat:{cid}", "dir": True}
            thumb = self._chat_thumb_ref(ctx, cid, chat, prefetched)
            if thumb:
                entry["thumb"] = thumb
            entries.append(entry)
        out: dict[str, object] = {"entries": entries}
        next_offset = offset + len(page_ids)
        if next_offset < len(ids) or more:
            out["next"] = str(next_offset)
        return out

    def _try_list_forum_topics(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        chat_id: int,
    ) -> list[dict[str, object]] | None:
        if chat_id > 0:
            return None
        chat = client.call({"@type": "getChat", "chat_id": chat_id}, ctx=ctx)
        ctype = _as_dict(chat.get("type"))
        if _as_str(ctype.get("@type")) != "chatTypeSupergroup" or bool(ctype.get("is_channel", False)):
            return None
        sg_id = _as_int(ctype.get("supergroup_id"))
        if sg_id <= 0:
            return None
        sg = _supergroup_info(client, ctx, sg_id, is_channel=False)
        if not sg["is_forum"]:
            return None
        page = forum.topics(client, ctx, chat_id, None)
        return [
            {
                "name": _single_line(t.name, 256),
                "path": f"chat:{chat_id}/topic:{t.id}",
                "dir": True,
            }
            for t in page.topics
        ]

    def _prefetch_message_thumbs(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        messages: list[dict[str, object]],
    ) -> dict[int, bytes]:
        thumb_fids: list[int] = []
        for msg in messages:
            file_obj, _ = self._message_thumb_file_obj(msg)
            fid, local_path = self._extract_td_thumb_file(file_obj)
            if local_path is None and fid > 0:
                thumb_fids.append(fid)
        return self._prefetch_td_files(client, ctx, thumb_fids, budget_sec=3.5)

    def _storage_list_chat_target(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        target: tuple[int, int | None],
        cursor: str,
    ) -> dict[str, object]:
        chat_id, topic_id = target
        client.ensure_saved_chat(chat_id, ctx)
        if topic_id is None and not cursor:
            topic_entries = self._try_list_forum_topics(client, ctx, chat_id)
            if topic_entries is not None:
                return {"entries": topic_entries}
        from_msg_id = int(cursor) if cursor.isascii() and cursor.isdigit() else 0
        matched_msgs: list[dict[str, object]] = []
        seen_ids: set[int] = set()
        next_id = from_msg_id
        max_scan_rounds = 8
        scan_batch_size = MEDIA_BATCH_SIZE * 2
        for _ in range(max_scan_rounds):
            search = forum.Search(chat_id, topic_id, scan_batch_size, "", MEDIA_TYPE_FILTERS["all"])
            messages, batch_next_id = forum.messages(client, ctx, search, next_id)
            for msg in messages:
                mid = _as_int(msg.get("id"))
                if mid > 0 and mid not in seen_ids and extract_media_from_message(msg) is not None:
                    seen_ids.add(mid)
                    matched_msgs.append(msg)
            if batch_next_id <= 0 or batch_next_id == next_id:
                next_id = 0
                break
            next_id = batch_next_id
            if len(matched_msgs) >= MEDIA_BATCH_SIZE:
                break

        prefetched = self._prefetch_message_thumbs(client, ctx, matched_msgs)
        entries = [
            entry
            for msg in matched_msgs
            if (
                entry := self._storage_media_entry(
                    chat_id,
                    msg,
                    thumb=self._message_thumb_ref(ctx, chat_id, msg, prefetched),
                )
            )
            is not None
        ]
        out: dict[str, object] = {"entries": entries}
        if next_id > 0:
            out["next"] = str(next_id)
        return out

    @staticmethod
    def _parse_chat_and_topic_spec(spec: str) -> tuple[int, int | None]:
        cleaned = spec.strip("/")
        if "/topic:" in cleaned:
            chat_part, topic_part = cleaned.split("/topic:", 1)
            cid = _as_int(chat_part.removeprefix("chat:"))
            tid = _as_int(topic_part)
            if cid == 0 or tid <= 0:
                solen_plugin.fail("other", f"无效的 Telegram 话题路径：{spec}")
            return cid, tid
        cid = _as_int(cleaned.removeprefix("chat:"))
        if cid == 0:
            solen_plugin.fail("other", f"无效的 Telegram 会话路径：{spec}")
        return cid, None

    def handle_storage_list(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """按文件夹、频道、群组、话题与消息游标列举 Telegram 存储条目。"""
        client = self._require_ready_client(ctx)
        root_id = _as_str(req.get("root")).strip() or "folder:main"
        rel_path = _as_str(req.get("path")).strip("/")
        cursor = _as_str(req.get("cursor")).strip()

        if rel_path.startswith("chat:"):
            return self._storage_list_chat_target(client, ctx, self._parse_chat_and_topic_spec(rel_path), cursor)
        if root_id == "saved":
            self_id = _as_int(ctx.account_id)
            if self_id <= 0:
                solen_plugin.fail("account_required", "请先登录 Telegram 账号", reason="missing")
            return self._storage_list_chat_target(client, ctx, (self_id, None), cursor)
        if root_id.startswith("chat:"):
            return self._storage_list_chat_target(client, ctx, self._parse_chat_and_topic_spec(root_id), cursor)
        if root_id.startswith("folder:"):
            return self._storage_list_folder_chats(client, ctx, root_id.removeprefix("folder:"), cursor)
        return solen_plugin.fail("unavailable", f"未知的 Telegram 存储根节点：{root_id}")

    def handle_storage_resolve(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """解析 Telegram 媒体消息路径并写入本账号导入索引，返回内部稳定链接交由 `tdjson` 断点续传。"""
        client = self._require_ready_client(ctx)
        rel_path = _as_str(req.get("path")).strip("/")
        parts = rel_path.split(":")
        expected_msg_parts = 3
        if len(parts) != expected_msg_parts or parts[0] != "msg":
            solen_plugin.fail("other", f"无效的 Telegram 媒体路径：{rel_path}")
        cid = _as_int(parts[1])
        msg_id = _as_int(parts[2])
        if cid == 0 or msg_id <= 0 or not ctx.account_id:
            solen_plugin.fail("other", f"无效的 Telegram 媒体路径：{rel_path}")
        client.ensure_saved_chat(cid, ctx)
        msg = client.call({"@type": "getMessage", "chat_id": cid, "message_id": msg_id}, ctx=ctx)
        extracted = extract_media_from_message(msg)
        if extracted is None:
            solen_plugin.fail("unavailable", "该 Telegram 消息不包含可下载的媒体文件")
        media_id = f"{cid}:{msg_id}"
        url = _browse_url(ctx.account_id, media_id, extracted.unique_id)
        with _import_index(ctx) as db:
            db.execute(
                "INSERT OR REPLACE INTO imports (url, media_id, file_uid) VALUES (?, ?, ?)",
                (url, media_id, extracted.unique_id),
            )
        return {"url": url, "headers": {}}

    def _try_parse_storage_container_url(
        self,
        client: TdClient,
        ctx: solen_plugin.Context,
        raw_url: str,
    ) -> dict[str, object] | None:
        parsed = urllib.parse.urlsplit(raw_url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme.lower() not in {"http", "https"} or host not in TELEGRAM_HOSTS:
            return None
        path = parsed.path.removesuffix("/")
        priv = re.fullmatch(r"/c/([0-9]{1,13})", path)
        if priv:
            channel_num = int(priv.group(1))
            if not _is_channel_number(channel_num):
                solen_plugin.fail("unavailable", "无效的 Telegram 频道编号")
            cid = -CHANNEL_BASE - channel_num
            target_obj: dict[str, object] = {"root": f"chat:{cid}", "path": ""}
            if ctx.account_id:
                target_obj["account"] = ctx.account_id
            return {"open": {"storage": target_obj}}
        pub = re.fullmatch(r"/(?:s/)?([A-Za-z][A-Za-z0-9_]{3,31})", path)
        if pub:
            username = pub.group(1)
            if username.lower() in RESERVED_USERNAMES:
                return None
            chat = client.call({"@type": "searchPublicChat", "username": username}, ctx=ctx)
            cid = _as_int(chat.get("id"))
            if cid == 0:
                solen_plugin.fail("unavailable", f"未找到公开频道或群组：@{username}")
            pub_target: dict[str, object] = {"root": f"chat:{cid}", "path": ""}
            if ctx.account_id:
                pub_target["account"] = ctx.account_id
            return {"open": {"storage": pub_target}}
        return None

    def handle_claims_resolve_url(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """解析 Telegram 链接：频道/群组返回 `open.storage`，单条媒体消息返回 `download`。"""
        raw_url = _as_str(req.get("url")).strip()
        if not raw_url:
            solen_plugin.fail("unsupported", "claims.resolve_url 缺少 url")
        client = self._require_ready_client(ctx)
        container = self._try_parse_storage_container_url(client, ctx, raw_url)
        if container is not None:
            return container
        resolved = self.handle_resolve(ctx, req)
        media = _as_dict(resolved.get("media"))
        formats = [_as_dict(f) for f in _as_list(media.get("formats"))]
        if not formats:
            solen_plugin.fail("unavailable", "该 Telegram 消息不包含可下载的媒体文件")
        fmt = formats[0]
        item: dict[str, object] = {
            "id": _single_line(_as_str(media.get("id")) or raw_url, 256),
            "title": _single_line(_as_str(media.get("title")) or "Telegram Media", 256),
            "url": raw_url,
        }
        size_bytes = _as_int(_as_dict(fmt.get("size")).get("bytes"))
        if size_bytes > 0:
            item["size"] = size_bytes
        raw_dur = media.get("duration")
        if isinstance(raw_dur, (int, float)) and not isinstance(raw_dur, bool) and raw_dur >= 0:
            item["duration"] = float(raw_dur)
        return {"download": [item]}


@dataclass
class _TransferState:
    file_id: int
    total_size: int | None
    current: dict[str, object]
    last_reported: int


def _build_wire_format(extracted: ExtractedMedia, canonical_url: str) -> dict[str, object]:
    fmt: dict[str, object] = {
        "id": extracted.unique_id,
        "url": canonical_url,
        "protocol": "mtproto",
        "download": "plugin",
    }
    if extracted.ext is not None:
        fmt["ext"] = extracted.ext
    if extracted.video is not None:
        fmt["video"] = extracted.video
    if extracted.audio is not None:
        fmt["audio"] = extracted.audio
    if extracted.width is not None:
        fmt["width"] = extracted.width
    if extracted.height is not None:
        fmt["height"] = extracted.height
    if extracted.size is not None:
        fmt["size"] = {"bytes": extracted.size, "exact": extracted.exact_size}
    return fmt


_MEDIA_LABELS: dict[MediaKind, dict[str, str]] = {
    "video": _i18n("视频", "影片", "Video"),
    "audio": _i18n("音频", "音訊", "Audio"),
    "document": _i18n("文件", "檔案", "File"),
    "photo": _i18n("照片", "照片", "Photo"),
    "animation": _i18n("动画", "動畫", "Animation"),
    "voice_note": _i18n("语音", "語音訊息", "Voice message"),
    "video_note": _i18n("视频消息", "影片訊息", "Video message"),
}


def _make_preview_item(entry_id: str, extracted: ExtractedMedia) -> dict[str, object]:
    size = _format_bytes(extracted.size) if extracted.size else ""
    duration = _format_duration(extracted.duration)
    detail = {
        lang: " · ".join(value for value in (label, size, duration) if value)
        for lang, label in _MEDIA_LABELS[extracted.kind].items()
    }
    return {
        "id": entry_id,
        "title": _single_line(extracted.title, MAX_LABEL_BYTES),
        "detail": detail["zh-Hans"],
        "detail_i18n": detail,
    }


def _copy_atomic(src: Path, dst: Path) -> None:
    tmp = dst.with_name(f".{dst.name}.tmp-{os.getpid()}-{threading.get_ident()}")
    try:
        with src.open("rb") as rf, tmp.open("wb") as wf:
            shutil.copyfileobj(rf, wf, length=COPY_BUF_BYTES)
            wf.flush()
            os.fsync(wf.fileno())
        tmp.replace(dst)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _downloaded_bytes(local: Mapping[str, object]) -> int:
    return max(_as_int(local.get("downloaded_size")), _as_int(local.get("downloaded_prefix_size")))


def _effective_total(file_obj: Mapping[str, object], fallback: int | None) -> int | None:
    size = _as_int(file_obj.get("size")) or _as_int(file_obj.get("expected_size"))
    if size > 0:
        return size
    return fallback


def _chat_username(obj: Mapping[str, object]) -> str | None:
    usernames = _as_dict(obj.get("usernames"))
    editable = _as_str(usernames.get("editable_username")).strip()
    if editable:
        return editable
    for item in _as_list(usernames.get("active_usernames")):
        u = _as_str(item).strip()
        if u:
            return u
    legacy = _as_str(obj.get("username")).strip()
    return legacy or None


def _keyword_problem(text: str) -> dict[str, str] | None:
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        return _i18n(
            f"关键词不能超过 {MAX_TEXT_BYTES} 字节，请缩短后重试。",
            f"關鍵字不能超過 {MAX_TEXT_BYTES} 位元組，請縮短後重試。",
            f"Shorten the keyword to {MAX_TEXT_BYTES} bytes or fewer and try again.",
        )
    if any(_is_control(ch) for ch in text):
        return _i18n(
            "关键词不能包含换行或控制字符。",
            "關鍵字不能包含換行或控制字元。",
            "Remove line breaks and control characters from the keyword.",
        )
    return None


def _filter_form_fields(flow: _BrowseFlowState) -> list[dict[str, object]]:
    fields: list[dict[str, object]] = [
        {
            "type": "enum",
            "key": "media_type",
            "on_change": "search",
            "label": "媒体类型",
            "label_i18n": _i18n("媒体类型", "媒體類型", "Media type"),
            "options": [
                {"value": "video", "label": "视频", "label_i18n": _i18n("视频", "影片", "Videos")},
                {"value": "photo", "label": "照片", "label_i18n": _i18n("照片", "照片", "Photos")},
                {"value": "animation", "label": "动画", "label_i18n": _i18n("动画", "動畫", "Animations")},
                {"value": "audio", "label": "音频", "label_i18n": _i18n("音频", "音訊", "Audio")},
                {"value": "document", "label": "文件", "label_i18n": _i18n("文件", "檔案", "Documents")},
                {"value": "all", "label": "全部媒体", "label_i18n": _i18n("全部媒体", "全部媒體", "All media")},
            ],
            "value": flow.media_type,
        },
        {
            "type": "text",
            "key": "keyword",
            "label": "关键词",
            "label_i18n": _i18n("关键词", "關鍵字", "Keyword"),
            "placeholder": "输入关键词，按回车搜索",
            "placeholder_i18n": _i18n("输入关键词，按回车搜索", "輸入關鍵字，按 Enter 搜尋", "Press Enter to search"),
            "value": flow.keyword,
        },
    ]
    return fields


def create_plugin(
    transport_factory: Callable[[], TdTransport] | None = None,
) -> tuple[solen_plugin.Plugin, TelegramService]:
    """构造绑定到指定传输工厂的协议第 3 版 `Plugin` 与 `TelegramService`。"""
    app = solen_plugin.Plugin.from_manifest(MANIFEST_PATH)
    svc = TelegramService(transport_factory)

    def _wrap(
        fn: Callable[[solen_plugin.Context, Mapping[str, object]], Mapping[str, object]],
    ) -> Callable[[solen_plugin.Context, Mapping[str, object]], Mapping[str, object]]:
        def _handler(ctx: solen_plugin.Context, req: Mapping[str, object]) -> Mapping[str, object]:
            try:
                with svc.route(ctx, req):
                    return fn(ctx, req)
            except TdCallError as err:
                raise map_td_error(err, account_id=ctx.account_id) from err

        return _handler

    app.on_hello(svc.configure_hello)
    app.on_control(svc.handle_control)
    app.on_shutdown(svc.handle_shutdown)
    app.register("login", _wrap(svc.handle_login))
    app.register("logout", _wrap(lambda ctx, _req: svc.handle_logout(ctx)))
    app.register("resolve", _wrap(svc.handle_resolve))
    app.register("download", _wrap(svc.handle_download))
    app.register("cleanup", _wrap(svc.handle_cleanup))
    app.register("claims.resolve_url", _wrap(svc.handle_claims_resolve_url))
    app.register("storage.roots", _wrap(svc.handle_storage_roots))
    app.register("storage.list", _wrap(svc.handle_storage_list))
    app.register("storage.resolve", _wrap(svc.handle_storage_resolve))
    return app, svc


plugin, service = create_plugin()
PLUGIN_VERSION = plugin.version


if __name__ == "__main__":
    plugin.run()

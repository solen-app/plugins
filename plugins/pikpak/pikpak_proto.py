"""PikPak 协议模型、客户端公开参数、链式 MD5 `captcha_sign`、分块 SHA-1 `GCID` 与 Bencode 种子转磁力。"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, cast

import solen_plugin

if TYPE_CHECKING:
    from collections.abc import Mapping

MIN_GCID_PIECE = 0x40000
MAX_GCID_PIECE = 0x200000
MAX_GCID_PIECES = 0x200
GCID_HEX_LEN = 40
BTIH_HEX_LEN = 40
BTIH_BASE32_LEN = 32
MAX_TORRENT_BYTES = 16 * 1024 * 1024
MAX_BENCODE_DEPTH = 64
MAX_MAGNET_TRACKERS = 8
MAX_MAGNET_URI_LEN = 2048
MAX_SAFE_SEGMENT_BYTES = 240
ELLIPSIS_BYTES = 3
TORRENT_META_V2 = 2
MAX_PROGRESS_PERCENT = 100
ERR_CODE_INVALID_GRANT = 4126
ERR_CODES_UNAUTHENTICATED: frozenset[int] = frozenset({16, 4121, 4122})
ERR_CODES_QUOTA: frozenset[int] = frozenset({8, 11})
ERR_CODE_RATE_LIMITED = 10
HTTP_STATUS_UNAUTHORIZED = 401
HTTP_STATUS_TOO_MANY_REQUESTS = 429
HTTP_STATUS_SERVER_ERROR = 500
_NOT_FOUND_ERROR_NAMES: frozenset[str] = frozenset({"file_not_found", "not_found", "task_not_found"})

RejectionReason = Literal[
    "access_expired",
    "login_expired",
    "captcha",
    "quota",
    "rate_limited",
    "trashed",
    "not_found",
    "other",
]
CloudPollPhaseLiteral = Literal["queued", "running", "paused", "complete", "failed", "missing"]

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_BASE32_32_RE = re.compile(r"^[A-Z2-7]{32}$")
_ED2K_FILE_RE = re.compile(r"^ed2k://\|file\|[^|]+\|[0-9]+\|[0-9A-Fa-f]{32}\|")


@dataclass(frozen=True)
class PikPakProfile:
    """PikPak 官方安卓客户端公开参数集（用于设备授权、令牌刷新与 `captcha_sign` 签名）。"""

    client_id: str
    client_cred: str
    user_agent: str
    package_name: str
    client_version: str
    salts: tuple[str, ...]

    def captcha_sign(self, device_id: str, timestamp_ms: str) -> str:
        """计算 `meta.captcha_sign`：拼接初值后依次追加每个盐做链式小写 MD5，前缀 `1.`。"""
        hashed = f"{self.client_id}{self.client_version}{self.package_name}{device_id}{timestamp_ms}"
        for salt in self.salts:
            hashed = hashlib.md5(f"{hashed}{salt}".encode(), usedforsecurity=False).hexdigest()
        return f"1.{hashed}"

    def identity_headers(self, device_id: str) -> dict[str, str]:
        """构造所有 PikPak 接口共用的客户端身份请求头。"""
        return {
            "User-Agent": self.user_agent,
            "X-Device-Id": device_id,
            "X-Client-Id": self.client_id,
        }


ANDROID_PROFILE = PikPakProfile(
    client_id="YNxT9w7GMdWvEOKa",
    client_cred="dbw2OtmVEeuUvIptb1Coyg",
    user_agent="ANDROID-com.pikcloud.pikpak/1.21.0",
    package_name="com.pikcloud.pikpak",
    client_version="1.21.0",
    salts=(
        "",
        "E32cSkYXC2bciKJGxRsE8ZgwmH/YwkvpD6/O9guSOa2irCwciH4xPHaH",
        "QtqgfMgHP2TFl",
        "zOKgHT56L7nIzFzDpUGhpWFrgP53m3G6ML",
        "S",
        "THxpsktzfFXizUv7DK1y/N7NZ1WhayViluBEvAJJ8bA1Wr6",
        "y9PXH3xGUhG/zQI8CaapRw2LhldCaFM9CRlKpZXJvj+pifu",
        "+RaaG7T8FRTI4cP019N5y9ofLyHE9ySFUr",
        "6Pf1l8UTeuzYldGtb/d",
    ),
)


def gcid_piece_size(total_size: int) -> int:
    """根据文件总字节数计算 GCID 分块大小（256 KiB 起，块数超 512 时翻倍，最大 2 MiB）。"""
    size = max(0, total_size)
    piece = MIN_GCID_PIECE
    while size > piece * MAX_GCID_PIECES and piece < MAX_GCID_PIECE:
        piece <<= 1
    return piece


class GcidHasher:
    """流式分块 SHA-1 GCID 计算器（每块 20 字节原始 SHA-1 摘要拼接后再做一次 SHA-1）。"""

    def __init__(self, total_size: int) -> None:
        """按文件总长 `total_size` 初始化分块大小与双层 SHA-1 状态。"""
        self._piece = gcid_piece_size(total_size)
        self._total = hashlib.sha1(usedforsecurity=False)
        self._block = hashlib.sha1(usedforsecurity=False)
        self._filled = 0

    def update(self, data: bytes | memoryview) -> None:
        """喂入下一段字节流。"""
        view = memoryview(data)
        offset = 0
        length = len(view)
        while offset < length:
            room = self._piece - self._filled
            take = min(room, length - offset)
            self._block.update(view[offset : offset + take])
            self._filled += take
            offset += take
            if self._filled == self._piece:
                self._close_block()

    def finish(self) -> str:
        """完成计算并返回 40 位小写十六进制 GCID（空文件为空串 SHA-1）。"""
        if self._filled > 0:
            self._close_block()
        return self._total.hexdigest()

    def _close_block(self) -> None:
        self._total.update(self._block.digest())
        self._block = hashlib.sha1(usedforsecurity=False)
        self._filled = 0


def compute_gcid(data: bytes) -> str:
    """一次性计算字节串 `data` 的 40 位小写十六进制 GCID。"""
    hasher = GcidHasher(len(data))
    hasher.update(data)
    return hasher.finish()


def checked_pikpak_id(raw_id: str, what: str = "资源编号") -> str:
    """校验拼入 URL 路径的 PikPak 资源编号，仅允许 ASCII 字母、数字、`-` 与 `_`。"""
    trimmed = raw_id.strip()
    if not trimmed or not _SAFE_ID_RE.fullmatch(trimmed):
        solen_plugin.fail("other", f"PikPak 返回的{what}格式异常：{raw_id!r}")
    return trimmed


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    if max_bytes <= ELLIPSIS_BYTES:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    cut = encoded[: max_bytes - ELLIPSIS_BYTES].decode("utf-8", errors="ignore").rstrip()
    return f"{cut}..." if cut else "..."


def sanitize_path_segment(raw_name: str, *, fallback: str) -> str:
    """净化云端文件或目录单段名称，剔除控制字符、路径分隔符与 `.`/`..` 防路径穿越。"""
    no_ctrl = "".join(
        ch for ch in solen_plugin.clean_str(raw_name) if unicodedata.category(ch) != "Cc" and ch != "\x00"
    )
    parts = [seg.strip() for seg in re.split(r"[/\\]+", no_ctrl)]
    collapsed = "_".join(seg for seg in parts if seg and seg not in {".", ".."})
    if not collapsed or collapsed in {".", ".."}:
        collapsed = fallback.strip() or "item"
    return _truncate_utf8(collapsed, MAX_SAFE_SEGMENT_BYTES)


def validate_magnet_uri(raw_uri: str) -> str:
    """校验并规范化 `magnet:` 链接，确保包含合法的 40 位 Hex 或 32 位 Base32 BTIH。"""
    trimmed = raw_uri.strip()
    if not trimmed or any(unicodedata.category(ch) == "Cc" or ch.isspace() for ch in trimmed):
        solen_plugin.fail("unsupported", "磁力链接为空或包含非法字符")
    parsed = urllib.parse.urlsplit(trimmed)
    if parsed.scheme.lower() != "magnet" or not parsed.query:
        solen_plugin.fail("unsupported", "无效的 magnet 链接格式")
    btih_found = False
    for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        if k.lower() == "xt" and v.lower().startswith("urn:btih:"):
            ih = v[9:].strip()
            if _HEX40_RE.fullmatch(ih.lower()) or _BASE32_32_RE.fullmatch(ih.upper()):
                btih_found = True
                break
    if not btih_found:
        solen_plugin.fail("unsupported", "磁力链接缺少有效的 urn:btih 哈希参数")
    return trimmed


def validate_ed2k_uri(raw_uri: str) -> str:
    """校验并规范化 `ed2k://|file|...` 链接（兼容宿主 URL 规范化后的 `ed2k:|file|` 前缀还原）。"""
    trimmed = raw_uri.strip()
    if trimmed.startswith("ed2k:|"):
        trimmed = "ed2k://|" + trimmed.removeprefix("ed2k:|")
    if not trimmed or any(unicodedata.category(ch) == "Cc" or ch.isspace() for ch in trimmed):
        solen_plugin.fail("unsupported", "eD2k 链接为空或包含非法字符")
    if not _ED2K_FILE_RE.match(trimmed):
        solen_plugin.fail("unsupported", "仅支持标准 ed2k://|file|<文件名>|<大小>|<MD4>|/ 文件链接")
    return trimmed


@dataclass
class _BencodeCursor:
    data: bytes
    pos: int = 0


def _bdecode_int(cur: _BencodeCursor) -> int:
    end = cur.data.find(b"e", cur.pos + 1)
    if end == -1:
        solen_plugin.fail("unsupported", "种子文件整数编码未闭合")
    raw_int = cur.data[cur.pos + 1 : end]
    invalid_zero = not raw_int or raw_int.startswith(b"-0") or (raw_int.startswith(b"0") and len(raw_int) > 1)
    if invalid_zero:
        solen_plugin.fail("unsupported", "种子文件包含非规范 Bencode 整数")
    try:
        val = int(raw_int.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as err:
        solen_plugin.fail("unsupported", "种子文件整数解析失败", cause=err)
    cur.pos = end + 1
    return val


def _bdecode_bytes(cur: _BencodeCursor) -> bytes:
    colon = cur.data.find(b":", cur.pos)
    if colon == -1:
        solen_plugin.fail("unsupported", "种子文件字节串长度缺少冒号")
    raw_len = cur.data[cur.pos : colon]
    if raw_len.startswith(b"0") and len(raw_len) > 1:
        solen_plugin.fail("unsupported", "种子文件字节串长度包含前导零")
    try:
        str_len = int(raw_len.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as err:
        solen_plugin.fail("unsupported", "种子文件字节串长度无效", cause=err)
    start = colon + 1
    end = start + str_len
    if str_len < 0 or end > len(cur.data):
        solen_plugin.fail("unsupported", "种子文件字节串超出文件末尾")
    cur.pos = end
    return cur.data[start:end]


def _bdecode_list(cur: _BencodeCursor, depth: int) -> list[object]:
    cur.pos += 1
    items: list[object] = []
    while cur.pos < len(cur.data) and cur.data[cur.pos : cur.pos + 1] != b"e":
        item, _ = _bdecode_any(cur, depth + 1)
        items.append(item)
    if cur.pos >= len(cur.data):
        solen_plugin.fail("unsupported", "种子文件列表编码未闭合")
    cur.pos += 1
    return items


def _bdecode_dict(cur: _BencodeCursor, depth: int) -> tuple[dict[bytes, object], dict[bytes, tuple[int, int]]]:
    cur.pos += 1
    mapping: dict[bytes, object] = {}
    spans: dict[bytes, tuple[int, int]] = {}
    while cur.pos < len(cur.data) and cur.data[cur.pos : cur.pos + 1] != b"e":
        key_obj, _ = _bdecode_any(cur, depth + 1)
        if not isinstance(key_obj, bytes):
            solen_plugin.fail("unsupported", "种子文件字典键必须为字节串")
        val_start = cur.pos
        val_obj, _ = _bdecode_any(cur, depth + 1)
        spans[key_obj] = (val_start, cur.pos)
        mapping[key_obj] = val_obj
    if cur.pos >= len(cur.data):
        solen_plugin.fail("unsupported", "种子文件字典编码未闭合")
    cur.pos += 1
    return mapping, spans


def _bdecode_any(cur: _BencodeCursor, depth: int) -> tuple[object, dict[bytes, tuple[int, int]] | None]:
    if depth > MAX_BENCODE_DEPTH:
        solen_plugin.fail("unsupported", "种子文件 Bencode 嵌套层级过深")
    if cur.pos >= len(cur.data):
        solen_plugin.fail("unsupported", "种子文件 Bencode 数据意外截断")
    tag = cur.data[cur.pos : cur.pos + 1]
    if tag == b"i":
        return _bdecode_int(cur), None
    if tag == b"l":
        return _bdecode_list(cur, depth), None
    if tag == b"d":
        return _bdecode_dict(cur, depth)
    if b"0" <= tag <= b"9":
        return _bdecode_bytes(cur), None
    return solen_plugin.fail("unsupported", "种子文件不是有效的 Bencode 格式")


def _decode_torrent_text(raw: object) -> str:
    if not isinstance(raw, bytes):
        return ""
    for enc in ("utf-8", "gb18030", "latin-1"):
        try:
            text = raw.decode(enc).strip()
        except UnicodeDecodeError:
            continue
        if text:
            return "".join(ch for ch in solen_plugin.clean_str(text) if unicodedata.category(ch) != "Cc")
    return ""


def _is_valid_tracker_url(tr: str) -> bool:
    if not tr or any(ch.isspace() for ch in tr):
        return False
    parsed = urllib.parse.urlsplit(tr)
    return parsed.scheme.lower() in {"http", "https", "udp"} and bool(parsed.netloc)


def _as_bytes_dict(raw: object) -> dict[bytes, object] | None:
    if not isinstance(raw, dict):
        return None
    typed = cast("dict[object, object]", raw)
    if not all(isinstance(k, bytes) for k in typed):
        return None
    return cast("dict[bytes, object]", typed)


def _collect_trackers(root_dict: Mapping[bytes, object]) -> list[str]:
    candidates: list[str] = [_decode_torrent_text(root_dict.get(b"announce"))]
    for tier in solen_plugin.as_list(root_dict.get(b"announce-list")):
        candidates.extend(_decode_torrent_text(entry) for entry in solen_plugin.as_list(tier))
    unique: list[str] = []
    seen: set[str] = set()
    for tr in candidates:
        if _is_valid_tracker_url(tr) and tr not in seen:
            seen.add(tr)
            unique.append(tr)
            if len(unique) >= MAX_MAGNET_TRACKERS:
                break
    return unique


def torrent_base64_to_magnet(torrent_b64: str, *, fallback_name: str = "") -> tuple[str, str]:
    """将宿主传入的 `torrent_base64` 解码并按原始 `info` 字典字节精确计算 SHA-1 `btih` 磁力链接。"""
    trimmed = torrent_b64.strip()
    if not trimmed:
        solen_plugin.fail("unsupported", "cloud.offload 缺少 torrent_base64 种子内容")
    try:
        raw_bytes = base64.b64decode(trimmed, validate=True)
    except (binascii.Error, ValueError) as err:
        solen_plugin.fail("unsupported", "种子文件 Base64 编码无效", cause=err)
    return torrent_bytes_to_magnet(raw_bytes, fallback_name=fallback_name)


def torrent_bytes_to_magnet(raw_torrent: bytes, *, fallback_name: str = "") -> tuple[str, str]:
    """解析 `.torrent` 二进制字节，返回 `(magnet_uri, display_name)`。"""
    if not raw_torrent or len(raw_torrent) > MAX_TORRENT_BYTES:
        solen_plugin.fail("unsupported", "种子文件为空或超过 16 MiB 上限")
    cur = _BencodeCursor(raw_torrent, 0)
    top_obj, top_spans = _bdecode_any(cur, 0)
    top_dict = _as_bytes_dict(top_obj)
    if top_dict is None or top_spans is None or b"info" not in top_spans:
        solen_plugin.fail("unsupported", "种子文件缺少顶层 info 字典")
    info_dict = _as_bytes_dict(top_dict.get(b"info"))
    if info_dict is None:
        solen_plugin.fail("unsupported", "种子文件 info 字段不是有效字典")
    if info_dict.get(b"meta version") == TORRENT_META_V2 and b"pieces" not in info_dict:
        solen_plugin.fail("unsupported", "PikPak 云离线暂不支持纯 BitTorrent v2 种子（缺少 v1 infohash）")
    info_start, info_end = top_spans[b"info"]
    infohash = hashlib.sha1(raw_torrent[info_start:info_end], usedforsecurity=False).hexdigest()

    title = (
        _decode_torrent_text(info_dict.get(b"name.utf-8"))
        or _decode_torrent_text(info_dict.get(b"name"))
        or fallback_name.strip()
    )
    magnet = f"magnet:?xt=urn:btih:{infohash}"
    if title:
        encoded_dn = urllib.parse.quote(title, safe="")
        if len(magnet) + 4 + len(encoded_dn) <= MAX_MAGNET_URI_LEN:
            magnet = f"{magnet}&dn={encoded_dn}"
    for tr in _collect_trackers(top_dict):
        encoded_tr = urllib.parse.quote(tr, safe="")
        if len(magnet) + 4 + len(encoded_tr) > MAX_MAGNET_URI_LEN:
            break
        magnet = f"{magnet}&tr={encoded_tr}"
    return magnet, title


@dataclass(frozen=True)
class PikPakRejectionError(Exception):
    """PikPak 接口返回的业务拒绝错误（包含 HTTP 200 但携带 `error` / `error_code` 的情况）。"""

    status: int
    name: str
    code: int
    description: str

    def _is_quota_rejection(self) -> bool:
        return (
            self.code in ERR_CODES_QUOTA
            or self.name == "file_space_not_enough"
            or self.name.startswith("task_daily_create_limit")
            or (self.name.endswith("_exceeded") and "size" in self.name)
        )

    @property
    def reason(self) -> RejectionReason:
        """按错误名优先于错误码的规则归类处理动作（避免 `error_code=9` 重号误判）。"""
        result: RejectionReason = "other"
        if self.name.startswith("captcha"):
            result = "captcha"
        elif self.code == ERR_CODE_INVALID_GRANT or self.name == "invalid_grant":
            result = "login_expired"
        elif (
            self.name == "unauthenticated"
            or self.code in ERR_CODES_UNAUTHENTICATED
            or (self.status == HTTP_STATUS_UNAUTHORIZED and not self.name)
        ):
            result = "access_expired"
        elif self.name == "file_in_recycle_bin":
            result = "trashed"
        elif self.name in _NOT_FOUND_ERROR_NAMES:
            result = "not_found"
        elif self._is_quota_rejection():
            result = "quota"
        elif self.code == ERR_CODE_RATE_LIMITED or self.status == HTTP_STATUS_TOO_MANY_REQUESTS:
            result = "rate_limited"
        return result

    @property
    def transient(self) -> bool:
        """是否为可退避重试的暂时性网关或限流拒绝。"""
        return self.status >= HTTP_STATUS_SERVER_ERROR or self.reason == "rate_limited"

    def format_message(self) -> str:
        """格式化为用户可读的单行书面错误描述。"""
        parts = [p for p in (self.name, self.description) if p]
        detail = " - ".join(parts) if parts else "未知错误"
        if self.code:
            return f"PikPak 返回 HTTP {self.status}（错误码 {self.code}）：{detail}"
        return f"PikPak 返回 HTTP {self.status}：{detail}"


@dataclass(frozen=True)
class DeviceCodeGrant:
    """`POST /v1/auth/device/code` 响应。"""

    device_code: str
    user_code: str
    expires_in: int
    interval: int


@dataclass(frozen=True)
class TokenGrant:
    """`POST /v1/auth/token` 令牌响应。"""

    access_token: str
    refresh_token: str
    expires_in: int
    user_id: str


@dataclass(frozen=True)
class PikPakJob:
    """PikPak 云端离线任务状态。"""

    job_id: str
    name: str
    phase: CloudPollPhaseLiteral
    progress: int
    message: str
    file_id: str | None
    size: int | None
    url: str


@dataclass(frozen=True)
class PikPakEntry:
    """PikPak 云盘文件或文件夹元数据。"""

    entry_id: str
    name: str
    is_folder: bool
    size: int
    gcid: str | None
    web_content_link: str | None
    complete: bool
    trashed: bool


def _as_str(val: object) -> str:
    return val if isinstance(val, str) else ""


def _as_int(val: object, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val)
    if isinstance(val, str) and val.strip():
        try:
            return int(val.strip())
        except ValueError:
            return default
    return default


def _parse_non_negative_size(raw_text: str, what: str) -> int | None:
    trimmed = raw_text.strip()
    if not trimmed:
        return None
    if not trimmed.isascii() or not trimmed.isdigit():
        solen_plugin.fail("other", f"PikPak 返回的 {what} 大小 {raw_text!r} 不是非负整数")
    return int(trimmed)


def parse_job(raw_task: Mapping[str, object]) -> PikPakJob:
    """将 PikPak `task` JSON 对象解析并校验为 [`PikPakJob`]。"""
    raw_phase = _as_str(raw_task.get("phase")).strip()
    phase_map: dict[str, CloudPollPhaseLiteral] = {
        "PHASE_TYPE_PENDING": "queued",
        "PHASE_TYPE_UNKNOW": "queued",
        "PHASE_TYPE_RUNNING": "running",
        "PHASE_TYPE_PAUSED": "paused",
        "PHASE_TYPE_ERROR": "failed",
        "PHASE_TYPE_COMPLETE": "complete",
    }
    phase = phase_map.get(raw_phase)
    if phase is None:
        solen_plugin.fail("other", f"PikPak 返回了未知的离线任务阶段：{raw_phase!r}")
    raw_prog = _as_int(raw_task.get("progress"), 0)
    if not (0 <= raw_prog <= MAX_PROGRESS_PERCENT):
        solen_plugin.fail("other", f"PikPak 返回了超出范围的离线任务进度：{raw_prog}")
    raw_file_id = _as_str(raw_task.get("file_id")).strip()
    file_id = checked_pikpak_id(raw_file_id, "离线文件编号") if raw_file_id else None
    params = solen_plugin.as_mapping(raw_task.get("params")) or {}
    return PikPakJob(
        job_id=checked_pikpak_id(_as_str(raw_task.get("id")), "离线任务编号"),
        name=_as_str(raw_task.get("name")).strip(),
        phase=phase,
        progress=raw_prog,
        message=_as_str(raw_task.get("message")).strip(),
        file_id=file_id,
        size=_parse_non_negative_size(_as_str(raw_task.get("file_size")), "离线任务"),
        url=_as_str(params.get("url")).strip(),
    )


def parse_entry(raw_file: Mapping[str, object]) -> PikPakEntry:
    """将 PikPak `file` JSON 对象解析并校验为 [`PikPakEntry`]。"""
    kind = _as_str(raw_file.get("kind")).strip()
    if kind == "drive#folder":
        is_folder = True
    elif kind == "drive#file":
        is_folder = False
    else:
        solen_plugin.fail("other", f"PikPak 返回了未知的文件条目类型：{kind!r}")
    entry_id = checked_pikpak_id(_as_str(raw_file.get("id")), "文件编号")
    name = _as_str(raw_file.get("name"))
    complete = is_folder or (_as_str(raw_file.get("phase")).strip() == "PHASE_TYPE_COMPLETE")
    trashed = bool(raw_file.get("trashed", False))

    gcid: str | None = None
    if complete and not is_folder:
        raw_hash = _as_str(raw_file.get("hash")).strip().lower()
        if len(raw_hash) != GCID_HEX_LEN or not _HEX40_RE.fullmatch(raw_hash):
            solen_plugin.fail("other", f"PikPak 文件 {name!r} 缺少有效的 40 位十六进制 GCID 摘要")
        gcid = raw_hash

    if is_folder:
        size = 0
    else:
        parsed_size = _parse_non_negative_size(_as_str(raw_file.get("size")), name or entry_id)
        if parsed_size is None:
            solen_plugin.fail("other", f"PikPak 文件 {name!r} 缺少有效字节大小")
        size = parsed_size

    raw_link = _as_str(raw_file.get("web_content_link")).strip()
    link: str | None = None
    if raw_link:
        parsed_url = urllib.parse.urlsplit(raw_link)
        if parsed_url.scheme.lower() not in {"http", "https"} or not parsed_url.hostname:
            solen_plugin.fail("other", f"PikPak 文件 {name!r} 返回的直链格式不合法")
        link = raw_link

    return PikPakEntry(
        entry_id=entry_id,
        name=name,
        is_folder=is_folder,
        size=size,
        gcid=gcid,
        web_content_link=link,
        complete=complete,
        trashed=trashed,
    )

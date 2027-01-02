"""Torznab XML 与通用 BT/磁力 RSS 2.0（Nyaa / DMHY / Mikan / AcgnX / ezRSS）纯标准库安全解析器。

采用 `xml.parsers.expat` 显式拒绝 `<!DOCTYPE` / `<!ENTITY` 与超深嵌套，防范 XXE 与实体膨胀攻击；
支持 40 位十六进制与 32 位 RFC 4648 Base32 BTIH 自动规范化为 40 位小写十六进制 `infohash`，并过滤全 0 占位值。
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import email.utils
import math
import re
import urllib.parse
from dataclasses import dataclass, field
from xml.parsers import expat

import solen_plugin
from torznab_http import clean_single_line_utf8, safe_urlsplit

MAX_XML_BYTES = 8 * 1024 * 1024
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 50000
MAX_INT64 = (1 << 63) - 1
MAX_INT64_DIGITS = 19
HEX_INFOHASH_LEN = 40
BASE32_INFOHASH_LEN = 32
BTIH_RAW_BYTES = 20
ZERO_HEX_INFOHASH = "0" * HEX_INFOHASH_LEN
MIN_REAL_ENCLOSURE_BYTES = 2
TORZNAB_AUTH_ERROR_CODES: frozenset[int] = frozenset({100, 101, 102})
TORZNAB_RATE_LIMIT_CODE = 429

_FORBIDDEN_XML_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b", re.IGNORECASE)
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_BASE32_32_RE = re.compile(r"^[A-Za-z2-7]{32}$")
_BTIH_PREFIX = "urn:btih:"
_INLINE_MAGNET_RE = re.compile(r"magnet:\?[^\s\"'<>]+", re.IGNORECASE)
_URL_PATH_HEX40_RE = re.compile(r"(?:^|/|-|\b)([0-9a-fA-F]{40})(?:\.torrent|\.html|$)", re.IGNORECASE)
_HUMAN_SIZE_RE = re.compile(r"^\s*([0-9]+(?:,[0-9]{3})*(?:\.[0-9]+)?)\s*([a-zA-Z]{0,3})\s*$")
_DESC_SIZE_TOKEN_RE = re.compile(
    r"(?:^\s*|\|\s*|\[|\()\s*([0-9]+(?:\.[0-9]+)?\s*(?:[KMGT]i?B))\s*(?:\s*\||\]|\)|\s*$)",
    re.IGNORECASE,
)

_SIZE_UNIT_MULTIPLIERS: dict[str, int] = {
    "": 1,
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1024**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1024**3,
    "gib": 1024**3,
    "t": 1024**4,
    "tb": 1024**4,
    "tib": 1024**4,
    "p": 1024**5,
    "pb": 1024**5,
    "pib": 1024**5,
}


@dataclass(frozen=True)
class CapsInfo:
    """Torznab `?t=caps` 响应解析结果。"""

    server_title: str
    default_limit: int
    max_limit: int


@dataclass(frozen=True)
class RssProbeInfo:
    """RSS 或 Atom 订阅源探活解析结果。"""

    channel_title: str
    item_count: int


@dataclass(frozen=True)
class TorznabItem:
    """单条已规范化的磁力/种子搜索结果。"""

    name: str
    infohash: str
    size: int
    seeders: int
    leechers: int
    files_count: int | None = None
    published_at: str | None = None


@dataclass(frozen=True)
class TorznabSearchFeed:
    """单页 Torznab 或通用 BT RSS 搜索响应。"""

    items: tuple[TorznabItem, ...]
    raw_item_count: int
    offset: int | None = None
    total: int | None = None


@dataclass(frozen=True)
class TorznabApiError:
    """Torznab `<error code="..." description="..."/>` 协议错误。"""

    code: int | None
    description: str


@dataclass
class _XmlNode:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    text_parts: list[str] = field(default_factory=list)
    children: list[_XmlNode] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "".join(self.text_parts)


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    if ":" in tag:
        return tag.rsplit(":", 1)[1].lower()
    return tag.lower()


def reject_unsafe_xml(raw_xml: bytes) -> None:
    """在交给 Expat 前拒绝超大体积与含 `<!DOCTYPE` / `<!ENTITY` 的 XML 载荷。"""
    if len(raw_xml) > MAX_XML_BYTES:
        solen_plugin.fail("other", f"XML 响应超出体积上限（{MAX_XML_BYTES} 字节）")
    if _FORBIDDEN_XML_RE.search(raw_xml):
        solen_plugin.fail("other", "拒绝解析包含 DOCTYPE 或实体声明的不安全 XML 响应")


class _SafeTreeBuilder:
    def __init__(self) -> None:
        self.stack: list[_XmlNode] = []
        self.root: list[_XmlNode] = []
        self.element_count = 0

    def forbid_dtd(self, *_args: object) -> None:
        solen_plugin.fail("other", "拒绝解析包含 DOCTYPE 或实体声明的不安全 XML 响应")

    def start(self, name: str, attrs: dict[str, str]) -> None:
        self.element_count += 1
        if self.element_count > MAX_XML_ELEMENTS:
            solen_plugin.fail("other", f"XML 节点数超出安全上限（{MAX_XML_ELEMENTS}）")
        if len(self.stack) >= MAX_XML_DEPTH:
            solen_plugin.fail("other", f"XML 嵌套深度超出安全上限（{MAX_XML_DEPTH}）")
        node = _XmlNode(tag=_local_name(name), attrs={_local_name(k): v for k, v in attrs.items()})
        if self.stack:
            self.stack[-1].children.append(node)
        else:
            self.root.append(node)
        self.stack.append(node)

    def end(self, _name: str) -> None:
        if self.stack:
            self.stack.pop()

    def data(self, chunk: str) -> None:
        if self.stack:
            self.stack[-1].text_parts.append(chunk)


def _parse_xml_tree(raw_xml: bytes) -> _XmlNode:
    reject_unsafe_xml(raw_xml)
    builder = _SafeTreeBuilder()
    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartDoctypeDeclHandler = builder.forbid_dtd
    parser.EntityDeclHandler = builder.forbid_dtd
    parser.UnparsedEntityDeclHandler = builder.forbid_dtd
    parser.NotationDeclHandler = builder.forbid_dtd
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.data
    is_final = True
    try:
        parser.Parse(raw_xml, is_final)
    except expat.ExpatError as err:
        solen_plugin.fail("other", f"搜索源返回了无法解析的 XML：{err}", cause=err)
    if not builder.root:
        solen_plugin.fail("other", "搜索源返回了空的 XML 响应")
    return builder.root[0]


def _parse_non_negative_int(raw: str | None) -> int | None:
    if not raw:
        return None
    trimmed = raw.strip()
    if not trimmed.isascii() or not trimmed.isdigit():
        return None
    normalized = trimmed.lstrip("0") or "0"
    if len(normalized) > MAX_INT64_DIGITS:
        return None
    val = int(normalized)
    return val if 0 <= val <= MAX_INT64 else None


def _parse_human_size_str(raw: str) -> int:
    direct = _parse_non_negative_int(raw)
    if direct is not None:
        return direct
    matched = _HUMAN_SIZE_RE.fullmatch(raw)
    if matched is None:
        return 0
    multiplier = _SIZE_UNIT_MULTIPLIERS.get(matched.group(2).lower())
    if multiplier is None:
        return 0
    try:
        num = float(matched.group(1).replace(",", ""))
    except (OverflowError, ValueError):
        return 0
    scaled_f = (num * multiplier) if (math.isfinite(num) and num > 0) else 0.0
    if not math.isfinite(scaled_f) or scaled_f <= 0:
        return 0
    scaled = int(scaled_f)
    return scaled if 0 <= scaled <= MAX_INT64 else 0


def parse_human_size(raw: object) -> int:
    """将字节整数或人类可读体积字符串（如 `'1.4 GiB'`、`'772.1MB'`、`'10.4 GB'`）解析为非负字节整数。"""
    if isinstance(raw, bool) or raw is None:
        return 0
    if isinstance(raw, int):
        return raw if 0 <= raw <= MAX_INT64 else 0
    if isinstance(raw, float):
        val = int(raw) if math.isfinite(raw) and raw > 0 else 0
        return val if val <= MAX_INT64 else 0
    if isinstance(raw, str):
        return _parse_human_size_str(raw)
    return 0


def _coerce_positive_timestamp(raw: object) -> float | None:
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, (int, float)):
        try:
            ts = float(raw)
        except (OverflowError, ValueError):
            return None
    elif isinstance(raw, str) and raw.strip():
        try:
            ts = float(raw.strip())
        except (OverflowError, ValueError):
            return None
    else:
        return None
    return ts if math.isfinite(ts) and ts > 0 else None


def parse_unix_timestamp_iso(raw: object) -> str | None:
    """将正数 Unix 秒级时间戳（整数、浮点数或数字字符串）转换为 UTC ISO 8601（`Z` 结尾）。"""
    ts = _coerce_positive_timestamp(raw)
    if ts is None:
        return None
    try:
        return dt.datetime.fromtimestamp(ts, tz=dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def normalize_infohash(raw: str) -> str | None:
    """将 40 位十六进制或 32 位 RFC 4648 Base32 BTIH 规范化为 40 位小写十六进制（过滤全 0 无效占位值）。"""
    cleaned = raw.strip()
    if cleaned.lower().startswith(_BTIH_PREFIX):
        cleaned = cleaned[len(_BTIH_PREFIX) :].strip()
    hex_out: str | None = None
    if len(cleaned) == HEX_INFOHASH_LEN and _HEX40_RE.fullmatch(cleaned):
        hex_out = cleaned.lower()
    elif len(cleaned) == BASE32_INFOHASH_LEN and _BASE32_32_RE.fullmatch(cleaned):
        try:
            raw_bytes = base64.b32decode(cleaned.upper().encode("ascii"), casefold=False)
        except (binascii.Error, ValueError):
            return None
        if len(raw_bytes) == BTIH_RAW_BYTES:
            hex_out = raw_bytes.hex()
    if hex_out is None or hex_out == ZERO_HEX_INFOHASH:
        return None
    return hex_out


def extract_infohash_from_magnet(raw_url: str) -> str | None:
    """从 `magnet:?xt=urn:btih:...` 链接中提取并规范化 40 位小写十六进制 `infohash`。"""
    trimmed = raw_url.strip()
    if not trimmed.lower().startswith("magnet:?"):
        return None
    parsed = safe_urlsplit(trimmed)
    if parsed is None:
        return None
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
    for xt in params.get("xt", ()):
        if xt.strip().lower().startswith(_BTIH_PREFIX):
            normalized = normalize_infohash(xt)
            if normalized is not None:
                return normalized
    return None


def extract_infohash_from_url_path(raw_url: str) -> str | None:
    """从包含 40 位十六进制种子的下载或详情 URL（如 Mikan `.torrent` / `/Episode/<hash>`）提取 `infohash`。"""
    parsed = safe_urlsplit(raw_url.strip())
    if parsed is None or not parsed.path:
        return None
    matched = _URL_PATH_HEX40_RE.search(parsed.path)
    if matched is None:
        return None
    return normalize_infohash(matched.group(1))


def parse_pub_date_iso(raw: str) -> str | None:
    """将 RSS 2.0 RFC 2822 或 ISO 8601 发布时间统一转换为 UTC ISO 8601（`Z` 结尾）。"""
    trimmed = raw.strip()
    if not trimmed:
        return None
    parsed_dt: dt.datetime | None = None
    try:
        parsed_dt = email.utils.parsedate_to_datetime(trimmed)
    except (TypeError, ValueError, IndexError, OverflowError):
        parsed_dt = None
    if parsed_dt is None:
        iso_candidate = trimmed[:-1] + "+00:00" if trimmed.endswith(("Z", "z")) else trimmed
        try:
            parsed_dt = dt.datetime.fromisoformat(iso_candidate)
        except (ValueError, OverflowError):
            return None
    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=dt.UTC)
    try:
        return parsed_dt.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, ValueError):
        return None


def _detect_error_node(root: _XmlNode) -> TorznabApiError | None:
    if root.tag != "error":
        return None
    code = _parse_non_negative_int(root.attrs.get("code"))
    desc = (root.attrs.get("description") or root.text or "").strip()
    return TorznabApiError(code=code, description=desc)


def _raise_for_xml_error_node(err: TorznabApiError) -> None:
    safe_desc = clean_single_line_utf8(err.description, 200)
    if err.code in TORZNAB_AUTH_ERROR_CODES:
        suffix = f"：{safe_desc}" if safe_desc else ""
        solen_plugin.fail("blocked", f"Torznab API Key 无效或未授权（code={err.code}）{suffix}")
    if err.code == TORZNAB_RATE_LIMIT_CODE:
        solen_plugin.fail("rate_limited", "Torznab 实例请求过于频繁，请稍后重试")
    solen_plugin.fail("network", f"Torznab 实例返回错误（code={err.code}）：{safe_desc or '查询失败'}")


def parse_caps_xml(raw_xml: bytes) -> CapsInfo:
    """解析 Torznab `?t=caps` 响应，校验 `<caps>` 结构并提取站点标题与分页限制。"""
    root = _parse_xml_tree(raw_xml)
    err = _detect_error_node(root)
    if err is not None:
        _raise_for_xml_error_node(err)
    if root.tag != "caps":
        solen_plugin.fail("other", f"不是有效的 Torznab <caps> 响应（收到 <{root.tag}>）")
    server_title = ""
    default_limit = 50
    max_limit = 100
    for child in root.children:
        if child.tag == "server":
            server_title = (child.attrs.get("title") or "").strip()
        elif child.tag == "limits":
            parsed_def = _parse_non_negative_int(child.attrs.get("default"))
            parsed_max = _parse_non_negative_int(child.attrs.get("max"))
            if parsed_def and parsed_def > 0:
                default_limit = parsed_def
            if parsed_max and parsed_max > 0:
                max_limit = parsed_max
    return CapsInfo(server_title=server_title, default_limit=default_limit, max_limit=max_limit)


def parse_rss_or_caps_probe(raw_xml: bytes) -> str:
    """解析探活 XML 响应：识别 `<error>`（精准报 API Key 错误）、`<caps>` 或通用 `<rss>`/`<feed>` 并返回站点标题。"""
    root = _parse_xml_tree(raw_xml)
    err = _detect_error_node(root)
    if err is not None:
        _raise_for_xml_error_node(err)
    if root.tag == "caps":
        for child in root.children:
            if child.tag == "server":
                return (child.attrs.get("title") or "").strip()
        return ""
    if root.tag == "rss":
        channel = next((c for c in root.children if c.tag == "channel"), None)
        if channel is None:
            solen_plugin.fail("other", "RSS 响应缺少 <channel> 节点")
        return _first_child_text(channel, "title")
    if root.tag == "feed":
        return _first_child_text(root, "title")
    return solen_plugin.fail("other", f"不是有效的 Torznab <caps> 或 RSS 响应（收到 <{root.tag}>）")


def _extract_item_attrs(item_node: _XmlNode) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for child in item_node.children:
        if child.tag == "attr":
            key = (child.attrs.get("name") or "").strip().lower()
            val = (child.attrs.get("value") or "").strip()
            if key and val and key not in attrs:
                attrs[key] = val
    return attrs


def _first_child_text(node: _XmlNode, tag: str) -> str:
    for child in node.children:
        if child.tag == tag:
            return child.text.strip()
    return ""


def _first_child_node(node: _XmlNode, tag: str) -> _XmlNode | None:
    for child in node.children:
        if child.tag == tag:
            return child
    return None


def _extract_direct_tag_infohash(item_node: _XmlNode, torrent_sub: _XmlNode | None) -> str | None:
    for tag in ("infohash", "info_hash", "hash"):
        if found := normalize_infohash(_first_child_text(item_node, tag)):
            return found
    if torrent_sub is not None:
        for tag in ("infohash", "info_hash", "hash"):
            if found := normalize_infohash(_first_child_text(torrent_sub, tag)):
                return found
    return None


def _collect_item_url_candidates(
    item_node: _XmlNode,
    t_attrs: dict[str, str],
    torrent_sub: _XmlNode | None,
) -> list[str]:
    candidates: list[str] = []
    if "magneturl" in t_attrs:
        candidates.append(t_attrs["magneturl"])
    candidates.extend(c.attrs["url"] for c in item_node.children if c.tag == "enclosure" and c.attrs.get("url"))
    candidates.extend(
        txt for tag in ("magneturi", "magnet", "link", "guid") if (txt := _first_child_text(item_node, tag))
    )
    if torrent_sub is not None:
        candidates.extend(txt for tag in ("magneturi", "link") if (txt := _first_child_text(torrent_sub, tag)))
    return candidates


def _extract_item_infohash(item_node: _XmlNode, t_attrs: dict[str, str], torrent_sub: _XmlNode | None) -> str | None:
    direct = normalize_infohash(t_attrs.get("infohash", "")) or _extract_direct_tag_infohash(item_node, torrent_sub)
    if direct is not None:
        return direct

    url_candidates = _collect_item_url_candidates(item_node, t_attrs, torrent_sub)
    for cand in url_candidates:
        if found := extract_infohash_from_magnet(cand):
            return found

    desc = _first_child_text(item_node, "description")
    for match in _INLINE_MAGNET_RE.finditer(desc):
        if found := extract_infohash_from_magnet(match.group(0)):
            return found

    for cand in url_candidates:
        if found := extract_infohash_from_url_path(cand):
            return found
    return None


def _extract_item_size(item_node: _XmlNode, t_attrs: dict[str, str], torrent_sub: _XmlNode | None) -> int:
    for raw_candidate in (
        t_attrs.get("size"),
        _first_child_text(item_node, "size"),
        _first_child_text(item_node, "contentlength"),
        _first_child_text(torrent_sub, "contentlength") if torrent_sub is not None else "",
    ):
        parsed = parse_human_size(raw_candidate)
        if parsed > 0:
            return parsed

    for child in item_node.children:
        if child.tag == "enclosure":
            enc_len = _parse_non_negative_int(child.attrs.get("length"))
            if enc_len is not None and enc_len >= MIN_REAL_ENCLOSURE_BYTES:
                return enc_len
        elif child.tag == "content":
            media_len = _parse_non_negative_int(child.attrs.get("filesize"))
            if media_len is not None and media_len >= MIN_REAL_ENCLOSURE_BYTES:
                return media_len

    desc = _first_child_text(item_node, "description")
    for match in _DESC_SIZE_TOKEN_RE.finditer(desc):
        parsed = parse_human_size(match.group(1))
        if parsed > 0:
            return parsed
    return 0


def _first_valid_int(*candidates: str | None) -> int | None:
    for cand in candidates:
        parsed = _parse_non_negative_int(cand)
        if parsed is not None:
            return parsed
    return None


def _extract_seeders_and_leechers(
    item_node: _XmlNode,
    t_attrs: dict[str, str],
    torrent_sub: _XmlNode | None,
) -> tuple[int, int]:
    seeders = (
        _first_valid_int(
            t_attrs.get("seeders"),
            _first_child_text(item_node, "seeders"),
            _first_child_text(item_node, "seeds"),
            _first_child_text(torrent_sub, "seeds") if torrent_sub is not None else None,
            _first_child_text(torrent_sub, "seeders") if torrent_sub is not None else None,
        )
        or 0
    )
    leechers_raw = _first_valid_int(
        t_attrs.get("leechers"),
        _first_child_text(item_node, "leechers"),
        _first_child_text(item_node, "leeches"),
        _first_child_text(torrent_sub, "leechers") if torrent_sub is not None else None,
    )
    if leechers_raw is not None:
        return seeders, leechers_raw
    peers = _first_valid_int(
        t_attrs.get("peers"),
        _first_child_text(item_node, "peers"),
        _first_child_text(torrent_sub, "peers") if torrent_sub is not None else None,
    )
    leechers = max(0, peers - seeders) if peers is not None else 0
    return seeders, leechers


def _extract_item_pubdate(item_node: _XmlNode, torrent_sub: _XmlNode | None) -> str | None:
    for raw in (
        _first_child_text(item_node, "pubdate"),
        _first_child_text(torrent_sub, "pubdate") if torrent_sub is not None else "",
        _first_child_text(item_node, "published"),
        _first_child_text(item_node, "updated"),
        _first_child_text(item_node, "date"),
    ):
        if raw and (iso := parse_pub_date_iso(raw)) is not None:
            return iso
    return None


def _parse_single_item(item_node: _XmlNode) -> TorznabItem | None:
    title = clean_single_line_utf8(_first_child_text(item_node, "title"), 512)
    if not title:
        return None
    t_attrs = _extract_item_attrs(item_node)
    torrent_sub = _first_child_node(item_node, "torrent")
    infohash = _extract_item_infohash(item_node, t_attrs, torrent_sub)
    if infohash is None:
        return None
    seeders, leechers = _extract_seeders_and_leechers(item_node, t_attrs, torrent_sub)
    return TorznabItem(
        name=title,
        infohash=infohash,
        size=_extract_item_size(item_node, t_attrs, torrent_sub),
        seeders=seeders,
        leechers=leechers,
        files_count=_parse_non_negative_int(t_attrs.get("files")),
        published_at=_extract_item_pubdate(item_node, torrent_sub),
    )


def parse_search_feed(raw_xml: bytes) -> TorznabSearchFeed:
    """解析 Torznab 或通用 BT RSS 2.0 搜索响应，提取全部含有效 `infohash` 的条目与分页元数据。"""
    root = _parse_xml_tree(raw_xml)
    err = _detect_error_node(root)
    if err is not None:
        _raise_for_xml_error_node(err)

    channel = next((c for c in root.children if c.tag == "channel"), None) if root.tag == "rss" else None
    if channel is None:
        solen_plugin.fail("other", f"搜索响应缺少 RSS <channel>（根节点 <{root.tag}>）")

    offset: int | None = None
    total: int | None = None
    parsed_items: list[TorznabItem] = []
    raw_item_count = 0

    for child in channel.children:
        if child.tag == "response":
            offset = _parse_non_negative_int(child.attrs.get("offset"))
            total = _parse_non_negative_int(child.attrs.get("total"))
        elif child.tag == "item":
            raw_item_count += 1
            item = _parse_single_item(child)
            if item is not None:
                parsed_items.append(item)

    return TorznabSearchFeed(
        items=tuple(parsed_items),
        raw_item_count=raw_item_count,
        offset=offset,
        total=total,
    )

"""Torznab XML（`<caps>` 与 RSS 2.0 + `xmlns:torznab`）纯标准库安全解析器。

采用 `xml.parsers.expat` 显式拒绝 `<!DOCTYPE` / `<!ENTITY` 与超深嵌套，防范 XXE 与实体膨胀攻击；
支持 40 位十六进制与 32 位 RFC 4648 Base32 BTIH 自动规范化为 40 位小写十六进制 `infohash`。
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import email.utils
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
HEX_INFOHASH_LEN = 40
BASE32_INFOHASH_LEN = 32
BTIH_RAW_BYTES = 20
TORZNAB_AUTH_ERROR_CODES: frozenset[int] = frozenset({100, 101, 102})
TORZNAB_RATE_LIMIT_CODE = 429

_FORBIDDEN_XML_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b", re.IGNORECASE)
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_BASE32_32_RE = re.compile(r"^[A-Za-z2-7]{32}$")
_BTIH_PREFIX = "urn:btih:"


@dataclass(frozen=True)
class CapsInfo:
    """Torznab `?t=caps` 响应解析结果。"""

    server_title: str
    default_limit: int
    max_limit: int


@dataclass(frozen=True)
class TorznabItem:
    """单条已规范化的 Torznab 种子搜索结果。"""

    name: str
    infohash: str
    size: int
    seeders: int
    leechers: int
    files_count: int | None = None
    published_at: str | None = None


@dataclass(frozen=True)
class TorznabSearchFeed:
    """单页 Torznab 搜索响应。"""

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
        solen_plugin.fail("other", f"Torznab XML 响应超出体积上限（{MAX_XML_BYTES} 字节）")
    if _FORBIDDEN_XML_RE.search(raw_xml):
        solen_plugin.fail("other", "拒绝解析包含 DOCTYPE 或实体声明的不安全 Torznab XML 响应")


class _SafeTreeBuilder:
    def __init__(self) -> None:
        self.stack: list[_XmlNode] = []
        self.root: list[_XmlNode] = []
        self.element_count = 0

    def forbid_dtd(self, *_args: object) -> None:
        solen_plugin.fail("other", "拒绝解析包含 DOCTYPE 或实体声明的不安全 Torznab XML 响应")

    def start(self, name: str, attrs: dict[str, str]) -> None:
        self.element_count += 1
        if self.element_count > MAX_XML_ELEMENTS:
            solen_plugin.fail("other", f"Torznab XML 节点数超出安全上限（{MAX_XML_ELEMENTS}）")
        if len(self.stack) >= MAX_XML_DEPTH:
            solen_plugin.fail("other", f"Torznab XML 嵌套深度超出安全上限（{MAX_XML_DEPTH}）")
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
        solen_plugin.fail("other", f"Torznab 返回了无法解析的 XML：{err}", cause=err)
    if not builder.root:
        solen_plugin.fail("other", "Torznab 返回了空的 XML 响应")
    return builder.root[0]


def _parse_non_negative_int(raw: str | None) -> int | None:
    if not raw:
        return None
    trimmed = raw.strip()
    if not trimmed.isascii() or not trimmed.isdigit():
        return None
    val = int(trimmed)
    return val if 0 <= val <= MAX_INT64 else None


def normalize_infohash(raw: str) -> str | None:
    """将 40 位十六进制或 32 位 RFC 4648 Base32 BTIH 规范化为 40 位小写十六进制。"""
    cleaned = raw.strip()
    if cleaned.lower().startswith(_BTIH_PREFIX):
        cleaned = cleaned[len(_BTIH_PREFIX) :].strip()
    if len(cleaned) == HEX_INFOHASH_LEN and _HEX40_RE.fullmatch(cleaned):
        return cleaned.lower()
    if len(cleaned) == BASE32_INFOHASH_LEN and _BASE32_32_RE.fullmatch(cleaned):
        try:
            raw_bytes = base64.b32decode(cleaned.upper().encode("ascii"), casefold=False)
        except (binascii.Error, ValueError):
            return None
        if len(raw_bytes) == BTIH_RAW_BYTES:
            return raw_bytes.hex()
    return None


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


def parse_caps_xml(raw_xml: bytes) -> CapsInfo:
    """解析 Torznab `?t=caps` 响应，校验 `<caps>` 结构并提取站点标题与分页限制。"""
    root = _parse_xml_tree(raw_xml)
    err = _detect_error_node(root)
    if err is not None:
        solen_plugin.fail("blocked", f"Torznab 实例返回错误（code={err.code}）：{err.description or '鉴权或配置失败'}")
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


def _extract_item_infohash(item_node: _XmlNode, t_attrs: dict[str, str]) -> str | None:
    direct = normalize_infohash(t_attrs.get("infohash", ""))
    if direct is not None:
        return direct
    candidates: list[str] = []
    if "magneturl" in t_attrs:
        candidates.append(t_attrs["magneturl"])
    candidates.extend(c.attrs["url"] for c in item_node.children if c.tag == "enclosure" and c.attrs.get("url"))
    candidates.extend(txt for tag in ("link", "guid") if (txt := _first_child_text(item_node, tag)))
    for cand in candidates:
        found = extract_infohash_from_magnet(cand)
        if found is not None:
            return found
    return None


def _extract_item_size(item_node: _XmlNode, t_attrs: dict[str, str]) -> int:
    size = _parse_non_negative_int(t_attrs.get("size")) or _parse_non_negative_int(_first_child_text(item_node, "size"))
    if size is not None:
        return size
    for child in item_node.children:
        if child.tag == "enclosure":
            enc_len = _parse_non_negative_int(child.attrs.get("length"))
            if enc_len is not None:
                return enc_len
    return 0


def _parse_single_item(item_node: _XmlNode) -> TorznabItem | None:
    title = clean_single_line_utf8(_first_child_text(item_node, "title"), 512)
    if not title:
        return None
    t_attrs = _extract_item_attrs(item_node)
    infohash = _extract_item_infohash(item_node, t_attrs)
    if infohash is None:
        return None
    seeders = _parse_non_negative_int(t_attrs.get("seeders")) or 0
    leechers_raw = _parse_non_negative_int(t_attrs.get("leechers"))
    if leechers_raw is not None:
        leechers = leechers_raw
    else:
        peers = _parse_non_negative_int(t_attrs.get("peers"))
        leechers = max(0, peers - seeders) if peers is not None else 0
    return TorznabItem(
        name=title,
        infohash=infohash,
        size=_extract_item_size(item_node, t_attrs),
        seeders=seeders,
        leechers=leechers,
        files_count=_parse_non_negative_int(t_attrs.get("files")),
        published_at=parse_pub_date_iso(_first_child_text(item_node, "pubdate")),
    )


def parse_search_feed(raw_xml: bytes) -> TorznabSearchFeed:
    """解析 Torznab 搜索 RSS 2.0 XML，提取全部合法条目与可选分页元数据。"""
    root = _parse_xml_tree(raw_xml)
    err = _detect_error_node(root)
    if err is not None:
        if err.code in TORZNAB_AUTH_ERROR_CODES:
            solen_plugin.fail("blocked", f"Torznab API Key 无效或未授权（code={err.code}）")
        if err.code == TORZNAB_RATE_LIMIT_CODE:
            solen_plugin.fail("rate_limited", "Torznab 实例请求过于频繁，请稍后重试")
        safe_desc = clean_single_line_utf8(err.description, 200) or "查询失败"
        solen_plugin.fail("network", f"Torznab 实例返回错误（code={err.code}）：{safe_desc}")

    channel = next((c for c in root.children if c.tag == "channel"), None) if root.tag == "rss" else None
    if channel is None:
        solen_plugin.fail("other", f"Torznab 搜索响应缺少 RSS <channel>（根节点 <{root.tag}>）")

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

"""公开合规媒体合集解析器：Podcast RSS 2.0 / Atom（防 XXE Expat）、JSON Feed 1.1 与 Wikimedia Commons。"""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from xml.parsers import expat

import solen_plugin
from gallery_http import ensure_public_hostname, has_control_char

if TYPE_CHECKING:
    from collections.abc import Mapping

MAX_XML_BYTES = 16 * 1024 * 1024
MAX_INT64 = (1 << 63) - 1
MAX_EXT_LEN = 16
_FORBIDDEN_XML_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b", re.IGNORECASE)

IMAGE_EXTS: frozenset[str] = frozenset({"jpg", "jpeg", "png", "webp", "gif", "bmp", "tiff", "avif", "svg"})
AUDIO_EXTS: frozenset[str] = frozenset({"mp3", "m4a", "aac", "ogg", "opus", "flac", "wav"})
VIDEO_EXTS: frozenset[str] = frozenset({"mp4", "webm", "ogv", "mov", "mkv"})
DOC_EXTS: frozenset[str] = frozenset({"pdf", "epub", "djvu", "txt", "md"})


@dataclass(frozen=True)
class MediaItem:
    """合集中的单个可下载媒体条目（以规范化直链 URL 哈希作为跨筛选稳定 ID）。"""

    item_id: str
    title: str
    media_url: str
    collection_title: str
    kind: str
    ext: str | None
    size: int | None
    mime_type: str
    published: str = ""
    index: int = 0


@dataclass(frozen=True)
class CollectionPage:
    """解析合集后得到的标题、条目列表与可选下一页游标。"""

    title: str
    items: tuple[MediaItem, ...]
    next_cursor: str | None = None


@dataclass
class _XmlNode:
    tag: str
    attrs: dict[str, str]
    text_parts: list[str] = field(default_factory=list)
    children: list[_XmlNode] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "".join(self.text_parts).strip()


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    if ":" in tag:
        return tag.rsplit(":", 1)[1].lower()
    return tag.lower()


def stable_item_id(media_url: str) -> str:
    """基于规范化媒体直链生成跨筛选、跨分页稳定的 16 字符短 ID。"""
    return "m" + hashlib.sha256(media_url.strip().encode("utf-8")).hexdigest()[:15]


def _parse_int_size(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= MAX_INT64 else None
    if isinstance(value, str):
        trimmed = value.strip()
        if trimmed.isascii() and trimmed.isdigit():
            val = int(trimmed)
            return val if 0 <= val <= MAX_INT64 else None
    return None


def _guess_ext_and_kind(url: str, mime_type: str) -> tuple[str | None, str]:
    path = urllib.parse.unquote(urllib.parse.urlsplit(url).path or "")
    ext: str | None = None
    if "." in path.rsplit("/", 1)[-1]:
        raw = path.rsplit(".", 1)[-1].strip().lower()
        if raw.isascii() and raw.isalnum() and len(raw) <= MAX_EXT_LEN:
            ext = raw
    mime = mime_type.lower().split(";")[0].strip()
    if not ext and mime:
        mime_map = {
            "audio/mpeg": "mp3",
            "audio/mp4": "m4a",
            "audio/ogg": "ogg",
            "audio/opus": "opus",
            "audio/flac": "flac",
            "image/jpeg": "jpg",
            "image/png": "png",
            "image/webp": "webp",
            "image/gif": "gif",
            "image/svg+xml": "svg",
            "video/mp4": "mp4",
            "video/webm": "webm",
            "application/pdf": "pdf",
        }
        ext = mime_map.get(mime)
    if mime.startswith("image/") or ext in IMAGE_EXTS:
        return ext, "image"
    if mime.startswith("audio/") or ext in AUDIO_EXTS:
        return ext, "audio"
    if mime.startswith("video/") or ext in VIDEO_EXTS:
        return ext, "video"
    if mime == "application/pdf" or ext in DOC_EXTS:
        return ext, "document"
    return ext, "other"


def _validate_media_url(url: str, *, allow_loopback_http: bool = False) -> str | None:
    trimmed = url.strip()
    if not trimmed or has_control_char(trimmed):
        return None
    parsed = urllib.parse.urlsplit(trimmed)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host or parsed.username or parsed.password:
        return None
    try:
        norm_host = ensure_public_hostname(host, allow_loopback=allow_loopback_http)
    except solen_plugin.PluginError:
        return None
    if scheme == "http" and not (allow_loopback_http and norm_host in {"127.0.0.1", "localhost", "::1"}):
        return None
    return trimmed


def _forbid_xml_dtd(*_args: object) -> None:
    solen_plugin.fail("other", "拒绝解析包含 DOCTYPE 或实体声明的不安全 XML 订阅源")


def _parse_safe_xml(raw_xml: bytes) -> _XmlNode:
    if len(raw_xml) > MAX_XML_BYTES:
        solen_plugin.fail("other", f"XML 订阅源体积超出上限（{MAX_XML_BYTES} 字节）")
    if _FORBIDDEN_XML_RE.search(raw_xml):
        _forbid_xml_dtd()

    stack: list[_XmlNode] = []
    root: list[_XmlNode] = []

    def _start(name: str, attrs: dict[str, str]) -> None:
        node = _XmlNode(tag=_local_name(name), attrs={_local_name(k): v for k, v in attrs.items()})
        (stack[-1].children if stack else root).append(node)
        stack.append(node)

    def _end(_name: str) -> None:
        if stack:
            stack.pop()

    def _data(chunk: str) -> None:
        if stack:
            stack[-1].text_parts.append(chunk)

    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartDoctypeDeclHandler = _forbid_xml_dtd
    parser.EntityDeclHandler = _forbid_xml_dtd
    parser.UnparsedEntityDeclHandler = _forbid_xml_dtd
    parser.NotationDeclHandler = _forbid_xml_dtd
    parser.StartElementHandler = _start
    parser.EndElementHandler = _end
    parser.CharacterDataHandler = _data
    is_final = True
    try:
        parser.Parse(raw_xml, is_final)
    except expat.ExpatError as err:
        solen_plugin.fail("other", f"无法解析 RSS/Atom XML：{err}", cause=err)
    if not root:
        solen_plugin.fail("other", "RSS/Atom XML 内容为空")
    return root[0]


def _child_text(node: _XmlNode, tag: str) -> str:
    for child in node.children:
        if child.tag == tag and child.text:
            return child.text
    return ""


def _extract_xml_enclosures(entry: _XmlNode) -> list[tuple[str, str, int | None]]:
    found: list[tuple[str, str, int | None]] = []
    for child in entry.children:
        if child.tag in {"enclosure", "content"} and child.attrs.get("url"):
            found.append((child.attrs["url"], child.attrs.get("type", ""), _parse_int_size(child.attrs.get("length"))))
        elif child.tag == "link" and child.attrs.get("rel", "").lower() == "enclosure" and child.attrs.get("href"):
            found.append((child.attrs["href"], child.attrs.get("type", ""), _parse_int_size(child.attrs.get("length"))))
    return found


def parse_rss_or_atom(raw_xml: bytes, *, allow_loopback_http: bool = False) -> CollectionPage:
    """解析标准 Podcast RSS 2.0 或 Atom 1.0 订阅源，提取去重后的媒体附件列表。"""
    root = _parse_safe_xml(raw_xml)
    if root.tag == "rss":
        channel = next((c for c in root.children if c.tag == "channel"), root)
        collection_title = _child_text(channel, "title") or "RSS 媒体合集"
        raw_entries = [c for c in channel.children if c.tag == "item"]
    elif root.tag == "feed":
        collection_title = _child_text(root, "title") or "Atom 媒体合集"
        raw_entries = [c for c in root.children if c.tag == "entry"]
    else:
        solen_plugin.fail("unsupported", "不支持的 XML 订阅格式（仅支持 RSS 2.0 与 Atom 1.0）")

    items: list[MediaItem] = []
    seen_urls: set[str] = set()
    for entry in raw_entries:
        entry_title = _child_text(entry, "title")
        pub = _child_text(entry, "pubdate") or _child_text(entry, "published") or _child_text(entry, "updated")
        for raw_url, mime, size in _extract_xml_enclosures(entry):
            clean_url = _validate_media_url(raw_url, allow_loopback_http=allow_loopback_http)
            if clean_url is None or clean_url in seen_urls:
                continue
            seen_urls.add(clean_url)
            ext, kind = _guess_ext_and_kind(clean_url, mime)
            idx = len(items) + 1
            fallback_name = (
                urllib.parse.unquote(urllib.parse.urlsplit(clean_url).path.rsplit("/", 1)[-1]) or f"item_{idx}"
            )
            items.append(
                MediaItem(
                    item_id=stable_item_id(clean_url),
                    title=entry_title or fallback_name,
                    media_url=clean_url,
                    collection_title=collection_title,
                    kind=kind,
                    ext=ext,
                    size=size,
                    mime_type=mime,
                    published=pub,
                    index=idx,
                )
            )
    return CollectionPage(title=collection_title, items=tuple(items))


def parse_json_feed(payload: object, *, allow_loopback_http: bool = False) -> CollectionPage:
    """解析标准 JSON Feed 1.1 媒体合集（提取 `items[].attachments[]` 与 `items[].image`）。"""
    root = solen_plugin.as_mapping(payload)
    if root is None:
        solen_plugin.fail("unsupported", "无效的 JSON Feed 1.1 结构")
    version = str(root.get("version") or "")
    if not version.startswith("https://jsonfeed.org/version/"):
        solen_plugin.fail("unsupported", "不支持的 JSON Feed 版本声明")
    collection_title = str(root.get("title") or "").strip() or "JSON Feed 合集"

    items: list[MediaItem] = []
    seen_urls: set[str] = set()
    for raw_item in solen_plugin.as_list(root.get("items")):
        entry = solen_plugin.as_mapping(raw_item)
        if entry is None:
            continue
        entry_title = str(entry.get("title") or "").strip()
        pub = str(entry.get("date_published") or "").strip()
        candidates: list[tuple[str, str, int | None, str]] = []
        for raw_att in solen_plugin.as_list(entry.get("attachments")):
            att = solen_plugin.as_mapping(raw_att)
            att_url = att.get("url") if att is not None else None
            if att is not None and isinstance(att_url, str):
                candidates.append(
                    (
                        att_url,
                        str(att.get("mime_type") or ""),
                        _parse_int_size(att.get("size_in_bytes")),
                        str(att.get("title") or "").strip(),
                    )
                )
        img_url = entry.get("image")
        if not candidates and isinstance(img_url, str):
            candidates.append((img_url, "image/*", None, ""))
        for raw_url, mime, size, att_title in candidates:
            clean_url = _validate_media_url(raw_url, allow_loopback_http=allow_loopback_http)
            if clean_url is None or clean_url in seen_urls:
                continue
            seen_urls.add(clean_url)
            ext, kind = _guess_ext_and_kind(clean_url, mime)
            idx = len(items) + 1
            items.append(
                MediaItem(
                    item_id=stable_item_id(clean_url),
                    title=att_title or entry_title or f"item_{idx}",
                    media_url=clean_url,
                    collection_title=collection_title,
                    kind=kind,
                    ext=ext,
                    size=size,
                    mime_type=mime,
                    published=pub,
                    index=idx,
                )
            )
    return CollectionPage(title=collection_title, items=tuple(items))


def parse_commons_category_response(
    payload: object,
    *,
    category_name: str,
    allow_loopback_http: bool = False,
) -> CollectionPage:
    """解析 Wikimedia Commons MediaWiki API（`generator=categorymembers&prop=imageinfo`）响应。"""
    root = solen_plugin.as_mapping(payload)
    if root is None:
        solen_plugin.fail("other", "Wikimedia Commons 返回了无效的 JSON 数据")
    query = solen_plugin.as_mapping(root.get("query"))
    pages_raw = solen_plugin.as_mapping(query.get("pages")) if query is not None else None
    cont = solen_plugin.as_mapping(root.get("continue"))
    next_cursor = str(cont.get("gcmcontinue") or "").strip() if cont is not None else None
    next_cursor = next_cursor or None

    items: list[MediaItem] = []
    seen_urls: set[str] = set()
    if pages_raw is not None:
        raw_page_maps: list[Mapping[str, object]] = [
            m for v in pages_raw.values() if (m := solen_plugin.as_mapping(v)) is not None
        ]
        sorted_pages = sorted(raw_page_maps, key=lambda p: str(p.get("title") or ""))
        for page in sorted_pages:
            item = _commons_page_to_item(page, category_name=category_name, allow_loopback_http=allow_loopback_http)
            if item is None or item.media_url in seen_urls:
                continue
            seen_urls.add(item.media_url)
            items.append(
                MediaItem(
                    item_id=item.item_id,
                    title=item.title,
                    media_url=item.media_url,
                    collection_title=item.collection_title,
                    kind=item.kind,
                    ext=item.ext,
                    size=item.size,
                    mime_type=item.mime_type,
                    published=item.published,
                    index=len(items) + 1,
                )
            )
    return CollectionPage(title=category_name, items=tuple(items), next_cursor=next_cursor)


def _commons_page_to_item(
    page: Mapping[str, object],
    *,
    category_name: str,
    allow_loopback_http: bool,
) -> MediaItem | None:
    infos = [m for i in solen_plugin.as_list(page.get("imageinfo")) if (m := solen_plugin.as_mapping(i)) is not None]
    if not infos:
        return None
    info = infos[0]
    raw_url = str(info.get("url") or "").strip()
    clean_url = _validate_media_url(raw_url, allow_loopback_http=allow_loopback_http)
    if clean_url is None:
        return None
    mime = str(info.get("mime") or "").strip()
    size = _parse_int_size(info.get("size"))
    raw_title = str(page.get("title") or "").removeprefix("File:").strip()
    ext, kind = _guess_ext_and_kind(clean_url, mime)
    return MediaItem(
        item_id=stable_item_id(clean_url),
        title=raw_title or "file",
        media_url=clean_url,
        collection_title=category_name,
        kind=kind,
        ext=ext,
        size=size,
        mime_type=mime,
        published=str(info.get("timestamp") or "").strip(),
    )

"""RFC 4918 WebDAV Multi-Status XML 只读解析器（纯标准库 Expat，显式防 XXE）。"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from xml.parsers import expat

import solen_plugin

MAX_XML_BYTES = 16 * 1024 * 1024
MAX_INT64 = (1 << 63) - 1

# 显式拦截 DTD / 外部实体声明，杜绝 XXE 与 Billion Laughs 实体膨胀。
_FORBIDDEN_XML_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b", re.IGNORECASE)

PROPFIND_DEPTH1_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:">'
    b"<D:prop>"
    b"<D:displayname/>"
    b"<D:resourcetype/>"
    b"<D:getcontentlength/>"
    b"<D:getcontenttype/>"
    b"<D:getetag/>"
    b"<D:getlastmodified/>"
    b"</D:prop>"
    b"</D:propfind>"
)

PROPFIND_DEPTH0_BODY = PROPFIND_DEPTH1_BODY


@dataclass(frozen=True)
class DavEntry:
    """WebDAV 目录列表中的单个子目录或文件元数据。"""

    rel_path: str
    name: str
    is_dir: bool
    size: int | None
    content_type: str
    etag: str
    last_modified: str


@dataclass
class _XmlNode:
    tag: str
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


def _parse_size(raw: str | None) -> int | None:
    if not raw:
        return None
    trimmed = raw.strip()
    if not trimmed.isascii() or not trimmed.isdigit():
        return None
    val = int(trimmed)
    return val if 0 <= val <= MAX_INT64 else None


def reject_unsafe_xml(raw_xml: bytes) -> None:
    """在交给 XML 解析器前显式拒绝含 `<!DOCTYPE` / `<!ENTITY` 的响应，防止 XXE。"""
    if len(raw_xml) > MAX_XML_BYTES:
        solen_plugin.fail("other", f"WebDAV XML 响应体积超出上限（{MAX_XML_BYTES} 字节）")
    if _FORBIDDEN_XML_RE.search(raw_xml):
        solen_plugin.fail("other", "拒绝解析包含 DOCTYPE 或实体声明的不安全 WebDAV XML 响应")


def _parse_xml_tree(raw_xml: bytes) -> _XmlNode:
    reject_unsafe_xml(raw_xml)
    stack: list[_XmlNode] = []
    root: list[_XmlNode] = []

    def _forbid_dtd(*_args: object) -> None:
        solen_plugin.fail("other", "拒绝解析包含 DOCTYPE 或实体声明的不安全 WebDAV XML 响应")

    def _start(name: str, _attrs: dict[str, str]) -> None:
        node = _XmlNode(tag=_local_name(name))
        if stack:
            stack[-1].children.append(node)
        else:
            root.append(node)
        stack.append(node)

    def _end(_name: str) -> None:
        if stack:
            stack.pop()

    def _data(chunk: str) -> None:
        if stack:
            stack[-1].text_parts.append(chunk)

    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartDoctypeDeclHandler = _forbid_dtd
    parser.EntityDeclHandler = _forbid_dtd
    parser.UnparsedEntityDeclHandler = _forbid_dtd
    parser.NotationDeclHandler = _forbid_dtd
    parser.StartElementHandler = _start
    parser.EndElementHandler = _end
    parser.CharacterDataHandler = _data
    is_final = True
    try:
        parser.Parse(raw_xml, is_final)
    except expat.ExpatError as err:
        solen_plugin.fail("other", f"WebDAV 返回了无法解析的 XML 响应：{err}", cause=err)
    if not root:
        solen_plugin.fail("other", "WebDAV 返回了空的 XML 响应")
    return root[0]


def _normalize_url_path(path: str) -> str:
    decoded = urllib.parse.unquote(path)
    parts = [seg for seg in decoded.split("/") if seg and seg != "."]
    if any(seg == ".." for seg in parts):
        return ""
    return "/" + "/".join(parts)


def _extract_rel_path(href: str, base_path: str) -> str | None:
    parsed = urllib.parse.urlsplit(href.strip())
    norm_href = _normalize_url_path(parsed.path or "/")
    norm_base = _normalize_url_path(base_path or "/")
    if not norm_href:
        return None
    if norm_base == "/":
        return norm_href.lstrip("/")
    if norm_href == norm_base:
        return ""
    if norm_href.startswith(norm_base + "/"):
        return norm_href[len(norm_base) + 1 :]
    return None


def _find_ok_props(response_node: _XmlNode) -> list[_XmlNode]:
    ok_props: list[_XmlNode] = []
    for child in response_node.children:
        if child.tag != "propstat":
            continue
        status_text = ""
        prop_node: _XmlNode | None = None
        for sub in child.children:
            if sub.tag == "status":
                status_text = sub.text.strip()
            elif sub.tag == "prop":
                prop_node = sub
        if prop_node is not None and (not status_text or " 200 " in f" {status_text} "):
            ok_props.append(prop_node)
    return ok_props


def _parse_prop_fields(props: list[_XmlNode], *, default_is_dir: bool) -> tuple[bool, str, int | None, str, str, str]:
    is_dir = default_is_dir
    display_name = ""
    size: int | None = None
    content_type = ""
    etag = ""
    last_modified = ""
    for prop in props:
        for item in prop.children:
            if item.tag == "resourcetype":
                if any(sub.tag == "collection" for sub in item.children):
                    is_dir = True
            elif item.tag == "displayname" and not display_name:
                display_name = item.text.strip()
            elif item.tag == "getcontentlength" and size is None:
                size = _parse_size(item.text)
            elif item.tag == "getcontenttype" and not content_type:
                content_type = item.text.strip()
            elif item.tag == "getetag" and not etag:
                etag = item.text.strip().strip('"')
            elif item.tag == "getlastmodified" and not last_modified:
                last_modified = item.text.strip()
    return is_dir, display_name, size, content_type, etag, last_modified


def _parse_response_node(node: _XmlNode, *, base_path: str, norm_current: str) -> DavEntry | None:
    href = next((child.text.strip() for child in node.children if child.tag == "href"), "")
    if not href:
        return None
    rel_path = _extract_rel_path(href, base_path)
    if not rel_path or rel_path == norm_current:
        return None
    if norm_current:
        if not rel_path.startswith(norm_current + "/"):
            return None
        suffix = rel_path[len(norm_current) + 1 :]
    else:
        suffix = rel_path
    # 仅保留当前目录的直接子项，过滤不守 Depth:1 约定的深层孙子项。
    if "/" in suffix:
        return None
    is_dir, display_name, size, content_type, etag, last_modified = _parse_prop_fields(
        _find_ok_props(node),
        default_is_dir=href.rstrip().endswith("/"),
    )
    return DavEntry(
        rel_path=rel_path,
        name=display_name or rel_path.rsplit("/", 1)[-1],
        is_dir=is_dir,
        size=None if is_dir else size,
        content_type="" if is_dir else content_type,
        etag=etag,
        last_modified=last_modified,
    )


def parse_multistatus(raw_xml: bytes, *, base_path: str, current_rel: str) -> list[DavEntry]:
    """解析 WebDAV `207 Multi-Status` XML，返回当前目录下的直接子项（自动过滤当前目录自身）。"""
    root = _parse_xml_tree(raw_xml)
    norm_current = current_rel.strip("/")
    entries: list[DavEntry] = []
    seen_paths: set[str] = set()
    for elem in root.children:
        if elem.tag != "response":
            continue
        entry = _parse_response_node(elem, base_path=base_path, norm_current=norm_current)
        if entry is None or entry.rel_path in seen_paths:
            continue
        seen_paths.add(entry.rel_path)
        entries.append(entry)
    entries.sort(key=lambda item: (not item.is_dir, item.name.lower(), item.rel_path.lower()))
    return entries

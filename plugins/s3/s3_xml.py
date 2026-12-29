"""S3 `ListObjectsV2` 与错误 XML 纯标准库 Expat 解析器（显式防 XXE 与实体膨胀）。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from xml.parsers import expat

import solen_plugin

MAX_XML_BYTES = 16 * 1024 * 1024
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 50000
MAX_INT64 = (1 << 63) - 1

_FORBIDDEN_XML_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b", re.IGNORECASE)


@dataclass(frozen=True)
class S3ObjectEntry:
    """S3 对象列表中的单个目录或文件条目。"""

    key: str
    name: str
    is_dir: bool
    size: int | None = None
    last_modified: str = ""
    etag: str = ""


@dataclass(frozen=True)
class ListObjectsPage:
    """单页 `ListObjectsV2` 解析结果。"""

    entries: tuple[S3ObjectEntry, ...]
    is_truncated: bool
    next_continuation_token: str | None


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
        return tag.rsplit("}", 1)[1]
    if ":" in tag:
        return tag.rsplit(":", 1)[1]
    return tag


def reject_unsafe_xml(raw_xml: bytes) -> None:
    """在送入 Expat 前显式拦截含 `<!DOCTYPE` / `<!ENTITY` 的响应，防范 XXE 与 Billion Laughs。"""
    if len(raw_xml) > MAX_XML_BYTES:
        solen_plugin.fail("other", f"S3 XML 响应体积超出上限（{MAX_XML_BYTES} 字节）")
    if _FORBIDDEN_XML_RE.search(raw_xml):
        solen_plugin.fail("other", "拒绝解析包含 DOCTYPE 或实体声明的不安全 S3 XML 响应")


class _SafeTreeBuilder:
    def __init__(self) -> None:
        self.stack: list[_XmlNode] = []
        self.root: list[_XmlNode] = []
        self.element_count = 0

    def forbid_dtd(self, *_args: object) -> None:
        solen_plugin.fail("other", "拒绝解析包含 DOCTYPE 或实体声明的不安全 S3 XML 响应")

    def start(self, name: str, _attrs: dict[str, str]) -> None:
        self.element_count += 1
        if self.element_count > MAX_XML_ELEMENTS:
            solen_plugin.fail("other", f"S3 XML 节点数超出安全上限（{MAX_XML_ELEMENTS}）")
        if len(self.stack) >= MAX_XML_DEPTH:
            solen_plugin.fail("other", f"S3 XML 嵌套深度超出安全上限（{MAX_XML_DEPTH}）")
        node = _XmlNode(tag=_local_name(name))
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
        solen_plugin.fail("other", f"S3 返回了无法解析的 XML 响应：{err}", cause=err)
    if not builder.root:
        solen_plugin.fail("other", "S3 返回了空的 XML 响应")
    return builder.root[0]


def _child_text(node: _XmlNode, tag: str) -> str:
    for child in node.children:
        if child.tag == tag:
            return child.text
    return ""


def _parse_size(raw: str) -> int | None:
    trimmed = raw.strip()
    if not trimmed.isascii() or not trimmed.isdigit():
        return None
    val = int(trimmed)
    return val if 0 <= val <= MAX_INT64 else None


def _strip_prefix(full_key: str, current_prefix: str) -> str | None:
    if current_prefix:
        if not full_key.startswith(current_prefix):
            return None
        return full_key[len(current_prefix) :]
    return full_key


def parse_list_objects_v2(raw_xml: bytes, *, current_prefix: str) -> ListObjectsPage:
    """解析 S3 `ListObjectsV2` XML 响应，分离 `CommonPrefixes` 目录与 `Contents` 文件。"""
    root = _parse_xml_tree(raw_xml)
    if root.tag != "ListBucketResult":
        solen_plugin.fail("other", f"S3 ListObjectsV2 返回了意外的根节点：{root.tag}")

    is_truncated = _child_text(root, "IsTruncated").strip().lower() == "true"
    next_token = _child_text(root, "NextContinuationToken").strip() or None

    dirs: list[S3ObjectEntry] = []
    files: list[S3ObjectEntry] = []
    seen_dirs: set[str] = set()
    seen_files: set[str] = set()

    for child in root.children:
        if child.tag == "CommonPrefixes":
            raw_prefix = _child_text(child, "Prefix")
            rel = _strip_prefix(raw_prefix, current_prefix)
            if not rel:
                continue
            clean_name = rel.rstrip("/")
            if not clean_name or clean_name in seen_dirs:
                continue
            seen_dirs.add(clean_name)
            dirs.append(S3ObjectEntry(key=raw_prefix.rstrip("/"), name=clean_name, is_dir=True))
        elif child.tag == "Contents":
            raw_key = _child_text(child, "Key")
            rel = _strip_prefix(raw_key, current_prefix)
            if not rel or rel.endswith("/"):
                continue
            if "/" in rel or raw_key in seen_files:
                continue
            seen_files.add(raw_key)
            files.append(
                S3ObjectEntry(
                    key=raw_key,
                    name=rel,
                    is_dir=False,
                    size=_parse_size(_child_text(child, "Size")),
                    last_modified=_child_text(child, "LastModified").strip(),
                    etag=_child_text(child, "ETag").strip().strip('"'),
                )
            )

    dirs.sort(key=lambda item: item.name.lower())
    files.sort(key=lambda item: item.name.lower())
    return ListObjectsPage(
        entries=(*dirs, *files),
        is_truncated=is_truncated,
        next_continuation_token=next_token if is_truncated else None,
    )


def parse_s3_error(raw_xml: bytes) -> tuple[str, str]:
    """尽力解析 S3 `<Error><Code>` 与 `<Message>`；非 XML 或不安全载荷返回空元组。"""
    if not raw_xml or len(raw_xml) > MAX_XML_BYTES or _FORBIDDEN_XML_RE.search(raw_xml):
        return "", ""
    try:
        root = _parse_xml_tree(raw_xml)
    except solen_plugin.PluginError:
        return "", ""
    if root.tag != "Error":
        return "", ""
    return _child_text(root, "Code").strip(), _child_text(root, "Message").strip()

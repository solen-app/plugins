"""GitHub 资产操作系统/架构分类、官方 SHA-256 校验摘要解析与 Git LFS 指针识别。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

SHA256_HEX_LEN = 64
MAX_CHECKSUM_FILE_BYTES = 1024 * 1024
MAX_LFS_POINTER_BYTES = 2048
LFS_VERSION_LINE = "version https://git-lfs.github.com/spec/v1"
MAX_INT64 = (1 << 63) - 1

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DIGEST_FIELD_RE = re.compile(r"^sha256:([0-9a-fA-F]{64})$")
_LFS_KEY_RE = re.compile(r"^[a-z0-9.-]+$")
_ASCII_SIZE_RE = re.compile(r"^[0-9]{1,19}$")
_BSD_CHECKSUM_RE = re.compile(r"^SHA256\s*\((.+)\)\s*=\s*([0-9a-fA-F]{64})$", re.IGNORECASE)
_GNU_CHECKSUM_RE = re.compile(r"^([0-9a-fA-F]{64})(?:\s+\*|\s+)(\S.*)$")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_UNSAFE_REF_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")

_MACOS_TOKENS: frozenset[str] = frozenset({"macos", "darwin", "osx", "apple", "mac"})
_WINDOWS_TOKENS: frozenset[str] = frozenset({"windows", "win", "win32", "win64", "msvc", "mingw", "mingw64"})
_LINUX_TOKENS: frozenset[str] = frozenset(
    {"linux", "ubuntu", "debian", "fedora", "centos", "rhel", "alpine", "archlinux", "appimage", "musl", "gnu"}
)

_ARM64_TOKENS: frozenset[str] = frozenset({"arm64", "aarch64", "armv8", "arm64e"})
_X64_TOKENS: frozenset[str] = frozenset({"x64", "x86_64", "amd64", "win64"})
_UNIVERSAL_TOKENS: frozenset[str] = frozenset({"universal", "universal2", "all"})

_SIDE_CHECKSUM_SUFFIXES: tuple[str, ...] = (".sha256", ".sha256sum", ".sha256.txt")
_SIDE_META_SUFFIXES: tuple[str, ...] = (
    ".sha256",
    ".sha256sum",
    ".sha256.txt",
    ".sha512",
    ".sha512sum",
    ".sha1",
    ".md5",
    ".sig",
    ".asc",
    ".minisig",
    ".pem",
    ".crt",
    ".sbom",
    ".sbom.json",
    ".spdx.json",
    ".cdx.json",
    ".intoto.jsonl",
    ".provenance",
)
_SUMMARY_CHECKSUM_NAMES: frozenset[str] = frozenset(
    {
        "sha256sums",
        "sha256sums.txt",
        "sha256sum",
        "sha256sum.txt",
        "sha256.txt",
        "sha256",
        "checksums",
        "checksums.txt",
        "checksums.sha256",
        "shasums256.txt",
    }
)


def extract_asset_digest(asset: Mapping[str, object]) -> str | None:
    """从 GitHub Release Asset 对象的 `digest` 字段提取规范化 `sha256:<64位小写十六进制>`。"""
    raw = asset.get("digest")
    if not isinstance(raw, str):
        return None
    matched = _DIGEST_FIELD_RE.match(raw.strip())
    if matched is None:
        return None
    return f"sha256:{matched.group(1).lower()}"


def is_sidecar_or_checksum_asset(name: str) -> bool:
    """判断文件名是否为校验摘要、数字签名或构建证明等旁路元数据文件。"""
    lower = name.strip().lower()
    if not lower:
        return False
    if lower in _SUMMARY_CHECKSUM_NAMES:
        return True
    if any(lower.endswith(suffix) for suffix in _SIDE_META_SUFFIXES):
        return True
    tokens = {tok for tok in _TOKEN_SPLIT_RE.split(lower) if tok}
    return bool(tokens & {"sha256sums", "checksums", "shasums256"}) and not lower.endswith(
        (".zip", ".tar.gz", ".tgz", ".tar.xz", ".tar.zst", ".dmg", ".exe", ".msi", ".deb", ".rpm", ".appimage")
    )


def find_checksum_candidates(assets: Sequence[Mapping[str, object]], target_name: str) -> list[Mapping[str, object]]:
    """在同一 Release 的资产列表中按优先级找出可用于解析 `target_name` SHA-256 的校验文件候选（限 `<= 1 MiB`）。"""
    if is_sidecar_or_checksum_asset(target_name):
        return []
    target_lower = target_name.lower()
    exact_companions = {f"{target_lower}{suffix}" for suffix in _SIDE_CHECKSUM_SUFFIXES}
    companion_hits: list[Mapping[str, object]] = []
    summary_hits: list[Mapping[str, object]] = []

    for asset in assets:
        raw_name = asset.get("name")
        raw_size = asset.get("size")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        size = raw_size if isinstance(raw_size, int) and not isinstance(raw_size, bool) else -1
        if size <= 0 or size > MAX_CHECKSUM_FILE_BYTES:
            continue
        lower = raw_name.strip().lower()
        if lower in exact_companions:
            companion_hits.append(asset)
        elif _is_summary_checksum_filename(lower):
            summary_hits.append(asset)
    return [*companion_hits, *summary_hits]


def _is_summary_checksum_filename(lower: str) -> bool:
    if lower in _SUMMARY_CHECKSUM_NAMES:
        return True
    if lower.endswith((".sig", ".asc", ".minisig", ".pem", ".sha512", ".md5", ".sha1")):
        return False
    tokens = {tok for tok in _TOKEN_SPLIT_RE.split(lower) if tok}
    if tokens & {"sha256sums", "shasums256"}:
        return True
    return "checksums" in tokens and "sha512" not in tokens and "md5" not in tokens


def companion_target_for(checksum_asset_name: str, target_name: str) -> str | None:
    """若校验文件是 `target_name` 的一对一伴随 `.sha256` 文件，返回 `target_name`；否则返回 `None`。"""
    lower = checksum_asset_name.strip().lower()
    target_lower = target_name.strip().lower()
    for suffix in _SIDE_CHECKSUM_SUFFIXES:
        if lower == f"{target_lower}{suffix}":
            return target_name
    return None


def parse_checksum_text(text: str, *, single_target_name: str | None = None) -> dict[str, str]:
    """解析 `SHA256SUMS` 或 `.sha256` 文本，返回无歧义的 `{文件名: "sha256:<64hex>"}` 映射。

    若同一 basename 在不同子目录条目中出现不一致的哈希值，将该文件名标为歧义并拒绝返回，防止误配。
    """
    exact_map: dict[str, str] = {}
    ambiguous: set[str] = set()
    bare_hashes: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("\\"):
            line = line[1:].strip()

        parsed = _parse_named_checksum_line(line)
        if parsed is not None:
            file_ref, digest = parsed
            _record_checksum(exact_map, ambiguous, file_ref, digest)
            continue

        first_tok = line.split()[0] if line.split() else ""
        if single_target_name and len(line.split()) == 1 and _HEX64_RE.match(first_tok):
            bare_hashes.append(f"sha256:{first_tok.lower()}")

    if single_target_name and not exact_map and len(set(bare_hashes)) == 1:
        exact_map[single_target_name] = bare_hashes[0]

    for bad in ambiguous:
        exact_map.pop(bad, None)
    return exact_map


def _parse_named_checksum_line(line: str) -> tuple[str, str] | None:
    bsd = _BSD_CHECKSUM_RE.match(line)
    if bsd is not None:
        raw_name, hex_val = bsd.group(1).strip(), bsd.group(2).lower()
        return (raw_name, f"sha256:{hex_val}") if raw_name else None

    gnu = _GNU_CHECKSUM_RE.match(line)
    if gnu is not None:
        hex_val, raw_name = gnu.group(1).lower(), gnu.group(2).strip()
        if raw_name.startswith("*"):
            raw_name = raw_name[1:].strip()
        return (raw_name, f"sha256:{hex_val}") if raw_name else None
    return None


def _record_checksum(
    exact_map: dict[str, str],
    ambiguous: set[str],
    raw_file_ref: str,
    digest: str,
) -> None:
    normalized = raw_file_ref.replace("\\", "/").strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if not normalized:
        return
    base_name = PurePosixPath(normalized).name
    for key in {normalized, base_name}:
        if not key or key in ambiguous:
            continue
        existing = exact_map.get(key)
        if existing is not None and existing != digest:
            ambiguous.add(key)
            exact_map.pop(key, None)
        else:
            exact_map[key] = digest


def classify_asset_platform(filename: str) -> tuple[frozenset[str], frozenset[str]]:
    """从 Release 资产文件名推断适用的 `(操作系统集合, 架构集合)`。

    使用非字母数字边界切分词元（避免将 `darwin` 中的 `win` 误判为 Windows），
    macOS `universal` 包同时归入 `arm64` 与 `x64`。
    """
    lower = filename.strip().lower()
    tokens = [tok for tok in _TOKEN_SPLIT_RE.split(lower) if tok]
    token_set = set(tokens)
    has_x86_64 = "x86_64" in lower or "x86-64" in lower

    oses = _detect_oses(lower, token_set)
    arches = _detect_arches(token_set, oses, has_x86_64=has_x86_64)
    return frozenset(oses), frozenset(arches)


def _detect_oses(lower: str, token_set: set[str]) -> set[str]:
    oses: set[str] = set()
    if (token_set & _MACOS_TOKENS) or lower.endswith((".dmg", ".pkg", ".app.tar.gz", ".app.zip")):
        oses.add("macos")
    if (token_set & _WINDOWS_TOKENS) or lower.endswith((".exe", ".msi", ".msix", ".appx")):
        oses.add("windows")
    if (token_set & _LINUX_TOKENS) or lower.endswith((".deb", ".rpm", ".appimage", ".snap", ".flatpak")):
        oses.add("linux")
    return oses


def _detect_arches(token_set: set[str], oses: set[str], *, has_x86_64: bool) -> set[str]:
    arches: set[str] = set()
    if token_set & _ARM64_TOKENS:
        arches.add("arm64")
    if has_x86_64 or (token_set & _X64_TOKENS):
        arches.add("x64")
    if (token_set & _UNIVERSAL_TOKENS) and ("macos" in oses or not arches):
        arches.update({"arm64", "x64"})
    return arches


@dataclass(frozen=True)
class AssetFilter:
    """发行版资产浏览筛选条件。"""

    os_filter: str = "all"
    arch_filter: str = "all"
    kind_filter: str = "with_source"
    keyword: str = ""


def matches_platform_filter(
    filename: str,
    flt: AssetFilter | None = None,
    *,
    is_source_archive: bool = False,
) -> bool:
    """判断资产文件名是否满足浏览界面的操作系统、架构、资产范围与关键词组合筛选。"""
    active = flt or AssetFilter()
    kw_ok = not active.keyword or active.keyword.lower() in filename.lower()
    if is_source_archive:
        return kw_ok and active.kind_filter != "packages" and active.os_filter == "all" and active.arch_filter == "all"

    if not kw_ok or (active.kind_filter in {"packages", "with_source"} and is_sidecar_or_checksum_asset(filename)):
        return False
    if active.os_filter == "all" and active.arch_filter == "all":
        return True
    oses, arches = classify_asset_platform(filename)
    os_ok = active.os_filter == "all" or active.os_filter in oses
    arch_ok = active.arch_filter == "all" or active.arch_filter in arches
    return os_ok and arch_ok


def safe_ref_filename(ref: str) -> str:
    """将分支或标签名（可能含斜杠）规范化为安全的单段文件名后缀。"""
    cleaned = _UNSAFE_REF_CHARS_RE.sub("-", ref.strip()).strip(".-")
    return cleaned or "archive"


def parse_git_lfs_pointer(raw_bytes: bytes) -> tuple[str, int] | None:
    """识别 Git LFS v1 指针文本，返回 `(64位小写SHA256十六进制, 真实字节数)`；普通文件返回 `None`。"""
    if not raw_bytes or len(raw_bytes) > MAX_LFS_POINTER_BYTES or b"\x00" in raw_bytes:
        return None
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return _parse_lfs_kv_lines(text)


def _parse_lfs_kv_lines(text: str) -> tuple[str, int] | None:
    lines = [raw.strip() for raw in text.splitlines() if raw.strip()]
    if not lines or lines[0] != LFS_VERSION_LINE:
        return None

    seen_keys: set[str] = {"version"}
    oid_hex = ""
    lfs_size = -1
    for line in lines[1:]:
        parsed_kv = _parse_single_lfs_kv(line, seen_keys)
        if parsed_kv is None:
            return None
        key, val = parsed_kv
        if key == "oid":
            matched = _DIGEST_FIELD_RE.match(val)
            if matched is None:
                return None
            oid_hex = matched.group(1).lower()
        elif key == "size":
            if not _ASCII_SIZE_RE.match(val):
                return None
            cand_size = int(val)
            if cand_size > MAX_INT64:
                return None
            lfs_size = cand_size

    return (oid_hex, lfs_size) if (oid_hex and lfs_size >= 0) else None


def _parse_single_lfs_kv(line: str, seen_keys: set[str]) -> tuple[str, str] | None:
    key, sep, raw_val = line.partition(" ")
    val = raw_val.strip()
    if not sep or not val or not _LFS_KEY_RE.match(key) or key in seen_keys:
        return None
    if key not in {"oid", "size"} and not key.startswith("ext-"):
        return None
    seen_keys.add(key)
    return key, val


def format_platform_badge(filename: str) -> str:
    """生成用于列表条目 `detail` 展示的简明系统/架构标签（未知时返回空字符串）。"""
    oses, arches = classify_asset_platform(filename)
    os_labels = {"macos": "macOS", "windows": "Windows", "linux": "Linux"}
    arch_labels = {"arm64": "arm64", "x64": "x64"}
    parts: list[str] = []
    if len(oses) == 1:
        only_os = next(iter(oses))
        parts.append(os_labels.get(only_os, only_os))
    if arches == frozenset({"arm64", "x64"}):
        parts.append("universal")
    elif len(arches) == 1:
        only_arch = next(iter(arches))
        parts.append(arch_labels.get(only_arch, only_arch))
    return " ".join(parts)

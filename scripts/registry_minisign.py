"""Solen 插件仓库索引 minisign 离线签名/验签、权限增量分析与多版本兼容选包工具。"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import os
import secrets
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from registry_pack import RegistryError, as_dict, as_list, parse_solen_version

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

# --- RFC 8032 Ed25519 常量 ---
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_GY = (4 * pow(5, _P - 2, _P)) % _P
_GX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BASE_POINT: tuple[int, int, int, int] = (_GX, _GY, 1, (_GX * _GY) % _P)
_IDENTITY_POINT: tuple[int, int, int, int] = (0, 1, 1, 0)

# --- minisign 格式常量 ---
MINISIGN_PUBKEY_ALG = b"Ed"
MINISIGN_SIG_ALG_LEGACY = b"Ed"
MINISIGN_SIG_ALG_PREHASH = b"ED"
MINISIGN_KEY_ID_LEN = 8
MINISIGN_ED25519_PUB_LEN = 32
MINISIGN_ED25519_SIG_LEN = 64
MINISIGN_PUBKEY_BIN_LEN = 2 + MINISIGN_KEY_ID_LEN + MINISIGN_ED25519_PUB_LEN
MINISIGN_SIG_BIN_LEN = 2 + MINISIGN_KEY_ID_LEN + MINISIGN_ED25519_SIG_LEN
MINISIGN_MAX_SIG_BYTES = 4096
MINISIGN_MAX_PUB_BYTES = 1024
MINISIGN_SIG_LINES = 4
MINISIGN_PUB_LINES = 2
MINISIGN_UNTRUSTED_PREFIX = "untrusted comment: "
MINISIGN_TRUSTED_PREFIX = "trusted comment: "

KNOWN_OPS: frozenset[str] = frozenset(
    {
        "resolve",
        "download",
        "claim",
        "options",
        "key",
        "segment",
        "search",
        "login",
        "browse",
        "logout",
        "cleanup",
    }
)
V3_BASE_OPS: frozenset[str] = frozenset(
    {
        "claims.resolve_url",
        "storage.roots",
        "storage.list",
        "storage.resolve",
        "generic.search",
        "generic.list",
        "video.categories",
        "video.search",
        "video.browse",
        "video.detail",
        "video.resolve",
        "video.validate_instance",
        "torrent.search",
        "torrent.files",
    }
)
V3_POSTPROCESS_OPS: frozenset[str] = frozenset({"postprocess.run"})
V3_TORRENT_V090_OPS: frozenset[str] = frozenset({"torrent.validate_instance"})
V3_KNOWN_OPS: frozenset[str] = V3_BASE_OPS | V3_POSTPROCESS_OPS | V3_TORRENT_V090_OPS
MIN_V3_HOST_VERSION: tuple[int, int, int] = (0, 7, 12)
MIN_POSTPROCESS_HOST_VERSION: tuple[int, int, int] = (0, 8, 1)
MIN_TORRENT_V090_HOST_VERSION: tuple[int, int, int] = (0, 9, 0)
PROTOCOL_V3 = 3
KNOWN_PERMISSIONS: frozenset[str] = frozenset({"any-host", "browser-cookies"})
_REPO_PARTS = 2
_ASCII_CTRL_LIMIT = 0x20
_ASCII_DEL = 0x7F


class MinisignError(RegistryError):
    """minisign 公钥、签名格式错误或密码学验签失败。"""


@dataclass(frozen=True)
class MinisignPublicKey:
    """已解析的 minisign Ed25519 公钥。"""

    key_id: bytes
    public_key: bytes

    def to_base64(self) -> str:
        """编码为标准 minisign 公钥 Base64 字符串（公钥文件第二行）。"""
        raw = MINISIGN_PUBKEY_ALG + self.key_id + self.public_key
        return base64.b64encode(raw).decode("ascii")

    def to_file_text(self) -> str:
        """格式化为标准两行 minisign `.pub` 文件文本。"""
        key_id_hex = self.key_id[::-1].hex().upper()
        return f"{MINISIGN_UNTRUSTED_PREFIX}minisign public key {key_id_hex}\n{self.to_base64()}\n"


@dataclass(frozen=True)
class MinisignSignature:
    """已解析的 minisign `.minisig` 签名结构。"""

    untrusted_comment: str
    algorithm: bytes
    key_id: bytes
    signature: bytes
    trusted_comment: str
    global_signature: bytes

    @property
    def prehashed(self) -> bool:
        """是否使用 BLAKE2b-512 预哈希模式（`ED`）。"""
        return self.algorithm == MINISIGN_SIG_ALG_PREHASH


@dataclass(frozen=True)
class PermissionDelta:
    """插件两个版本之间的权限与认领范围增量。"""

    added_permissions: tuple[str, ...]
    removed_permissions: tuple[str, ...]
    added_hosts: tuple[str, ...]
    escalated_any_host: bool

    @property
    def requires_confirmation(self) -> bool:
        """是否存在需宿主二次确认或人工复核的新增权限/放宽认领范围。"""
        return bool(self.added_permissions or self.added_hosts or self.escalated_any_host)


def _has_control_or_space(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < _ASCII_CTRL_LIMIT or ord(ch) == _ASCII_DEL for ch in value)


def _split_lf_lines(text: str) -> list[str]:
    """仅按 LF/CRLF 拆分文本行，拒绝 Unicode 行分隔符混入签名或公钥。"""
    normalized = text.removesuffix("\n")
    return [line.removesuffix("\r") for line in normalized.split("\n")]


def _read_bounded_bytes(path: Path, max_bytes: int, label: str) -> bytes:
    """最多读取 `max_bytes + 1` 字节，防止超大文件在校验前耗尽内存。"""
    with path.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        msg = f"{label}超过大小上限（{max_bytes} 字节）"
        raise MinisignError(msg)
    return raw


def index_trusted_comment(repository: str, filename: str) -> str:
    """生成插件仓库索引的规范 minisign 可信注释：`solen-plugins <repository> <filename>`。"""
    parts = repository.split("/")
    name = Path(filename).name
    if (
        not repository
        or len(parts) != _REPO_PARTS
        or any(not seg or _has_control_or_space(seg) for seg in parts)
        or not name
        or name != filename
        or _has_control_or_space(name)
    ):
        msg = f"无效的索引可信注释参数：repository={repository!r}, filename={filename!r}"
        raise MinisignError(msg)
    return f"solen-plugins {repository} {name}"


# --- 纯 Python RFC 8032 Ed25519 实现 ---


def _ed_point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_scalar_mul(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    result = _IDENTITY_POINT
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            result = _ed_point_add(result, addend)
        addend = _ed_point_add(addend, addend)
        k >>= 1
    return result


def _ed_encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _P - 2, _P)
    x_aff = (x * z_inv) % _P
    y_aff = (y * z_inv) % _P
    encoded = bytearray(y_aff.to_bytes(32, "little"))
    encoded[31] |= (x_aff & 1) << 7
    return bytes(encoded)


def _ed_decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != MINISIGN_ED25519_PUB_LEN:
        return None
    y_int = int.from_bytes(raw, "little")
    x_sign = (y_int >> 255) & 1
    y = y_int & ((1 << 255) - 1)
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == (-u) % _P:
        x = (x * _I) % _P
    elif vx2 != u:
        return None
    if x == 0 and x_sign == 1:
        return None
    if (x & 1) != x_sign:
        x = (_P - x) % _P
    return (x, y, 1, (x * y) % _P)


def _ed_points_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _ed_is_small_order(point: tuple[int, int, int, int]) -> bool:
    """判断曲线点是否属于 8 阶挠子群（包含单位元与全零坐标对应的 4 阶挠点）。"""
    return _ed_points_equal(_ed_scalar_mul(point, 8), _IDENTITY_POINT)


def _ed25519_public_from_seed(seed: bytes) -> bytes:
    if len(seed) != MINISIGN_ED25519_PUB_LEN:
        msg = "Ed25519 私钥种子长度必须为 32 字节"
        raise MinisignError(msg)
    digest = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 127
    scalar_bytes[31] |= 64
    scalar = int.from_bytes(scalar_bytes, "little")
    return _ed_encode_point(_ed_scalar_mul(_BASE_POINT, scalar))


def _ed25519_sign(seed: bytes, message: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 127
    scalar_bytes[31] |= 64
    a = int.from_bytes(scalar_bytes, "little")
    prefix = digest[32:]
    pub = _ed_encode_point(_ed_scalar_mul(_BASE_POINT, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _ed_encode_point(_ed_scalar_mul(_BASE_POINT, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def _ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != MINISIGN_ED25519_PUB_LEN or len(signature) != MINISIGN_ED25519_SIG_LEN:
        return False
    a_point = _ed_decode_point(public_key)
    r_point = _ed_decode_point(signature[:32])
    if a_point is None or r_point is None:
        return False
    if _ed_is_small_order(a_point) or _ed_is_small_order(r_point):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    lhs = _ed_scalar_mul(_BASE_POINT, s)
    rhs = _ed_point_add(r_point, _ed_scalar_mul(a_point, k))
    return _ed_points_equal(lhs, rhs)


# --- minisign 编解码与验签 ---


def _strict_b64decode(raw: str, *, label: str) -> bytes:
    if not raw or not raw.isascii():
        msg = f"{label} 不是有效的 Base64 文本"
        raise MinisignError(msg)
    try:
        return base64.b64decode(raw.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as err:
        msg = f"{label} Base64 解码失败：{err}"
        raise MinisignError(msg) from err


def parse_public_key_bytes(raw_bytes: bytes) -> MinisignPublicKey:
    """从原始字节安全解析 minisign 公钥，拒绝超长与非法 UTF-8。"""
    if len(raw_bytes) > MINISIGN_MAX_PUB_BYTES:
        msg = f"minisign 公钥超过大小上限（{MINISIGN_MAX_PUB_BYTES} 字节）"
        raise MinisignError(msg)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as err:
        msg = "minisign 公钥文件不是有效的 UTF-8 文本"
        raise MinisignError(msg) from err
    return parse_public_key(text)


def parse_public_key(text: str) -> MinisignPublicKey:
    """解析标准两行 `.pub` 文本或单行 Base64 minisign 公钥。"""
    if len(text.encode("utf-8")) > MINISIGN_MAX_PUB_BYTES:
        msg = f"minisign 公钥超过大小上限（{MINISIGN_MAX_PUB_BYTES} 字节）"
        raise MinisignError(msg)
    lines = _split_lf_lines(text)
    if len(lines) == 1:
        b64_line = lines[0].strip()
    elif len(lines) == MINISIGN_PUB_LINES and lines[0].startswith(MINISIGN_UNTRUSTED_PREFIX):
        b64_line = lines[1].strip()
    else:
        msg = "minisign 公钥格式无效（应为标准两行 .pub 文件或单行 Base64 公钥）"
        raise MinisignError(msg)
    raw = _strict_b64decode(b64_line, label="minisign 公钥")
    if len(raw) != MINISIGN_PUBKEY_BIN_LEN:
        msg = f"minisign 公钥长度不合法：期望 {MINISIGN_PUBKEY_BIN_LEN} 字节，实得 {len(raw)} 字节"
        raise MinisignError(msg)
    alg = raw[:2]
    if alg != MINISIGN_PUBKEY_ALG:
        msg = f"不支持的 minisign 公钥算法标识：{alg!r}"
        raise MinisignError(msg)
    pub_bytes = raw[10:42]
    pub_point = _ed_decode_point(pub_bytes)
    if pub_point is None or _ed_is_small_order(pub_point):
        msg = "minisign 公钥不是合法的 Ed25519 非低阶点"
        raise MinisignError(msg)
    return MinisignPublicKey(key_id=raw[2:10], public_key=pub_bytes)


def parse_signature(raw_bytes: bytes) -> MinisignSignature:
    """解析标准四行 minisign `.minisig` 签名内容。"""
    if len(raw_bytes) > MINISIGN_MAX_SIG_BYTES:
        msg = f"minisign 签名文件超过大小上限（{MINISIGN_MAX_SIG_BYTES} 字节）"
        raise MinisignError(msg)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as err:
        msg = "minisign 签名文件不是有效的 UTF-8 文本"
        raise MinisignError(msg) from err
    lines = _split_lf_lines(text)
    if len(lines) != MINISIGN_SIG_LINES:
        msg = f"minisign 签名须为 {MINISIGN_SIG_LINES} 行，实得 {len(lines)} 行"
        raise MinisignError(msg)
    if not lines[0].startswith(MINISIGN_UNTRUSTED_PREFIX):
        msg = "minisign 签名第 1 行缺少 'untrusted comment: ' 前缀"
        raise MinisignError(msg)
    if not lines[2].startswith(MINISIGN_TRUSTED_PREFIX):
        msg = "minisign 签名第 3 行缺少 'trusted comment: ' 前缀"
        raise MinisignError(msg)

    sig_bin = _strict_b64decode(lines[1].strip(), label="minisign 签名主体")
    if len(sig_bin) != MINISIGN_SIG_BIN_LEN:
        msg = f"minisign 签名主体长度不合法：期望 {MINISIGN_SIG_BIN_LEN} 字节，实得 {len(sig_bin)} 字节"
        raise MinisignError(msg)
    alg = sig_bin[:2]
    if alg not in (MINISIGN_SIG_ALG_PREHASH, MINISIGN_SIG_ALG_LEGACY):
        msg = f"不支持的 minisign 签名算法标识：{alg!r}"
        raise MinisignError(msg)

    global_sig = _strict_b64decode(lines[3].strip(), label="minisign 全局签名")
    if len(global_sig) != MINISIGN_ED25519_SIG_LEN:
        msg = f"minisign 全局签名长度不合法：期望 {MINISIGN_ED25519_SIG_LEN} 字节，实得 {len(global_sig)} 字节"
        raise MinisignError(msg)

    return MinisignSignature(
        untrusted_comment=lines[0].removeprefix(MINISIGN_UNTRUSTED_PREFIX),
        algorithm=alg,
        key_id=sig_bin[2:10],
        signature=sig_bin[10:74],
        trusted_comment=lines[2].removeprefix(MINISIGN_TRUSTED_PREFIX),
        global_signature=global_sig,
    )


def verify_minisign_bytes(
    data: bytes,
    signature_bytes: bytes,
    public_key: MinisignPublicKey,
    *,
    expected_trusted_comment: str | None = None,
) -> MinisignSignature:
    """使用纯 Python Ed25519 + BLAKE2b-512 校验字节流与 `.minisig` 签名，失败抛 `MinisignError`。"""
    sig = parse_signature(signature_bytes)
    if sig.key_id != public_key.key_id:
        msg = (
            f"minisign 签名密钥编号不匹配：签名={sig.key_id[::-1].hex().upper()}，"
            f"公钥={public_key.key_id[::-1].hex().upper()}"
        )
        raise MinisignError(msg)

    if expected_trusted_comment is not None and sig.trusted_comment != expected_trusted_comment:
        msg = f"minisign 可信注释不匹配：期望 {expected_trusted_comment!r}，实得 {sig.trusted_comment!r}"
        raise MinisignError(msg)

    payload = hashlib.blake2b(data, digest_size=64).digest() if sig.prehashed else data
    if not _ed25519_verify(public_key.public_key, payload, sig.signature):
        msg = "minisign 文件内容签名校验失败：数据可能被篡改或签名伪造"
        raise MinisignError(msg)

    global_payload = sig.signature + sig.trusted_comment.encode("utf-8")
    if not _ed25519_verify(public_key.public_key, global_payload, sig.global_signature):
        msg = "minisign 全局签名校验失败：可信注释可能被篡改"
        raise MinisignError(msg)

    return sig


def verify_minisign_file(
    file_path: Path,
    sig_path: Path,
    pub_key_path: Path,
    *,
    expected_trusted_comment: str | None = None,
) -> MinisignSignature:
    """离线校验指定文件与对应的 `.minisig` 签名及 `.pub` 公钥文件。"""
    if not file_path.is_file():
        msg = f"待验签文件不存在：{file_path}"
        raise MinisignError(msg)
    if not sig_path.is_file():
        msg = f"签名文件不存在：{sig_path}"
        raise MinisignError(msg)
    if not pub_key_path.is_file():
        msg = f"公钥文件不存在：{pub_key_path}"
        raise MinisignError(msg)
    pub = parse_public_key_bytes(_read_bounded_bytes(pub_key_path, MINISIGN_MAX_PUB_BYTES, "minisign 公钥"))
    sig_bytes = _read_bounded_bytes(sig_path, MINISIGN_MAX_SIG_BYTES, "minisign 签名文件")
    return verify_minisign_bytes(
        file_path.read_bytes(),
        sig_bytes,
        pub,
        expected_trusted_comment=expected_trusted_comment,
    )


def generate_test_keypair() -> tuple[bytes, MinisignPublicKey]:
    """生成用于离线自动化测试的临时 Ed25519 私钥种子与 minisign 公钥对象（严禁用于生产）。"""
    seed = secrets.token_bytes(MINISIGN_ED25519_PUB_LEN)
    key_id = secrets.token_bytes(MINISIGN_KEY_ID_LEN)
    pub = MinisignPublicKey(key_id=key_id, public_key=_ed25519_public_from_seed(seed))
    return seed, pub


@dataclass(frozen=True)
class HostCompatProfile:
    """宿主兼容基线描述，用于从 `index-v2.json` 筛选兼容版本。"""

    solen_version: str
    max_protocol: int = 2
    supported_ui_versions: frozenset[int] = frozenset({1, 2})
    supported_runtimes: frozenset[str] = frozenset({"python", "quickjs"})


def sign_bytes_pure(
    data: bytes,
    keypair: tuple[bytes, MinisignPublicKey],
    *,
    trusted_comment: str,
    untrusted_comment: str = "signature from solen-plugins test key",
    prehashed: bool = True,
) -> bytes:
    """使用纯 Python Ed25519 产出标准 minisign 文本签名（用于无外部 CLI 的自动化测试）。"""
    seed, public_key = keypair
    if "\n" in trusted_comment or "\r" in trusted_comment:
        msg = "trusted_comment 不能包含换行符"
        raise MinisignError(msg)
    if "\n" in untrusted_comment or "\r" in untrusted_comment:
        msg = "untrusted_comment 不能包含换行符"
        raise MinisignError(msg)
    alg = MINISIGN_SIG_ALG_PREHASH if prehashed else MINISIGN_SIG_ALG_LEGACY
    payload = hashlib.blake2b(data, digest_size=64).digest() if prehashed else data
    sig_raw = _ed25519_sign(seed, payload)
    global_sig = _ed25519_sign(seed, sig_raw + trusted_comment.encode("utf-8"))
    line1 = f"{MINISIGN_UNTRUSTED_PREFIX}{untrusted_comment}"
    line2 = base64.b64encode(alg + public_key.key_id + sig_raw).decode("ascii")
    line3 = f"{MINISIGN_TRUSTED_PREFIX}{trusted_comment}"
    line4 = base64.b64encode(global_sig).decode("ascii")
    return f"{line1}\n{line2}\n{line3}\n{line4}\n".encode()


def find_minisign_cli() -> Path | None:
    """查找系统 `minisign` 可执行文件。"""
    found = shutil.which("minisign")
    return Path(found) if found else None


def sign_file_with_cli(
    file_path: Path,
    secret_key_path: Path,
    *,
    trusted_comment: str,
    sig_out: Path | None = None,
    minisign_bin: Path | None = None,
) -> Path:
    """调用系统 `minisign -S` 为文件产出 `.minisig` 签名（要求无口令私钥，标准输入重定向为 `/dev/null`）。"""
    cli = minisign_bin or find_minisign_cli()
    if cli is None:
        msg = "找不到 minisign 可执行文件，请先安装 minisign"
        raise MinisignError(msg)
    if not file_path.is_file():
        msg = f"待签名文件不存在：{file_path}"
        raise MinisignError(msg)
    if not secret_key_path.is_file():
        msg = f"minisign 私钥文件不存在：{secret_key_path}"
        raise MinisignError(msg)
    if "\n" in trusted_comment or "\r" in trusted_comment:
        msg = "trusted_comment 不能包含换行符"
        raise MinisignError(msg)
    out_path = sig_out or Path(f"{file_path}.minisig")
    untrusted_comment = f"signature for {file_path.name}"
    cmd = [
        str(cli),
        "-S",
        "-s",
        str(secret_key_path),
        "-m",
        str(file_path),
        "-x",
        str(out_path),
        "-c",
        untrusted_comment,
        "-t",
        trusted_comment,
    ]
    completed = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        msg = f"minisign 签名 {file_path.name} 失败（退出码 {completed.returncode}）：{detail}"
        raise MinisignError(msg)
    if not out_path.is_file():
        msg = f"minisign 未生成预期签名文件：{out_path}"
        raise MinisignError(msg)
    return out_path


def verify_file_with_cli(
    file_path: Path,
    pub_key_path: Path,
    *,
    sig_path: Path | None = None,
    minisign_bin: Path | None = None,
) -> None:
    """调用系统 `minisign -V` 对文件与签名进行复验。"""
    cli = minisign_bin or find_minisign_cli()
    if cli is None:
        msg = "找不到 minisign 可执行文件，请先安装 minisign"
        raise MinisignError(msg)
    actual_sig = sig_path or Path(f"{file_path}.minisig")
    cmd = [
        str(cli),
        "-V",
        "-p",
        str(pub_key_path),
        "-m",
        str(file_path),
        "-x",
        str(actual_sig),
    ]
    completed = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        msg = f"minisign CLI 验签 {file_path.name} 失败：{detail}"
        raise MinisignError(msg)


def sign_and_verify_index_files(
    index_files: Sequence[Path],
    *,
    repository: str,
    secret_key_path: Path,
    pub_key_path: Path | None = None,
    minisign_bin: Path | None = None,
) -> list[Path]:
    """为 `index.json` / `index-v2.json` 依次签出 `.minisig` 并自检验签（若提供公钥则双验）。"""
    sig_paths: list[Path] = []
    for idx_file in index_files:
        trusted = index_trusted_comment(repository, idx_file.name)
        sig_path = sign_file_with_cli(
            idx_file,
            secret_key_path,
            trusted_comment=trusted,
            minisign_bin=minisign_bin,
        )
        # 先核对签名结构与可信注释合法
        parsed_sig = parse_signature(_read_bounded_bytes(sig_path, MINISIGN_MAX_SIG_BYTES, "minisign 签名文件"))
        if parsed_sig.trusted_comment != trusted:
            msg = f"刚签出的 {sig_path.name} 可信注释异常：{parsed_sig.trusted_comment!r} != {trusted!r}"
            raise MinisignError(msg)
        if pub_key_path is not None:
            verify_minisign_file(idx_file, sig_path, pub_key_path, expected_trusted_comment=trusted)
            verify_file_with_cli(idx_file, pub_key_path, sig_path=sig_path, minisign_bin=minisign_bin)
        sig_paths.append(sig_path)
    return sig_paths


# --- 权限增量检测与多版本兼容选包 ---


def _extract_claim_scope(claims: Sequence[object]) -> tuple[set[str], bool]:
    hosts: set[str] = set()
    any_host = False
    for raw_rule in claims:
        rule = as_dict(raw_rule)
        if rule is None or rule.get("refuse") is not None:
            continue
        if bool(rule.get("any_host", False)):
            any_host = True
        for raw_host in as_list(rule.get("hosts")):
            if isinstance(raw_host, str) and raw_host.strip():
                hosts.add(raw_host.strip().lower())
    return hosts, any_host


def diff_plugin_permissions(
    old_permissions: Sequence[str],
    new_permissions: Sequence[str],
    old_claims: Sequence[object] = (),
    new_claims: Sequence[object] = (),
) -> PermissionDelta:
    """比较旧版与新版插件的 `permissions` 与 `claims` 范围变化，识别需二次确认的权限增量。"""
    old_perm_set = {p.strip() for p in old_permissions if p.strip()}
    new_perm_set = {p.strip() for p in new_permissions if p.strip()}
    old_hosts, old_any = _extract_claim_scope(old_claims)
    new_hosts, new_any = _extract_claim_scope(new_claims)
    return PermissionDelta(
        added_permissions=tuple(sorted(new_perm_set - old_perm_set)),
        removed_permissions=tuple(sorted(old_perm_set - new_perm_set)),
        added_hosts=tuple(sorted(new_hosts - old_hosts)),
        escalated_any_host=(not old_any and new_any),
    )


def _min_version_ok(raw_min: object, host_ver: tuple[int, int, int]) -> bool:
    if raw_min is None:
        return True
    if not isinstance(raw_min, str):
        return False
    try:
        return parse_solen_version(raw_min) <= host_ver
    except RegistryError:
        return False


def _strict_str_list(raw: object, *, allow_empty: bool) -> list[str] | None:
    if raw is None:
        return [] if allow_empty else None
    items = as_list(raw)
    if not isinstance(raw, list):
        return None
    if not allow_empty and not items:
        return None
    result: list[str] = []
    for elem in items:
        if not isinstance(elem, str):
            return None
        result.append(elem)
    return result


def _allowed_ops_for_host(host_ver: tuple[int, int, int], max_protocol: int) -> frozenset[str]:
    allowed = set(KNOWN_OPS)
    if max_protocol >= PROTOCOL_V3 and host_ver >= MIN_V3_HOST_VERSION:
        allowed |= V3_BASE_OPS
    if max_protocol >= PROTOCOL_V3 and host_ver >= MIN_POSTPROCESS_HOST_VERSION:
        allowed |= V3_POSTPROCESS_OPS
    if max_protocol >= PROTOCOL_V3 and host_ver >= MIN_TORRENT_V090_HOST_VERSION:
        allowed |= V3_TORRENT_V090_OPS
    return frozenset(allowed)


def _is_release_compatible(
    rel: Mapping[str, object],
    host_ver: tuple[int, int, int],
    profile: HostCompatProfile,
) -> bool:
    raw_proto = rel.get("protocol", 1)
    proto_ok = not isinstance(raw_proto, bool) and isinstance(raw_proto, int) and 1 <= raw_proto <= profile.max_protocol
    raw_ui = rel.get("ui_version")
    ui_ok = raw_ui is None or (
        not isinstance(raw_ui, bool) and isinstance(raw_ui, int) and raw_ui in profile.supported_ui_versions
    )
    runtimes = _strict_str_list(rel.get("runtimes", ["python"]), allow_empty=False)
    ops = _strict_str_list(rel.get("ops"), allow_empty=True)
    perms = _strict_str_list(rel.get("permissions"), allow_empty=True)
    allowed_ops = _allowed_ops_for_host(host_ver, profile.max_protocol)
    return (
        _min_version_ok(rel.get("min_solen_version"), host_ver)
        and proto_ok
        and ui_ok
        and runtimes is not None
        and ops is not None
        and perms is not None
        and all(rt in profile.supported_runtimes for rt in runtimes)
        and all(op in allowed_ops for op in ops)
        and all(perm in KNOWN_PERMISSIONS for perm in perms)
    )


def select_compatible_release(
    index_v2: Mapping[str, object],
    plugin_id: str,
    channel: str,
    profile: HostCompatProfile,
) -> dict[str, object] | None:
    """按宿主兼容基线从 `index-v2.json` 挑选最新兼容发布包，宽容跳过更高版本/未知能力候选。"""
    host_ver = parse_solen_version(profile.solen_version)
    for raw_plugin in as_list(index_v2.get("plugins")):
        plugin_obj = as_dict(raw_plugin)
        if plugin_obj is None or plugin_obj.get("id") != plugin_id:
            continue
        channels = as_dict(plugin_obj.get("channels")) or {}
        for raw_rel in as_list(channels.get(channel)):
            rel = as_dict(raw_rel)
            if rel is not None and _is_release_compatible(rel, host_ver, profile):
                return rel
        return None
    return None


def _cmd_verify(args: argparse.Namespace) -> int:
    file_path = Path(args.file).resolve()
    sig_path = Path(args.sig).resolve() if args.sig else Path(f"{file_path}.minisig")
    pub_path = Path(args.pub).resolve()
    expected: str | None = args.trusted_comment
    if expected is None and args.repository:
        expected = index_trusted_comment(args.repository, file_path.name)
    sig = verify_minisign_file(file_path, sig_path, pub_path, expected_trusted_comment=expected)
    mode = "ED/BLAKE2b-512" if sig.prehashed else "Ed/legacy"
    sys.stdout.write(f"[通过] {file_path.name} ({mode}, trusted_comment={sig.trusted_comment!r})\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """命令行主入口：支持离线验证索引 minisign 签名。"""
    parser = argparse.ArgumentParser(prog="registry_minisign.py", description="Solen 插件索引 minisign 离线验签工具")
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="离线校验索引文件与其 .minisig 签名")
    p_verify.add_argument("--file", required=True, help="待验签的索引文件路径（如 index-v2.json）")
    p_verify.add_argument("--sig", default=None, help="签名文件路径（默认 <file>.minisig）")
    p_verify.add_argument("--pub", required=True, help="minisign 公钥 .pub 文件路径")
    p_verify.add_argument("--repository", default=None, help="仓库标识（用于自动推导规范可信注释）")
    p_verify.add_argument("--trusted-comment", default=None, help="显式期望的完整可信注释（覆盖 --repository 推导）")

    parsed = parser.parse_args(list(argv) if argv is not None else None)
    if parsed.command == "verify":
        return _cmd_verify(parsed)
    parser.error(f"未知子命令：{parsed.command}")
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RegistryError as err:
        sys.stderr.write(f"错误：{err}\n")
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except OSError as err:
        sys.stderr.write(f"文件读取错误：{os.strerror(err.errno or 0) or err}\n")
        raise SystemExit(1) from None

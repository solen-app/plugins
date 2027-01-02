"""Gallery / Podcast 插件纯标准库 HTTPS 与 HTTP CONNECT / SOCKS5 代理传输层（防 SSRF）。"""

from __future__ import annotations

import base64
import contextlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import struct
import urllib.parse
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol

import solen_plugin

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

DEFAULT_TIMEOUT = 25.0
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_REDIRECTS = 6
STREAM_CHUNK_BYTES = 65536
MIN_PORT = 1
MAX_PORT = 65535
ASCII_CONTROL_MIN = 32
ASCII_DEL = 0x7F
MAX_CONNECT_HEADER_BYTES = 16384

HTTP_OK = 200
HTTP_NOT_FOUND = 404
HTTP_PROXY_AUTH_REQUIRED = 407
HTTP_GONE = 410
HTTP_TOO_MANY_REQUESTS = 429
REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})

SOCKS5_VER = 0x05
SOCKS5_AUTH_NONE = 0x00
SOCKS5_AUTH_USERPASS = 0x02
SOCKS5_AUTH_NO_ACCEPTABLE = 0xFF
SOCKS5_USERPASS_VER = 0x01
SOCKS5_CMD_CONNECT = 0x01
SOCKS5_ATYP_IPV4 = 0x01
SOCKS5_ATYP_DOMAIN = 0x03
SOCKS5_ATYP_IPV6 = 0x04
SOCKS5_REP_SUCCEEDED = 0x00
IPV4_BYTES = 4
IPV6_BYTES = 16
MAX_SOCKS_CREDS_BYTES = 255
MAX_DOMAIN_BYTES = 255

_NAT64_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NETWORK = ipaddress.IPv6Network("64:ff9b:1::/48")
_NAT64_LOCAL_96_NETWORK = ipaddress.IPv6Network("64:ff9b:1::/96")
_SIIT_NETWORK = ipaddress.IPv6Network("::ffff:0:0:0/96")
_IPV4_COMPAT_NETWORK = ipaddress.IPv6Network("::/96")
_TUN_FAKE_IPV4_NETWORK = ipaddress.IPv4Network("198.18.0.0/15")
_TUN_FAKE_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fc00::/18"),
    ipaddress.IPv6Network("fdfe:dcba:9876::/48"),
    ipaddress.IPv6Network("2001::/32"),
    ipaddress.IPv6Network("2001:2::/48"),
)
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_THIS_NETWORK = ipaddress.IPv4Network("0.0.0.0/8")
_IPV6_SITE_LOCAL_NETWORK = ipaddress.IPv6Network("fec0::/10")
_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_ALWAYS_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)
_ALWAYS_BLOCKED_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_PROXY_SCHEMES: frozenset[str] = frozenset({"http", "https", "socks5", "socks5h"})
_EMPTY_PROXY_NETLOCS: frozenset[str] = frozenset({"", ":", ":0"})
_IPV4_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
_CANONICAL_IPV4_OCTET_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")
_WHATWG_HEX_LABEL_RE = re.compile(r"^0x[0-9a-f]*$")
_IPV4_OCTET_COUNT = 4
_MAX_IPV4_OCTET = 255


def _safe_urlsplit(raw_url: str) -> urllib.parse.SplitResult | None:
    try:
        return urllib.parse.urlsplit(raw_url)
    except ValueError:
        return None


@dataclass(frozen=True)
class _DecodedIp:
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address
    encapsulated: bool = False


def _is_non_canonical_ipv4_host(host: str) -> bool:
    if ":" in host:
        return False
    labels = host.split(".")
    if any(not lbl for lbl in labels):
        return True
    last = labels[-1]
    ends_in_number = (last.isascii() and last.isdigit()) or (_WHATWG_HEX_LABEL_RE.fullmatch(last) is not None)
    if not ends_in_number:
        return False
    return not (
        len(labels) == _IPV4_OCTET_COUNT
        and all(_CANONICAL_IPV4_OCTET_RE.fullmatch(p) is not None and int(p) <= _MAX_IPV4_OCTET for p in labels)
    )


def _is_non_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or (isinstance(addr, ipaddress.IPv6Address) and addr in _IPV6_SITE_LOCAL_NETWORK)
    )


def _extract_rfc8215_ipv4(raw: ipaddress.IPv6Address) -> ipaddress.IPv4Address:
    val = int(raw)
    if raw in _NAT64_LOCAL_96_NETWORK:
        return ipaddress.IPv4Address(val & 0xFFFFFFFF)
    candidates = (
        ipaddress.IPv4Address((val >> 48) & 0xFFFFFFFF),
        ipaddress.IPv4Address((((val >> 56) & 0xFF) << 24) | ((val >> 32) & 0xFFFFFF)),
        ipaddress.IPv4Address((val >> 24) & 0xFFFFFFFF),
        ipaddress.IPv4Address(val & 0xFFFFFFFF),
    )
    for item in candidates:
        if item in _ALWAYS_BLOCKED_METADATA_IPS or _is_non_public_ip(item):
            return item
    return candidates[0]


def _unwrap_ipv6_transition(raw: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if raw.ipv4_mapped is not None:
        return raw.ipv4_mapped
    if raw.sixtofour is not None:
        return raw.sixtofour
    if raw in _NAT64_NETWORK or raw in _SIIT_NETWORK:
        return ipaddress.IPv4Address(int(raw) & 0xFFFFFFFF)
    if raw in _NAT64_LOCAL_NETWORK:
        return _extract_rfc8215_ipv4(raw)
    if raw in _IPV4_COMPAT_NETWORK and not raw.is_unspecified and not raw.is_loopback:
        return ipaddress.IPv4Address(int(raw) & 0xFFFFFFFF)
    return None


def _decode_ip(host: str) -> _DecodedIp | None:
    candidate = host.strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        unwrapped = _unwrap_ipv6_transition(addr)
        if unwrapped is not None:
            return _DecodedIp(unwrapped, encapsulated=True)
    return _DecodedIp(addr, encapsulated=False)


def _is_native_loopback(decoded: _DecodedIp) -> bool:
    return not decoded.encapsulated and decoded.addr.is_loopback


def _is_always_forbidden_ip(decoded: _DecodedIp) -> bool:
    addr = decoded.addr
    return (
        addr in _ALWAYS_BLOCKED_METADATA_IPS
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr == _IPV4_BROADCAST
        or (isinstance(addr, ipaddress.IPv4Address) and addr in _THIS_NETWORK)
        or (isinstance(addr, ipaddress.IPv6Address) and addr in _IPV6_SITE_LOCAL_NETWORK)
    )


def _is_native_tun_fake_ip(decoded: _DecodedIp) -> bool:
    if decoded.encapsulated or decoded.addr in _ALWAYS_BLOCKED_METADATA_IPS:
        return False
    if isinstance(decoded.addr, ipaddress.IPv4Address):
        return decoded.addr in _TUN_FAKE_IPV4_NETWORK
    return any(decoded.addr in net for net in _TUN_FAKE_IPV6_NETWORKS)


def _is_hard_blocked_ssrf(decoded: _DecodedIp) -> bool:
    if _is_always_forbidden_ip(decoded):
        return True
    addr = decoded.addr
    if decoded.encapsulated:
        return _is_non_public_ip(addr)
    if addr.is_loopback:
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _CGNAT_NETWORK or any(addr in net for net in _RFC1918_NETWORKS)
    return False


def _is_dialable_decoded_ip(
    decoded: _DecodedIp,
    *,
    allow_loopback: bool,
    allow_fake_ip: bool,
) -> bool:
    if _is_always_forbidden_ip(decoded):
        return False
    if decoded.encapsulated:
        return allow_fake_ip and not _is_non_public_ip(decoded.addr)
    if allow_loopback and _is_native_loopback(decoded):
        return True
    if _is_hard_blocked_ssrf(decoded):
        return False
    if allow_fake_ip and _is_native_tun_fake_ip(decoded):
        return True
    return not _is_non_public_ip(decoded.addr)


def _dial_priority(decoded: _DecodedIp) -> int:
    if not _is_non_public_ip(decoded.addr) and not decoded.encapsulated:
        return 0
    if not _is_non_public_ip(decoded.addr):
        return 1
    if isinstance(decoded.addr, ipaddress.IPv4Address):
        return 2
    return 3


def has_control_char(text: str) -> bool:
    """判断字符串是否包含 ASCII 控制字符。"""
    return any(ord(ch) < ASCII_CONTROL_MIN or ord(ch) == ASCII_DEL for ch in text)


def _ensure_allowed_literal_host_ip(host: str, decoded: _DecodedIp, *, allow_loopback: bool) -> str:
    if _is_always_forbidden_ip(decoded):
        solen_plugin.fail("other", f"拒绝访问云元数据或链路本地地址：{host}")
    if not _is_dialable_decoded_ip(decoded, allow_loopback=allow_loopback, allow_fake_ip=False):
        solen_plugin.fail("other", f"拒绝访问非公网 IP 地址：{host}")
    return host


def ensure_public_hostname(raw_host: str, *, allow_loopback: bool = False) -> str:
    """拦截私网、回环、链路本地、云元数据与裸 Fake-IP 字面量，防止 SSRF。"""
    host = raw_host.strip().lower().strip("[]").rstrip(".")
    if not host or has_control_char(host):
        solen_plugin.fail("unsupported", f"目标主机名不合法：{raw_host!r}")
    if host in _ALWAYS_BLOCKED_METADATA_HOSTS:
        solen_plugin.fail("other", f"拒绝访问云元数据保留主机：{host}")
    if host in {"localhost", "localhost.localdomain", "127.0.0.1", "::1"}:
        if allow_loopback:
            return host
        solen_plugin.fail("other", f"拒绝访问本地回环主机：{host}")
    if host.endswith((".local", ".internal", ".localhost", ".home.arpa")) or _is_non_canonical_ipv4_host(host):
        solen_plugin.fail("other", f"拒绝访问内网保留或非规范主机：{host}")
    decoded = _decode_ip(host)
    if decoded is not None:
        return _ensure_allowed_literal_host_ip(host, decoded, allow_loopback=allow_loopback)
    if "." not in host and not allow_loopback:
        solen_plugin.fail("other", f"拒绝访问单段内网主机名：{host}")
    return host


def _ensure_allowed_ip(ip_str: str, *, allow_loopback: bool, allow_fake_ip: bool = False) -> None:
    decoded = _decode_ip(ip_str)
    if decoded is None:
        solen_plugin.fail("other", f"无法解析 IP 地址：{ip_str!r}")
    if not _is_dialable_decoded_ip(decoded, allow_loopback=allow_loopback, allow_fake_ip=allow_fake_ip):
        solen_plugin.fail("other", f"拒绝访问非公网 IP 地址：{ip_str}")


def _select_verified_addrinfos(
    infos: Sequence[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]],
    *,
    allow_loopback: bool,
    allow_fake_ip: bool,
) -> list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]]:
    candidates: list[tuple[int, tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]]] = []
    first_rejected = ""
    for entry in infos:
        ip_str = str(entry[4][0])
        decoded = _decode_ip(ip_str)
        if decoded is None:
            continue
        if _is_always_forbidden_ip(decoded):
            solen_plugin.fail("other", f"拒绝访问非公网 IP 地址：{ip_str}")
        if not (allow_loopback and _is_native_loopback(decoded)) and _is_hard_blocked_ssrf(decoded):
            solen_plugin.fail("other", f"拒绝访问非公网 IP 地址：{ip_str}")
        if _is_dialable_decoded_ip(decoded, allow_loopback=allow_loopback, allow_fake_ip=allow_fake_ip):
            prio = 0 if (allow_loopback and _is_native_loopback(decoded)) else _dial_priority(decoded)
            candidates.append((prio, entry))
        elif not first_rejected:
            first_rejected = ip_str
    if not candidates:
        solen_plugin.fail("other", f"拒绝访问非公网 IP 地址：{first_rejected or 'unknown'}")
    candidates.sort(key=lambda pair: pair[0])
    return [entry for _, entry in candidates]


def resolve_verified_addrinfos(
    host: str,
    port: int,
    *,
    allow_loopback: bool,
) -> list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]]:
    """解析目标主机并筛选合法公网或 TUN Fake-IP 地址（拦截内网与云元数据重绑定）。"""
    canon = host.strip().lower().strip("[]").rstrip(".")
    lit_ip = _decode_ip(canon)
    if lit_ip is not None:
        _ensure_allowed_ip(canon, allow_loopback=allow_loopback, allow_fake_ip=False)
    allow_fake_ip = lit_ip is None
    try:
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    except OSError as err:
        solen_plugin.fail("network", f"解析主机 {host} 失败：{err}", cause=err)
    if not infos:
        solen_plugin.fail("network", f"主机 {host} 未返回可用地址")
    return _select_verified_addrinfos(infos, allow_loopback=allow_loopback, allow_fake_ip=allow_fake_ip)


def _verify_gallery_proxy_dns(
    infos: Sequence[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]],
    *,
    allow_loopback: bool,
) -> None:
    resolved_addrs: list[_DecodedIp] = []
    first_ip = ""
    for _fam, _stype, _proto, _canon_name, sockaddr in infos:
        ip_str = str(sockaddr[0])
        decoded = _decode_ip(ip_str)
        if decoded is None:
            continue
        if not first_ip:
            first_ip = ip_str
        if _is_always_forbidden_ip(decoded):
            solen_plugin.fail("other", f"拒绝访问非公网 IP 地址：{ip_str}")
        if not (allow_loopback and _is_native_loopback(decoded)) and _is_hard_blocked_ssrf(decoded):
            solen_plugin.fail("other", f"拒绝访问非公网 IP 地址：{ip_str}")
        resolved_addrs.append(decoded)
    if resolved_addrs and not any(
        _is_dialable_decoded_ip(a, allow_loopback=allow_loopback, allow_fake_ip=True) for a in resolved_addrs
    ):
        solen_plugin.fail("other", f"拒绝访问非公网 IP 地址：{first_ip or 'unknown'}")


def preflight_proxy_target(host: str, *, allow_loopback: bool) -> None:
    """代理模式下校验目标域名合法性并拦截重绑定至回环、RFC1918 私网或云元数据，不被本机 Fake-IP 误杀。"""
    canon = ensure_public_hostname(host, allow_loopback=allow_loopback)
    if _decode_ip(canon) is not None:
        _ensure_allowed_ip(canon, allow_loopback=allow_loopback, allow_fake_ip=False)
        return
    try:
        infos = socket.getaddrinfo(canon, None, 0, socket.SOCK_STREAM)
    except OSError:
        return
    _verify_gallery_proxy_dns(infos, allow_loopback=allow_loopback)


def _format_host_header(scheme: str, host: str, port: int) -> str:
    wire_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    return wire_host if port == default_port else f"{wire_host}:{port}"


def _empty_headers() -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class HttpResponse:
    """单次有界 HTTP 响应。"""

    status: int
    headers: dict[str, str]
    body: bytes
    url: str

    def header(self, name: str) -> str:
        """大小写不敏感读取响应头。"""
        return self.headers.get(name.lower(), "")

    def json_obj(self) -> object:
        """解析 UTF-8 JSON 响应体。"""
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as err:
            solen_plugin.fail("other", "上游返回了无法解析的 JSON 数据", cause=err)


@dataclass(frozen=True)
class HttpRequest:
    """单次只读 GET 请求描述。"""

    url: str
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = MAX_RESPONSE_BYTES


class GalleryTransport(Protocol):
    """可替换的只读 HTTP 传输接口。"""

    def get(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """执行只读 GET 请求并返回有界响应。"""
        ...


@dataclass(frozen=True)
class ParsedProxy:
    """经校验的代理配置。"""

    scheme: str
    host: str
    port: int
    username: str
    password: str


def _is_empty_proxy_shell(trimmed: str) -> bool:
    """识别系统未配置代理时可能传入的空串或空壳代理串（如 `http://`、`http://:`、`http://:0`）。"""
    if not trimmed:
        return True
    parsed = _safe_urlsplit(trimmed)
    if parsed is None:
        return False
    if parsed.scheme.lower() not in _PROXY_SCHEMES:
        return False
    if "@" in parsed.netloc or parsed.path.strip("/") or parsed.query or parsed.fragment:
        return False
    return parsed.netloc in _EMPTY_PROXY_NETLOCS


def parse_proxy_url(proxy_url: str) -> ParsedProxy | None:
    """解析宿主传入的代理地址；空串或无主机空壳代理串安全回退为直连 `None`。"""
    trimmed = proxy_url.strip()
    if _is_empty_proxy_shell(trimmed):
        return None
    try:
        parsed = urllib.parse.urlsplit(trimmed)
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("proxy", "代理地址或端口格式不合法", cause=err)
    scheme = parsed.scheme.lower()
    if scheme not in _PROXY_SCHEMES:
        solen_plugin.fail("proxy", f"不支持的代理协议：{scheme}")
    host = parsed.hostname or ""
    if not host or port is None or not (MIN_PORT <= port <= MAX_PORT):
        solen_plugin.fail("proxy", "代理地址缺少有效主机或端口")
    return ParsedProxy(
        scheme=scheme,
        host=host,
        port=port,
        username=urllib.parse.unquote(parsed.username or ""),
        password=urllib.parse.unquote(parsed.password or ""),
    )


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            msg = "代理服务器在握手期间提前关闭连接"
            raise EOFError(msg)
        buf.extend(chunk)
    return bytes(buf)


def _socks5_authenticate(sock: socket.socket, proxy: ParsedProxy) -> None:
    has_creds = bool(proxy.username or proxy.password)
    methods = bytes([SOCKS5_AUTH_NONE, SOCKS5_AUTH_USERPASS]) if has_creds else bytes([SOCKS5_AUTH_NONE])
    sock.sendall(bytes([SOCKS5_VER, len(methods)]) + methods)
    ver, chosen = _recv_exact(sock, 2)
    if ver != SOCKS5_VER or chosen == SOCKS5_AUTH_NO_ACCEPTABLE:
        solen_plugin.fail("proxy", "SOCKS5 代理拒绝认证方式")
    if chosen == SOCKS5_AUTH_USERPASS:
        u_b = proxy.username.encode("utf-8")
        p_b = proxy.password.encode("utf-8")
        if len(u_b) > MAX_SOCKS_CREDS_BYTES or len(p_b) > MAX_SOCKS_CREDS_BYTES:
            solen_plugin.fail("proxy", "SOCKS5 代理凭据长度超出限制")
        sock.sendall(bytes([SOCKS5_USERPASS_VER, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
        auth_ver, status = _recv_exact(sock, 2)
        if auth_ver != SOCKS5_USERPASS_VER or status != 0x00:
            solen_plugin.fail("proxy", "SOCKS5 代理认证失败")
    elif chosen != SOCKS5_AUTH_NONE:
        solen_plugin.fail("proxy", f"SOCKS5 代理返回了未知的认证方式：{chosen}")


def _resolve_socks5_local_ip(canon: str, *, allow_loopback: bool) -> bytes | None:
    infos: Sequence[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]] = ()
    with contextlib.suppress(OSError):
        infos = socket.getaddrinfo(canon, 0, 0, socket.SOCK_STREAM)
    chosen: tuple[socket.AddressFamily, str] | None = None
    for fam, _stype, _proto, _cn, sockaddr in infos:
        ip_str = str(sockaddr[0])
        decoded = _decode_ip(ip_str)
        if decoded is None:
            continue
        if _is_always_forbidden_ip(decoded):
            solen_plugin.fail("other", f"拒绝访问非公网 IP 地址：{ip_str}")
        if not (allow_loopback and _is_native_loopback(decoded)) and _is_hard_blocked_ssrf(decoded):
            solen_plugin.fail("other", f"拒绝访问非公网 IP 地址：{ip_str}")
        if chosen is None and (
            (allow_loopback and _is_native_loopback(decoded)) or not _is_non_public_ip(decoded.addr)
        ):
            chosen = (fam, ip_str)
    if chosen is None:
        return None
    fam, ip_str = chosen
    if fam == socket.AF_INET:
        return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, ip_str)
    if fam == socket.AF_INET6:
        return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, ip_str)
    return None


def _socks5_target_addr(target_host: str, *, remote_dns: bool, allow_loopback: bool) -> bytes:
    canon = target_host.strip().lower().strip("[]").rstrip(".")
    if _decode_ip(canon) is not None:
        _ensure_allowed_ip(canon, allow_loopback=allow_loopback, allow_fake_ip=False)
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, canon)
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, canon)
    if not remote_dns:
        local_wire = _resolve_socks5_local_ip(canon, allow_loopback=allow_loopback)
        if local_wire is not None:
            return local_wire
    host_bytes = canon.encode("idna")
    if not host_bytes or len(host_bytes) > MAX_DOMAIN_BYTES:
        solen_plugin.fail("other", f"目标主机名长度不合法：{target_host!r}")
    return bytes([SOCKS5_ATYP_DOMAIN, len(host_bytes)]) + host_bytes


def _open_socks5_socket(
    proxy: ParsedProxy,
    target_host: str,
    target_port: int,
    timeout: float,
    *,
    allow_loopback: bool,
) -> socket.socket:
    try:
        sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    except OSError as err:
        solen_plugin.fail("proxy", f"无法连接 SOCKS5 代理服务器 {proxy.host}:{proxy.port}", cause=err)
    try:
        sock.settimeout(timeout)
        _socks5_authenticate(sock, proxy)
        addr_part = _socks5_target_addr(
            target_host,
            remote_dns=proxy.scheme == "socks5h",
            allow_loopback=allow_loopback,
        )
        sock.sendall(bytes([SOCKS5_VER, SOCKS5_CMD_CONNECT, 0x00]) + addr_part + struct.pack("!H", target_port))
        ver, rep, _rsv, atyp = _recv_exact(sock, 4)
        if ver != SOCKS5_VER or rep != SOCKS5_REP_SUCCEEDED:
            solen_plugin.fail("proxy", f"SOCKS5 代理连接目标主机失败（状态码 {rep}）")
        if atyp == SOCKS5_ATYP_IPV4:
            _recv_exact(sock, IPV4_BYTES + 2)
        elif atyp == SOCKS5_ATYP_IPV6:
            _recv_exact(sock, IPV6_BYTES + 2)
        elif atyp == SOCKS5_ATYP_DOMAIN:
            dlen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, dlen + 2)
        else:
            solen_plugin.fail("proxy", f"SOCKS5 代理返回了未知地址类型：{atyp}")
    except (OSError, EOFError) as err:
        sock.close()
        solen_plugin.fail("proxy", f"SOCKS5 代理握手失败：{err}", cause=err)
    except BaseException:
        sock.close()
        raise
    return sock


def _proxy_auth_headers(proxy: ParsedProxy) -> dict[str, str]:
    if not (proxy.username or proxy.password):
        return {}
    encoded = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode("ascii")
    return {"Proxy-Authorization": f"Basic {encoded}"}


def _validate_url(url: str, *, allow_loopback_http: bool) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    raw_host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not raw_host:
        solen_plugin.fail("unsupported", f"不支持的地址：{url}")
    if parsed.username or parsed.password:
        solen_plugin.fail("other", "不允许在地址中内嵌用户名或密码")
    host = ensure_public_hostname(raw_host, allow_loopback=allow_loopback_http)
    if scheme == "http" and not (allow_loopback_http and host in {"127.0.0.1", "localhost", "::1"}):
        solen_plugin.fail("unsupported", f"仅允许 HTTPS 公开地址（拒绝明文 HTTP：{host}）")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        solen_plugin.fail("unsupported", "地址端口无效", cause=err)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host, port, path


def _dial_verified_direct(host: str, port: int, timeout: float, *, allow_loopback: bool) -> socket.socket:
    selected_infos = resolve_verified_addrinfos(host, port, allow_loopback=allow_loopback)
    last_err: OSError | None = None
    for af, socktype, proto, _canon, sockaddr in selected_infos:
        sock = socket.socket(af, socktype, proto)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
        except OSError as err:
            last_err = err
            sock.close()
        else:
            return sock
    if last_err is not None:
        raise last_err
    msg = f"无法连接目标主机：{host}:{port}"
    raise OSError(msg)


def _wrap_optional_tls(raw_sock: socket.socket, ssl_ctx: ssl.SSLContext | None, host: str) -> socket.socket:
    if ssl_ctx is None:
        return raw_sock
    try:
        return ssl_ctx.wrap_socket(raw_sock, server_hostname=host)
    except BaseException:
        raw_sock.close()
        raise


def _make_bound_http_conn(
    host: str,
    port: int,
    timeout: float,
    ssl_ctx: ssl.SSLContext | None,
    sock: socket.socket,
) -> http.client.HTTPConnection:
    conn: http.client.HTTPConnection = (
        http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl_ctx)
        if ssl_ctx is not None
        else http.client.HTTPConnection(host, port, timeout=timeout)
    )
    conn.sock = sock
    return conn


def _open_http_proxy_tunnel(
    proxy: ParsedProxy,
    target_host: str,
    target_port: int,
    timeout: float,
    target_ssl: ssl.SSLContext,
) -> ssl.SSLSocket:
    p_headers = _proxy_auth_headers(proxy)
    p_ssl = ssl.create_default_context() if proxy.scheme == "https" else None
    raw_ps = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    tunnel_sock = _wrap_optional_tls(raw_ps, p_ssl, proxy.host)
    try:
        authority = f"[{target_host}]:{target_port}" if ":" in target_host else f"{target_host}:{target_port}"
        lines = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}", *(f"{k}: {v}" for k, v in p_headers.items())]
        tunnel_sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = tunnel_sock.recv(1024)
            if not chunk or len(buf) > MAX_CONNECT_HEADER_BYTES:
                solen_plugin.fail("proxy", "代理服务器 CONNECT 响应异常")
            buf.extend(chunk)
        st_line = buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        if " 407 " in st_line:
            solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
        if " 200 " not in st_line:
            solen_plugin.fail("proxy", f"代理服务器 CONNECT 失败：{st_line}")
        return target_ssl.wrap_socket(tunnel_sock, server_hostname=target_host)
    except BaseException:
        tunnel_sock.close()
        raise


def _open_connection(
    target: tuple[str, str, int],
    proxy: ParsedProxy | None,
    timeout: float,
    *,
    allow_loopback: bool = False,
) -> tuple[http.client.HTTPConnection, str | None]:
    scheme, host, port = target
    ssl_ctx = ssl.create_default_context() if scheme == "https" else None
    if proxy is None:
        raw_sock = _dial_verified_direct(host, port, timeout, allow_loopback=allow_loopback)
        return _make_bound_http_conn(host, port, timeout, ssl_ctx, _wrap_optional_tls(raw_sock, ssl_ctx, host)), None
    preflight_proxy_target(host, allow_loopback=allow_loopback)
    if proxy.scheme in {"socks5", "socks5h"}:
        raw_sock = _open_socks5_socket(proxy, host, port, timeout, allow_loopback=allow_loopback)
        return _make_bound_http_conn(host, port, timeout, ssl_ctx, _wrap_optional_tls(raw_sock, ssl_ctx, host)), None
    p_headers = _proxy_auth_headers(proxy)
    try:
        if ssl_ctx is not None:
            tls_sock = _open_http_proxy_tunnel(proxy, host, port, timeout, ssl_ctx)
            return _make_bound_http_conn(host, port, timeout, ssl_ctx, tls_sock), None
        p_ssl = ssl.create_default_context() if proxy.scheme == "https" else None
        conn: http.client.HTTPConnection = (
            http.client.HTTPSConnection(proxy.host, proxy.port, timeout=timeout, context=p_ssl)
            if p_ssl is not None
            else http.client.HTTPConnection(proxy.host, proxy.port, timeout=timeout)
        )
        conn.connect()
    except solen_plugin.PluginError:
        raise
    except (OSError, http.client.HTTPException) as err:
        solen_plugin.fail("proxy", f"连接代理服务器 {proxy.host}:{proxy.port} 失败", cause=err)
    return conn, p_headers.get("Proxy-Authorization")


def _read_bounded(resp: http.client.HTTPResponse, max_bytes: int, ctx: solen_plugin.Context | None) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        if ctx is not None:
            ctx.check_cancelled()
        chunk = resp.read(min(STREAM_CHUNK_BYTES, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            solen_plugin.fail("other", f"响应体大小超出安全上限（{max_bytes} 字节）")
        chunks.append(chunk)
    return b"".join(chunks)


class StdGalleryTransport:
    """纯标准库只读 HTTPS 传输层（支持 HTTP/SOCKS5 代理，拦截私网 SSRF 与 HTTPS 降级）。"""

    def __init__(self, *, allow_loopback_http: bool = False) -> None:
        """生产默认禁用明文 HTTP 与本地回环地址。"""
        self._allow_loopback_http = allow_loopback_http

    def get(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """执行只读 GET 请求并跟随安全重定向。"""
        proxy = parse_proxy_url(req.proxy)
        cur_url = req.url
        for _ in range(MAX_REDIRECTS + 1):
            if ctx is not None:
                ctx.check_cancelled()
            resp = self._single_get(cur_url, req, proxy, ctx)
            loc = resp.header("location").strip()
            if resp.status in REDIRECT_STATUSES and loc:
                next_url = urllib.parse.urljoin(cur_url, loc)
                if cur_url.lower().startswith("https://") and not next_url.lower().startswith("https://"):
                    solen_plugin.fail("network", "禁止从 HTTPS 重定向降级至明文 HTTP")
                cur_url = next_url
                continue
            return resp
        return solen_plugin.fail("network", "HTTP 重定向次数超出上限")

    def _single_get(
        self,
        url: str,
        req: HttpRequest,
        proxy: ParsedProxy | None,
        ctx: solen_plugin.Context | None,
    ) -> HttpResponse:
        scheme, host, port, path = _validate_url(url, allow_loopback_http=self._allow_loopback_http)
        try:
            conn, proxy_auth = _open_connection(
                (scheme, host, port),
                proxy,
                req.timeout,
                allow_loopback=self._allow_loopback_http,
            )
        except solen_plugin.PluginError:
            raise
        except (OSError, http.client.HTTPException) as err:
            solen_plugin.fail("network", f"连接目标服务器失败：{err}", cause=err)
        if ctx is not None:
            ctx.on_cancel(conn.close)
        req_target = url if (proxy is not None and scheme == "http" and proxy.scheme in {"http", "https"}) else path
        wire_headers = dict(req.headers)
        wire_headers.setdefault("Host", _format_host_header(scheme, host, port))
        if proxy_auth:
            wire_headers["Proxy-Authorization"] = proxy_auth
        try:
            conn.request("GET", req_target, headers=wire_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            if status == HTTP_PROXY_AUTH_REQUIRED:
                solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            body = b"" if status in REDIRECT_STATUSES else _read_bounded(resp, req.max_bytes, ctx)
            return HttpResponse(status=status, headers=resp_headers, body=body, url=url)
        except solen_plugin.PluginError:
            raise
        except (OSError, http.client.HTTPException) as err:
            solen_plugin.fail("network", f"读取响应失败：{err}", cause=err)
        finally:
            with contextlib.suppress(Exception):
                conn.close()

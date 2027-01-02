"""PikPak 云离线插件纯标准库 HTTP/HTTPS 与代理传输层（支持协作取消、Fake-IP 择优与全量凭据脱敏）。"""

from __future__ import annotations

import base64
import contextlib
import functools
import http.client
import ipaddress
import json
import re
import socket
import ssl
import struct
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol

import solen_plugin

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

DEFAULT_TIMEOUT = 30.0
DEFAULT_CONNECT_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_REDIRECTS = 3
STREAM_CHUNK_BYTES = 65536
MIN_PORT = 1
MAX_PORT = 65535
MIN_SECRET_REDACT_LEN = 4
MAX_CONNECT_HEADER_BYTES = 16384

HTTP_OK_MIN = 200
HTTP_OK_MAX = 299
HTTP_UNAUTHORIZED = 401
HTTP_FORBIDDEN = 403
HTTP_NOT_FOUND = 404
HTTP_PROXY_AUTH_REQUIRED = 407
HTTP_TOO_MANY_REQUESTS = 429
HTTP_SERVER_ERROR = 500
REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
ALLOWED_METHODS: frozenset[str] = frozenset({"GET", "POST", "DELETE"})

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

_SECRET_QUERY_RE = re.compile(
    r"(?i)((?:access_?token|refresh_?token|captcha_?token|device_?code|client_?secret|token|sign|key|auth|password)=)"
    r"[^&\s\"']+"
)
_SECRET_JSON_RE = re.compile(
    r'(?i)("(?:access_token|refresh_token|captcha_token|device_code|client_secret)"\s*:\s*")[^"]*(")'
)
_AUTH_RE = re.compile(r"(?i)\b(Basic|Bearer|Token)\s+[^\s\"',;]+")
_URL_CREDS_RE = re.compile(r"://[^/\s?#]*@")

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
_LOCAL_HOSTNAMES: frozenset[str] = frozenset({"localhost", "localhost.localdomain"})
_LOCAL_SUFFIXES: tuple[str, ...] = (".localhost", ".local", ".internal", ".home.arpa")
_PROXY_SCHEMES: frozenset[str] = frozenset({"http", "https", "socks5", "socks5h"})
_EMPTY_PROXY_NETLOCS: frozenset[str] = frozenset({"", ":", ":0"})
_IPV4_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
_VALID_HOST_RE = re.compile(r"^[a-z0-9._:-]+$")
_CANONICAL_IPV4_OCTET_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")
_WHATWG_HEX_LABEL_RE = re.compile(r"^0x[0-9a-f]*$")
_IPV4_OCTET_COUNT = 4
_MAX_IPV4_OCTET = 255


def safe_urlsplit(raw_url: str) -> urllib.parse.SplitResult | None:
    """安全调用 `urllib.parse.urlsplit`，捕获畸形 URL 引发的 `ValueError`。"""
    try:
        return urllib.parse.urlsplit(raw_url)
    except ValueError:
        return None


def has_control_char(text: str) -> bool:
    """判断字符串是否包含任何 Unicode 控制字符。"""
    return any(unicodedata.category(ch) == "Cc" for ch in text)


def redact_secrets(text: str, secret_values: Sequence[str] = ()) -> str:
    """脱敏日志与错误消息中的令牌、设备授权码、JSON 凭据字段、URL 内嵌口令及 Authorization 头。"""
    cleaned = solen_plugin.clean_str(text)
    for raw in secret_values:
        item = raw.strip()
        if len(item) >= MIN_SECRET_REDACT_LEN:
            cleaned = cleaned.replace(item, "<redacted>")
            for encoded in (urllib.parse.quote(item, safe=""), urllib.parse.quote_plus(item)):
                if len(encoded) >= MIN_SECRET_REDACT_LEN:
                    cleaned = cleaned.replace(encoded, "<redacted>")
    cleaned = _SECRET_JSON_RE.sub(r"\1<redacted>\2", cleaned)
    cleaned = _SECRET_QUERY_RE.sub(r"\1<redacted>", cleaned)
    cleaned = _AUTH_RE.sub(r"\1 <redacted>", cleaned)
    return _URL_CREDS_RE.sub("://<redacted>@", cleaned)


def _canonical_host(raw_host: str) -> str:
    return raw_host.strip().lower().strip("[]").rstrip(".")


@dataclass(frozen=True)
class _DecodedIp:
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address
    encapsulated: bool = False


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


def _empty_headers() -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class HttpResponse:
    """单次有界 HTTP 响应。"""

    status: int
    headers: dict[str, str]
    body: bytes
    url: str = ""

    def json_obj(self) -> object:
        """按 UTF-8 解析 JSON 响应体。"""
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as err:
            solen_plugin.fail("other", "PikPak 接口返回了无法解析的 JSON 数据", cause=err)


@dataclass(frozen=True)
class HttpRequest:
    """单次 HTTP 请求描述。"""

    url: str
    method: str = "GET"
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    body: bytes | None = None
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = MAX_RESPONSE_BYTES
    secrets: tuple[str, ...] = ()


class PikPakTransport(Protocol):
    """可替换的 PikPak HTTP 传输层接口，便于离线单测。"""

    def request(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送有界 HTTP 请求并返回响应。"""
        ...


@dataclass(frozen=True)
class ParsedProxy:
    """经校验的代理地址。"""

    scheme: str
    host: str
    port: int
    username: str
    password: str


def _is_empty_proxy_shell(trimmed: str) -> bool:
    if not trimmed:
        return True
    parsed = safe_urlsplit(trimmed)
    if parsed is None:
        return False
    if parsed.scheme.lower() not in _PROXY_SCHEMES:
        return False
    if "@" in parsed.netloc or parsed.path.strip("/") or parsed.query or parsed.fragment:
        return False
    return parsed.netloc in _EMPTY_PROXY_NETLOCS


def parse_proxy_url(proxy_url: str) -> ParsedProxy | None:
    """解析并校验代理 URL；空串或空壳代理串（如 `http://`、`http://:0`）安全回退为直连 `None`。"""
    trimmed = proxy_url.strip()
    if _is_empty_proxy_shell(trimmed):
        return None
    try:
        parsed = urllib.parse.urlsplit(trimmed)
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("proxy", "代理地址或端口格式无效", cause=err)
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


@dataclass(frozen=True)
class _DialCtx:
    timeout: float
    ctx: solen_plugin.Context | None
    allow_loopback: bool = False


@dataclass(frozen=True)
class _TargetAddr:
    scheme: str
    host: str
    port: int


def _shutdown_socket_quietly(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        socket.socket.shutdown(sock, socket.SHUT_RDWR)


def _close_socket_quietly(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    with contextlib.suppress(OSError):
        sock.close()


def _format_host_port(host: str, port: int) -> str:
    wire_host = f"[{host}]" if ":" in host else host
    return f"{wire_host}:{port}"


def _format_host_header(scheme: str, host: str, port: int) -> str:
    wire_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    return wire_host if port == default_port else f"{wire_host}:{port}"


def _proxy_basic_auth(proxy: ParsedProxy) -> dict[str, str]:
    if not (proxy.username or proxy.password):
        return {}
    encoded = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode("ascii")
    return {"Proxy-Authorization": f"Basic {encoded}"}


def _ensure_allowed_literal_ip(canon: str, *, allow_loopback: bool) -> None:
    decoded = _decode_ip(canon)
    if decoded is None:
        return
    if _is_always_forbidden_ip(decoded):
        solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
    if not _is_dialable_decoded_ip(decoded, allow_loopback=allow_loopback, allow_fake_ip=False):
        solen_plugin.fail("blocked", f"拒绝访问非公网 IP 地址：{canon}")


def select_dial_addrinfos(
    infos: Sequence[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]],
    *,
    allow_loopback: bool,
    allow_fake_ip: bool,
) -> list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]]:
    """多记录择优：拦截重绑定至内网/回环/元数据，筛选公网与 TUN Fake-IP 并优先拨号真实公网或 IPv4 记录。"""
    candidates: list[tuple[int, tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]]] = []
    for entry in infos:
        decoded = _decode_ip(str(entry[4][0]))
        if decoded is None:
            continue
        if _is_always_forbidden_ip(decoded):
            solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
        if not (allow_loopback and _is_native_loopback(decoded)) and _is_hard_blocked_ssrf(decoded):
            solen_plugin.fail("blocked", "拒绝域名解析至内网或本机回环地址")
        if _is_dialable_decoded_ip(decoded, allow_loopback=allow_loopback, allow_fake_ip=allow_fake_ip):
            prio = 0 if (allow_loopback and _is_native_loopback(decoded)) else _dial_priority(decoded)
            candidates.append((prio, entry))
    if not candidates:
        solen_plugin.fail("blocked", "拒绝域名解析至非公网保留地址")
    candidates.sort(key=lambda pair: pair[0])
    return [entry for _, entry in candidates]


def _verify_proxy_dns_infos(
    infos: Sequence[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]],
    *,
    allow_loopback: bool,
) -> None:
    resolved_addrs: list[_DecodedIp] = []
    for _af, _socktype, _proto, _cn, sockaddr in infos:
        decoded = _decode_ip(str(sockaddr[0]))
        if decoded is None:
            continue
        if _is_always_forbidden_ip(decoded):
            solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
        if not (allow_loopback and _is_native_loopback(decoded)) and _is_hard_blocked_ssrf(decoded):
            solen_plugin.fail("blocked", "拒绝域名重绑定至内网或本机回环地址")
        resolved_addrs.append(decoded)
    if resolved_addrs and not any(
        _is_dialable_decoded_ip(a, allow_loopback=allow_loopback, allow_fake_ip=True) for a in resolved_addrs
    ):
        solen_plugin.fail("blocked", "拒绝域名重绑定至非公网保留地址")


def preflight_proxy_target(
    host: str,
    *,
    allow_loopback: bool = False,
    ctx: solen_plugin.Context | None = None,
) -> None:
    """代理模式下预检目标主机：拦截重绑定至回环、内网、保留段或云元数据，不被本机 Fake-IP 误杀。"""
    if ctx is not None:
        ctx.check_cancelled()
    canon = _canonical_host(host)
    if canon in _ALWAYS_BLOCKED_METADATA_HOSTS or _is_non_canonical_ipv4_host(canon):
        solen_plugin.fail("blocked", "拒绝访问云元数据或非规范内网地址")
    if _decode_ip(canon) is not None:
        _ensure_allowed_literal_ip(canon, allow_loopback=allow_loopback)
        return
    if not allow_loopback and (canon in _LOCAL_HOSTNAMES or canon.endswith(_LOCAL_SUFFIXES) or "." not in canon):
        solen_plugin.fail("blocked", "拒绝访问本机或内网保留主机名")
    try:
        infos = socket.getaddrinfo(canon, None, 0, socket.SOCK_STREAM)
    except OSError:
        return
    _verify_proxy_dns_infos(infos, allow_loopback=allow_loopback)


def _dial_single_sockaddr(
    entry: tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]],
    connect_timeout: float,
    dial: _DialCtx,
) -> socket.socket:
    af, socktype, proto, _cn, sockaddr = entry
    if dial.ctx is not None:
        dial.ctx.check_cancelled()
    sock = socket.socket(af, socktype, proto)
    sock.settimeout(connect_timeout)
    if dial.ctx is not None:
        dial.ctx.on_cancel(functools.partial(_shutdown_socket_quietly, sock))
    try:
        sock.connect(sockaddr)
    except OSError as err:
        _close_socket_quietly(sock)
        if dial.ctx is not None and dial.ctx.is_cancelled:
            raise solen_plugin.CancelledError from err
        raise
    sock.settimeout(dial.timeout)
    return sock


def _resolve_target_addrinfos(
    host: str,
    port: int,
    dial: _DialCtx,
    *,
    is_proxy_endpoint: bool,
) -> list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]]:
    canon = _canonical_host(host)
    lit_ip = _decode_ip(canon)
    if lit_ip is not None and not is_proxy_endpoint:
        _ensure_allowed_literal_ip(canon, allow_loopback=dial.allow_loopback)
    elif lit_ip is not None and is_proxy_endpoint and _is_always_forbidden_ip(lit_ip):
        solen_plugin.fail("blocked", "拒绝将代理指向云元数据或链路本地地址")
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:
        msg = f"无法解析主机地址：{host}"
        raise OSError(msg)
    if is_proxy_endpoint:
        for entry in infos:
            dec = _decode_ip(str(entry[4][0]))
            if dec is not None and _is_always_forbidden_ip(dec):
                solen_plugin.fail("blocked", "拒绝将代理指向云元数据或链路本地地址")
        return list(infos)
    return select_dial_addrinfos(infos, allow_loopback=dial.allow_loopback, allow_fake_ip=lit_ip is None)


def _connect_socket_cancellable(
    host: str,
    port: int,
    dial: _DialCtx,
    *,
    is_proxy_endpoint: bool = False,
) -> socket.socket:
    if dial.ctx is not None:
        dial.ctx.check_cancelled()
    connect_timeout = min(dial.timeout, DEFAULT_CONNECT_TIMEOUT)
    selected_infos = _resolve_target_addrinfos(host, port, dial, is_proxy_endpoint=is_proxy_endpoint)
    last_err: OSError | None = None
    for entry in selected_infos:
        try:
            return _dial_single_sockaddr(entry, connect_timeout, dial)
        except OSError as err:
            last_err = err
    if last_err is not None:
        raise last_err
    msg = f"无法连接目标主机：{host}:{port}"
    raise OSError(msg)


def _wrap_tls_cancellable(
    raw_sock: socket.socket,
    ssl_ctx: ssl.SSLContext,
    server_hostname: str,
    ctx: solen_plugin.Context | None,
) -> ssl.SSLSocket:
    ssl_sock: ssl.SSLSocket | None = None
    try:
        if ctx is not None:
            ctx.check_cancelled()
        ssl_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=server_hostname, do_handshake_on_connect=False)
        if ctx is not None:
            ctx.on_cancel(functools.partial(_shutdown_socket_quietly, ssl_sock))
            ctx.check_cancelled()
        ssl_sock.do_handshake()
    except BaseException as err:
        if ssl_sock is not None:
            _close_socket_quietly(ssl_sock)
        _close_socket_quietly(raw_sock)
        if ctx is not None and ctx.is_cancelled:
            raise solen_plugin.CancelledError from err
        raise
    else:
        return ssl_sock


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            msg = "代理连接提前关闭"
            raise EOFError(msg)
        buf.extend(chunk)
    return bytes(buf)


def _resolve_socks5_local_ip(canon: str, *, allow_loopback: bool) -> bytes | None:
    infos: Sequence[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]] = ()
    with contextlib.suppress(OSError):
        infos = socket.getaddrinfo(canon, None, 0, socket.SOCK_STREAM)
    chosen: tuple[socket.AddressFamily, str] | None = None
    for fam, _, _, _, sa in infos:
        ip_s = str(sa[0])
        decoded = _decode_ip(ip_s)
        if decoded is None:
            continue
        if _is_always_forbidden_ip(decoded):
            solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
        if not (allow_loopback and _is_native_loopback(decoded)) and _is_hard_blocked_ssrf(decoded):
            solen_plugin.fail("blocked", "拒绝域名解析至内网或本机回环地址")
        if chosen is None and (
            (allow_loopback and _is_native_loopback(decoded)) or not _is_non_public_ip(decoded.addr)
        ):
            chosen = (fam, ip_s)
    if chosen is None:
        return None
    fam, ip_s = chosen
    if fam == socket.AF_INET:
        return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, ip_s)
    if fam == socket.AF_INET6:
        return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, ip_s)
    return None


def _socks5_addr(host: str, *, remote_dns: bool, allow_loopback: bool) -> bytes:
    canon = _canonical_host(host)
    if _decode_ip(canon) is not None:
        _ensure_allowed_literal_ip(canon, allow_loopback=allow_loopback)
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, canon)
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, canon)
    if not remote_dns:
        local_wire = _resolve_socks5_local_ip(canon, allow_loopback=allow_loopback)
        if local_wire is not None:
            return local_wire
    h_bytes = canon.encode("idna")
    if not h_bytes or len(h_bytes) > MAX_DOMAIN_BYTES:
        solen_plugin.fail("other", f"目标主机名非法：{host!r}")
    return bytes([SOCKS5_ATYP_DOMAIN, len(h_bytes)]) + h_bytes


def _socks5_auth(sock: socket.socket, proxy: ParsedProxy) -> None:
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
            solen_plugin.fail("proxy", "SOCKS5 凭据超长")
        sock.sendall(bytes([SOCKS5_USERPASS_VER, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
        a_ver, st = _recv_exact(sock, 2)
        if a_ver != SOCKS5_USERPASS_VER or st != 0x00:
            solen_plugin.fail("proxy", "SOCKS5 代理认证失败")
    elif chosen != SOCKS5_AUTH_NONE:
        solen_plugin.fail("proxy", f"SOCKS5 代理返回未知认证方式：{chosen}")


def _socks5_consume_bind(sock: socket.socket, atyp: int) -> None:
    if atyp == SOCKS5_ATYP_IPV4:
        _recv_exact(sock, IPV4_BYTES + 2)
    elif atyp == SOCKS5_ATYP_IPV6:
        _recv_exact(sock, IPV6_BYTES + 2)
    elif atyp == SOCKS5_ATYP_DOMAIN:
        dlen = _recv_exact(sock, 1)[0]
        _recv_exact(sock, dlen + 2)
    else:
        solen_plugin.fail("proxy", f"SOCKS5 代理返回未知地址类型：{atyp}")


def _open_socks5(proxy: ParsedProxy, target: _TargetAddr, dial: _DialCtx) -> socket.socket:
    preflight_proxy_target(target.host, allow_loopback=dial.allow_loopback, ctx=dial.ctx)
    try:
        sock = _connect_socket_cancellable(proxy.host, proxy.port, dial, is_proxy_endpoint=True)
    except OSError as err:
        solen_plugin.fail("proxy", f"无法连接 SOCKS5 代理 {proxy.host}:{proxy.port}", cause=err)
    try:
        sock.settimeout(dial.timeout)
        _socks5_auth(sock, proxy)
        addr_part = _socks5_addr(
            target.host,
            remote_dns=proxy.scheme == "socks5h",
            allow_loopback=dial.allow_loopback,
        )
        sock.sendall(bytes([SOCKS5_VER, SOCKS5_CMD_CONNECT, 0x00]) + addr_part + struct.pack("!H", target.port))
        ver2, rep, _rsv, atyp = _recv_exact(sock, 4)
        if ver2 != SOCKS5_VER or rep != SOCKS5_REP_SUCCEEDED:
            solen_plugin.fail("proxy", f"SOCKS5 代理连接目标失败（状态码 {rep}）")
        _socks5_consume_bind(sock, atyp)
    except BaseException:
        _close_socket_quietly(sock)
        raise
    return sock


def _send_http_connect(sock: socket.socket, proxy: ParsedProxy, target: _TargetAddr, label: str) -> None:
    authority = _format_host_port(target.host, target.port)
    lines = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}"]
    for k, v in _proxy_basic_auth(proxy).items():
        lines.append(f"{k}: {v}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(1024)
        if not chunk or len(buf) > MAX_CONNECT_HEADER_BYTES:
            solen_plugin.fail("proxy", f"{label} 代理 CONNECT 响应异常")
        buf.extend(chunk)
    st_line = buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
    if " 407 " in st_line:
        solen_plugin.fail("proxy", f"{label} 代理要求认证（407）")
    if " 200 " not in st_line:
        solen_plugin.fail("proxy", f"{label} 代理 CONNECT 失败：{st_line}")


def _open_http_proxy_conn(
    target: _TargetAddr,
    proxy: ParsedProxy,
    dial: _DialCtx,
) -> tuple[http.client.HTTPConnection, str | None]:
    preflight_proxy_target(target.host, allow_loopback=dial.allow_loopback, ctx=dial.ctx)
    ssl_ctx = ssl.create_default_context() if target.scheme == "https" else None
    p_ssl = ssl.create_default_context() if proxy.scheme == "https" else None
    proxy_headers = _proxy_basic_auth(proxy)
    try:
        raw_ps = _connect_socket_cancellable(proxy.host, proxy.port, dial, is_proxy_endpoint=True)
        tunnel_sock: socket.socket = (
            _wrap_tls_cancellable(raw_ps, p_ssl, proxy.host, dial.ctx) if p_ssl is not None else raw_ps
        )
        if ssl_ctx is not None:
            label = "HTTPS" if p_ssl is not None else "HTTP"
            try:
                _send_http_connect(tunnel_sock, proxy, target, label)
                tls_sock = _wrap_tls_cancellable(tunnel_sock, ssl_ctx, target.host, dial.ctx)
            except BaseException:
                _close_socket_quietly(tunnel_sock)
                raise
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                target.host, target.port, timeout=dial.timeout, context=ssl_ctx
            )
            conn.sock = tls_sock
            return conn, None
        conn = (
            http.client.HTTPSConnection(proxy.host, proxy.port, timeout=dial.timeout, context=p_ssl)
            if p_ssl is not None
            else http.client.HTTPConnection(proxy.host, proxy.port, timeout=dial.timeout)
        )
        conn.sock = tunnel_sock
    except OSError as err:
        if "407" in str(err):
            solen_plugin.fail("proxy", "HTTP 代理要求认证（407）", cause=err)
        solen_plugin.fail("proxy", f"连接 HTTP 代理 {proxy.host}:{proxy.port} 失败", cause=err)
    return conn, proxy_headers.get("Proxy-Authorization")


def _open_connection(
    target: _TargetAddr,
    proxy: ParsedProxy | None,
    dial: _DialCtx,
) -> tuple[http.client.HTTPConnection, str | None]:
    ssl_ctx = ssl.create_default_context() if target.scheme == "https" else None
    if proxy is None:
        raw_sock = _connect_socket_cancellable(target.host, target.port, dial)
        if ssl_ctx is not None:
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                target.host, target.port, timeout=dial.timeout, context=ssl_ctx
            )
            conn.sock = _wrap_tls_cancellable(raw_sock, ssl_ctx, target.host, dial.ctx)
        else:
            conn = http.client.HTTPConnection(target.host, target.port, timeout=dial.timeout)
            conn.sock = raw_sock
        return conn, None
    if proxy.scheme in {"socks5", "socks5h"}:
        raw_sock = _open_socks5(proxy, target, dial)
        wrapped: socket.socket = (
            _wrap_tls_cancellable(raw_sock, ssl_ctx, target.host, dial.ctx) if ssl_ctx is not None else raw_sock
        )
        conn = (
            http.client.HTTPSConnection(target.host, target.port, timeout=dial.timeout, context=ssl_ctx)
            if ssl_ctx is not None
            else http.client.HTTPConnection(target.host, target.port, timeout=dial.timeout)
        )
        conn.sock = wrapped
        return conn, None
    return _open_http_proxy_conn(target, proxy, dial)


def _check_host_policy(canon_host: str, scheme: str, *, allow_loopback_http: bool) -> None:
    if not canon_host or not _VALID_HOST_RE.fullmatch(canon_host):
        solen_plugin.fail("unsupported", "PikPak 接口地址包含非法主机名字符")
    if canon_host in _ALWAYS_BLOCKED_METADATA_HOSTS or _is_non_canonical_ipv4_host(canon_host):
        solen_plugin.fail("blocked", "拒绝访问云元数据或非规范内网地址")
    is_loopback_host = canon_host in {"127.0.0.1", "localhost", "::1"}
    if scheme == "http" and not (allow_loopback_http and is_loopback_host):
        solen_plugin.fail("unsupported", f"PikPak 接口仅允许 HTTPS 协议（拒绝明文 HTTP：{canon_host}）")
    if not allow_loopback_http and (
        canon_host in _LOCAL_HOSTNAMES or canon_host.endswith(_LOCAL_SUFFIXES) or "." not in canon_host
    ):
        solen_plugin.fail("blocked", "拒绝访问本机或内网保留主机名")
    if _decode_ip(canon_host) is not None:
        _ensure_allowed_literal_ip(canon_host, allow_loopback=allow_loopback_http)


def _validate_url(
    url: str,
    secret_values: Sequence[str],
    *,
    allow_loopback_http: bool,
) -> tuple[str, str, int, str]:
    parsed = safe_urlsplit(url)
    if parsed is None:
        solen_plugin.fail("unsupported", f"PikPak 接口地址格式无效：{redact_secrets(url, secret_values)}")
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("unsupported", f"不支持的 PikPak 接口地址：{redact_secrets(url, secret_values)}")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        solen_plugin.fail("other", "PikPak 接口地址禁止内嵌用户名或密码")
    _check_host_policy(_canonical_host(host), scheme, allow_loopback_http=allow_loopback_http)
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        solen_plugin.fail("unsupported", "PikPak 接口地址端口无效", cause=err)
    path = f"{parsed.path or '/'}?{parsed.query}" if parsed.query else (parsed.path or "/")
    return scheme, host, port, path


def _classify_err(err: BaseException, secret_values: Sequence[str], *, connect_phase: bool) -> solen_plugin.PluginError:
    if isinstance(err, solen_plugin.CancelledError):
        return err
    if isinstance(err, solen_plugin.PluginError):
        return solen_plugin.PluginError(
            err.kind,
            redact_secrets(err.detail, secret_values),
            reason=err.reason,
            account_id=err.account_id,
        )
    msg = redact_secrets(str(err) or type(err).__name__, secret_values)
    if isinstance(err, (ConnectionResetError, ssl.SSLEOFError, ssl.SSLZeroReturnError, http.client.IncompleteRead)):
        return solen_plugin.PluginError("reset", f"连接 PikPak 接口被对端中断：{msg}")
    if isinstance(err, TimeoutError):
        if connect_phase:
            return solen_plugin.PluginError("unreachable", "连接 PikPak 接口超时（若在受限网络区域请配置代理）")
        return solen_plugin.PluginError("network", f"读取 PikPak 接口响应超时：{msg}")
    return solen_plugin.PluginError("network", f"PikPak 网络请求失败：{msg}")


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
            solen_plugin.fail("other", f"PikPak 接口响应超出安全上限（{max_bytes} 字节）")
        chunks.append(chunk)
    return b"".join(chunks)


def _build_wire_headers(
    req: HttpRequest,
    target: _TargetAddr,
    proxy_auth: str | None,
) -> dict[str, str]:
    wire_headers = dict(req.headers)
    wire_headers.setdefault("Host", _format_host_header(target.scheme, target.host, target.port))
    if req.body is not None:
        wire_headers.setdefault("Content-Length", str(len(req.body)))
    if proxy_auth:
        wire_headers["Proxy-Authorization"] = proxy_auth
    return wire_headers


def _bind_conn_cancel(conn: http.client.HTTPConnection, ctx: solen_plugin.Context | None) -> None:
    if ctx is not None and isinstance(conn.sock, socket.socket):
        ctx.on_cancel(functools.partial(_shutdown_socket_quietly, conn.sock))


@dataclass(frozen=True)
class _PreparedWireRequest:
    method: str
    req_target: str
    wire_headers: Mapping[str, str]
    req: HttpRequest
    secret_values: tuple[str, ...]


class StdPikPakTransport:
    """基于 Python 标准库 `http.client` 与 `ssl` 的 PikPak 传输实现。"""

    def __init__(self, *, allow_loopback_http: bool = False) -> None:
        """生产默认仅允许公网 HTTPS；离线单测可显式开启 `allow_loopback_http` 连接本机模拟服务。"""
        self._allow_loopback_http = allow_loopback_http

    def request(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """执行有界 HTTP 请求（GET / POST / DELETE），全量脱敏凭据。"""
        method = req.method.upper()
        if method not in ALLOWED_METHODS:
            solen_plugin.fail("unsupported", f"不支持的 HTTP 方法：{method}")
        proxy = parse_proxy_url(req.proxy)
        secret_values = (*req.secrets, proxy.username if proxy else "", proxy.password if proxy else "")
        scheme, host, port, path = _validate_url(req.url, secret_values, allow_loopback_http=self._allow_loopback_http)
        target = _TargetAddr(scheme, host, port)
        dial = _DialCtx(req.timeout, ctx, allow_loopback=self._allow_loopback_http)
        try:
            conn, proxy_auth = _open_connection(target, proxy, dial)
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_err(err, secret_values, connect_phase=True) from err

        _bind_conn_cancel(conn, ctx)
        req_target = req.url if (proxy is not None and scheme == "http" and proxy.scheme in {"http", "https"}) else path
        prepared = _PreparedWireRequest(
            method=method,
            req_target=req_target,
            wire_headers=_build_wire_headers(req, target, proxy_auth),
            req=req,
            secret_values=secret_values,
        )
        return self._send_on_conn(conn, prepared, ctx)

    @staticmethod
    def _send_on_conn(
        conn: http.client.HTTPConnection,
        prepared: _PreparedWireRequest,
        ctx: solen_plugin.Context | None,
    ) -> HttpResponse:
        try:
            conn.request(
                prepared.method,
                prepared.req_target,
                body=prepared.req.body,
                headers=prepared.wire_headers,
            )
            resp = conn.getresponse()
            status = int(resp.status)
            if status == HTTP_PROXY_AUTH_REQUIRED:
                solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            body = _read_bounded(resp, prepared.req.max_bytes, ctx)
            return HttpResponse(status=status, headers=resp_headers, body=body, url=prepared.req.url)
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_err(err, prepared.secret_values, connect_phase=False) from err
        finally:
            with contextlib.suppress(Exception):
                conn.close()

"""通用视频目录连接器纯标准库 HTTP/HTTPS 与代理传输层（仅允许 `GET`，全量脱敏凭据）。"""

from __future__ import annotations

import base64
import contextlib
import functools
import http.client
import ipaddress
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
    from collections.abc import Callable, Mapping, Sequence

DEFAULT_TIMEOUT = 10.0
DEFAULT_CONNECT_TIMEOUT = 4.0
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
MAX_REDIRECTS = 3
STREAM_CHUNK_BYTES = 65536
MIN_PORT = 1
MAX_PORT = 65535
MIN_SECRET_REDACT_LEN = 3
ASCII_CONTROL_MIN = 32
ASCII_DEL = 0x7F
MAX_CONNECT_HEADER_BYTES = 16384

HTTP_OK = 200
HTTP_UNAUTHORIZED = 401
HTTP_FORBIDDEN = 403
HTTP_NOT_FOUND = 404
HTTP_PROXY_AUTH_REQUIRED = 407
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

_SECRET_QUERY_RE = re.compile(
    r"(?i)((?:api_?key|access_?token|token|passkey|key|auth|secret|password|passwd|pwd)=)[^&\s\"']+"
)
_AUTH_RE = re.compile(r"(?i)\b(Basic|Bearer|Token)\s+[^\s\"',;]+")
_URL_CREDS_RE = re.compile(r"://[^/\s?#]*@")
_NAT64_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NETWORK = ipaddress.IPv6Network("64:ff9b:1::/48")
_NAT64_LOCAL_96_NETWORK = ipaddress.IPv6Network("64:ff9b:1::/96")
_SIIT_NETWORK = ipaddress.IPv6Network("::ffff:0:0:0/96")
_IPV4_COMPAT_NETWORK = ipaddress.IPv6Network("::/96")
_IPV6_ULA_NETWORK = ipaddress.IPv6Network("fc00::/7")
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
_PROXY_SCHEMES: frozenset[str] = frozenset({"http", "https", "socks5", "socks5h"})
_EMPTY_PROXY_NETLOCS: frozenset[str] = frozenset({"", ":", ":0"})
_IPV4_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
_RFC2606_TLDS: tuple[str, ...] = (".example", ".invalid", ".test")
_RFC2606_DOMAINS: frozenset[str] = frozenset(
    {"example", "invalid", "test", "example.com", "example.org", "example.net"}
)
_RFC2606_DOMAIN_SUFFIXES: tuple[str, ...] = (".example.com", ".example.org", ".example.net")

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
_VALID_HOST_RE = re.compile(r"^[a-z0-9._:-]+$")
_CANONICAL_IPV4_OCTET_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")
_WHATWG_HEX_LABEL_RE = re.compile(r"^0x[0-9a-f]*$")
_IPV4_OCTET_COUNT = 4
_MAX_IPV4_OCTET = 255


def safe_urlsplit(raw_url: str) -> urllib.parse.SplitResult | None:
    """安全调用 `urllib.parse.urlsplit`，捕获畸形方括号等引发的 `ValueError`。"""
    try:
        return urllib.parse.urlsplit(raw_url)
    except ValueError:
        return None


def safe_urljoin(base_url: str, ref_url: str) -> str | None:
    """安全调用 `urllib.parse.urljoin`，捕获畸形 `Location` 或 `base_url` 引发的 `ValueError`。"""
    try:
        return urllib.parse.urljoin(base_url, ref_url)
    except ValueError:
        return None


def has_control_char(text: str) -> bool:
    """判断字符串是否包含任何 Unicode 控制字符（与宿主 `char::is_control()` 一致）。"""
    return any(unicodedata.category(ch) == "Cc" for ch in text)


def redact_secrets(text: str, secret_values: Sequence[str] = ()) -> str:
    """脱敏报错与日志中的访问令牌、查询参数口令、URL 内嵌凭据与 Authorization 头。"""
    cleaned = solen_plugin.clean_str(text)
    for raw in secret_values:
        item = raw.strip()
        if len(item) >= MIN_SECRET_REDACT_LEN:
            cleaned = cleaned.replace(item, "<redacted>")
            for encoded in (urllib.parse.quote(item, safe=""), urllib.parse.quote_plus(item)):
                if len(encoded) >= MIN_SECRET_REDACT_LEN:
                    cleaned = cleaned.replace(encoded, "<redacted>")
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


def _is_always_forbidden_ip(decoded: _DecodedIp) -> bool:
    """即使在显式本地实例模式下也永久禁止连接的目标（云元数据、链路本地、0.0.0.0/8、未指定、多播、广播、fec0::/10）。"""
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
    """判断是否为原生未封装的代理/TUN Fake-IP（IPv6 过渡前缀封装的内嵌 IPv4 不得享受 Fake-IP 放行豁免）。"""
    if decoded.encapsulated or decoded.addr in _ALWAYS_BLOCKED_METADATA_IPS:
        return False
    if isinstance(decoded.addr, ipaddress.IPv4Address):
        return decoded.addr in _TUN_FAKE_IPV4_NETWORK
    return any(decoded.addr in net for net in _TUN_FAKE_IPV6_NETWORKS)


def _is_allowed_explicit_local_ip(decoded: _DecodedIp) -> bool:
    """严格正向白名单判定自建局域网/本机裸 IP（仅限原生未封装回环、RFC1918、非元数据 CGNAT 与非 Fake-IP 原生 ULA）。"""
    if decoded.encapsulated or _is_always_forbidden_ip(decoded):
        return False
    addr = decoded.addr
    if isinstance(addr, ipaddress.IPv4Address):
        return addr.is_loopback or addr in _CGNAT_NETWORK or any(addr in net for net in _RFC1918_NETWORKS)
    return addr.is_loopback or (addr in _IPV6_ULA_NETWORK and not _is_native_tun_fake_ip(decoded))


def _is_hard_blocked_ssrf(decoded: _DecodedIp) -> bool:
    """判断是否命中重绑定一票否决范围（含任何由 IPv6 过渡前缀封装的内嵌非公网/Fake-IP 地址）。"""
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
    allow_local: bool,
    allow_fake_ip: bool,
) -> bool:
    if _is_always_forbidden_ip(decoded):
        return False
    if decoded.encapsulated:
        return allow_fake_ip and not _is_non_public_ip(decoded.addr)
    if allow_local and _is_allowed_explicit_local_ip(decoded):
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


def _is_canonical_ipv4(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != _IPV4_OCTET_COUNT:
        return False
    return all(_CANONICAL_IPV4_OCTET_RE.fullmatch(p) is not None and int(p) <= _MAX_IPV4_OCTET for p in parts)


def _is_non_canonical_ipv4_host(host: str) -> bool:
    """按 WHATWG URL 规范拦截八进制/十六进制/缩略 IPv4（如 `198.18.1`、`169.254.43518`）及纯数字/十六进制末段主机。"""
    if ":" in host:
        return False
    labels = host.split(".")
    if any(not lbl for lbl in labels):
        return True
    last = labels[-1]
    ends_in_number = (last.isascii() and last.isdigit()) or (_WHATWG_HEX_LABEL_RE.fullmatch(last) is not None)
    if not ends_in_number:
        return False
    return not _is_canonical_ipv4(host)


def is_explicit_local_host(raw_host: str) -> bool:
    """判断主机名是否为用户显式配置的本机/局域网私网主机（裸 IP 采用严格正向白名单，排除过渡封装地址与保留段）。"""
    host = _canonical_host(raw_host)
    if not host or host in _ALWAYS_BLOCKED_METADATA_HOSTS:
        return False
    decoded = _decode_ip(host)
    if decoded is not None:
        return _is_allowed_explicit_local_ip(decoded)
    if _is_non_canonical_ipv4_host(host):
        return False
    return host in _LOCAL_HOSTNAMES or host.endswith(_LOCAL_SUFFIXES) or "." not in host


def _is_rfc2606_test_host(host: str) -> bool:
    return host in _RFC2606_DOMAINS or host.endswith(_RFC2606_TLDS) or host.endswith(_RFC2606_DOMAIN_SUFFIXES)


def _check_resolved_ip(
    decoded: _DecodedIp,
    *,
    is_same_instance_host: bool,
    allow_tun_fake_ip: bool = False,
) -> None:
    if _is_always_forbidden_ip(decoded):
        solen_plugin.fail("blocked", "拒绝指向云元数据或链路本地保留地址的播放链接")
    if not _is_dialable_decoded_ip(decoded, allow_local=is_same_instance_host, allow_fake_ip=allow_tun_fake_ip):
        solen_plugin.fail("blocked", "拒绝指向非公网内网或回环地址的播放链接")


def _default_dns_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)
    except OSError as err:
        if _is_rfc2606_test_host(host):
            return []
        solen_plugin.fail("network", f"无法解析播放地址域名：{host}", cause=err)
    ips: list[str] = []
    for _fam, _kind, _proto, _canon, sockaddr in infos:
        raw_ip = str(sockaddr[0])
        if raw_ip not in ips:
            ips.append(raw_ip)
    if not ips and not _is_rfc2606_test_host(host):
        solen_plugin.fail("network", f"无法解析播放地址域名：{host}")
    return ips


def _check_stream_dns_records(
    host: str,
    *,
    is_same_instance_host: bool,
    dns_resolver: Callable[[str], Sequence[str]],
) -> None:
    resolved_addrs: list[_DecodedIp] = []
    for ip_str in dns_resolver(host):
        decoded = _decode_ip(ip_str)
        if decoded is None:
            continue
        if _is_always_forbidden_ip(decoded):
            solen_plugin.fail("blocked", "拒绝指向云元数据或链路本地保留地址的播放链接")
        if (decoded.encapsulated or not is_same_instance_host) and _is_hard_blocked_ssrf(decoded):
            solen_plugin.fail("blocked", "拒绝指向非公网内网或回环地址的播放链接")
        resolved_addrs.append(decoded)
    if resolved_addrs and not any(
        _is_dialable_decoded_ip(item, allow_local=is_same_instance_host, allow_fake_ip=True) for item in resolved_addrs
    ):
        solen_plugin.fail("blocked", "拒绝指向非公网内网或保留地址的播放链接")


def _check_stream_host(
    target: tuple[str, str, int],
    *,
    allowed_local_host: str,
    allowed_local_origin: tuple[str, str, int] | None,
    dns_resolver: Callable[[str], Sequence[str]] | None,
) -> None:
    scheme, host, port = target
    if not _VALID_HOST_RE.fullmatch(host):
        solen_plugin.fail("unsupported", "播放地址包含非法主机名字符")
    if host in _ALWAYS_BLOCKED_METADATA_HOSTS or _is_non_canonical_ipv4_host(host):
        solen_plugin.fail("blocked", "拒绝指向云元数据或非规范格式 IPv4 的播放链接")

    allow_host = _canonical_host(allowed_local_host)
    if allowed_local_origin is not None:
        o_scheme, o_host, o_port = allowed_local_origin
        norm_o_host = _canonical_host(o_host)
        is_same_instance_host = is_explicit_local_host(norm_o_host) and (scheme, host, port) == (
            o_scheme.lower(),
            norm_o_host,
            o_port,
        )
    else:
        is_same_instance_host = bool(allow_host and is_explicit_local_host(allow_host) and host == allow_host)

    decoded = _decode_ip(host)
    if decoded is not None:
        _check_resolved_ip(decoded, is_same_instance_host=is_same_instance_host)
        return

    if not is_same_instance_host and (host in _LOCAL_HOSTNAMES or host.endswith(_LOCAL_SUFFIXES) or "." not in host):
        solen_plugin.fail("blocked", "拒绝指向本机或内网主机名的播放链接")

    if dns_resolver is not None:
        _check_stream_dns_records(
            host,
            is_same_instance_host=is_same_instance_host,
            dns_resolver=dns_resolver,
        )


def is_public_poster_host(raw_host: str) -> bool:
    """判断海报图片主机名是否为允许代理访问的公网域名或公网 IP（拦截本机、私网与云元数据地址）。"""
    host = _canonical_host(raw_host)
    if not host or not _VALID_HOST_RE.fullmatch(host):
        return False
    if host in _ALWAYS_BLOCKED_METADATA_HOSTS or _is_non_canonical_ipv4_host(host):
        return False
    decoded = _decode_ip(host)
    if decoded is not None:
        return not decoded.encapsulated and not _is_always_forbidden_ip(decoded) and not _is_non_public_ip(decoded.addr)
    return not (host in _LOCAL_HOSTNAMES or host.endswith(_LOCAL_SUFFIXES) or "." not in host)


def validate_stream_url(
    raw_url: str,
    *,
    allowed_local_host: str = "",
    allowed_local_origin: tuple[str, str, int] | None = None,
    resolve_dns: bool = True,
    dns_resolver: Callable[[str], Sequence[str]] | None = None,
) -> str:
    """校验 `video.resolve` 输出的播放直链，仅允许无凭据 `http`/`https` 并拦截非公网 SSRF 目标。"""
    trimmed = raw_url.strip()
    if not trimmed or has_control_char(trimmed) or any(ch.isspace() for ch in trimmed):
        solen_plugin.fail("unsupported", "播放地址为空或包含非法字符")
    parsed = safe_urlsplit(trimmed)
    if parsed is None:
        solen_plugin.fail("unsupported", "播放地址 URL 格式无效")
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        solen_plugin.fail("unsupported", f"拒绝非 HTTP/HTTPS 播放协议：{scheme or 'unknown'}")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        solen_plugin.fail("blocked", "播放地址禁止内嵌用户名或密码")
    host = _canonical_host(parsed.hostname or "")
    if not host:
        solen_plugin.fail("unsupported", "播放地址缺少有效主机名")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        solen_plugin.fail("unsupported", "播放地址端口无效", cause=err)
    active_resolver = dns_resolver if dns_resolver is not None else (_default_dns_resolver if resolve_dns else None)
    _check_stream_host(
        (scheme, host, port),
        allowed_local_host=allowed_local_host,
        allowed_local_origin=allowed_local_origin,
        dns_resolver=active_resolver,
    )
    return trimmed


def _empty_headers() -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class HttpResponse:
    """单次只读 GET 响应。"""

    status: int
    headers: dict[str, str]
    body: bytes
    final_url: str = ""


@dataclass(frozen=True)
class HttpRequest:
    """单次只读 GET 请求。"""

    url: str
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = MAX_RESPONSE_BYTES
    secrets: tuple[str, ...] = ()


class VodTransport(Protocol):
    """可替换的视频目录只读传输层接口，便于离线单测。"""

    def get(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送只读 `GET` 请求并返回有界响应体。"""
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
    """识别系统默认未配置代理时传入的空串或空壳代理串（如 `http://`、`http://:`、`http://:0`）。"""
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
    """校验并解析代理 URL；空串或无主机空壳代理串安全回退为直连 `None`。"""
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


def _is_same_origin(url_a: str, url_b: str) -> bool:
    pa = safe_urlsplit(url_a)
    pb = safe_urlsplit(url_b)
    if pa is None or pb is None:
        return False
    try:
        port_a = pa.port or (443 if pa.scheme.lower() == "https" else 80)
        port_b = pb.port or (443 if pb.scheme.lower() == "https" else 80)
    except ValueError:
        return False
    return (
        pa.scheme.lower() == pb.scheme.lower()
        and _canonical_host(pa.hostname or "") == _canonical_host(pb.hostname or "")
        and port_a == port_b
    )


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            msg = "代理连接提前关闭"
            raise EOFError(msg)
        buf.extend(chunk)
    return bytes(buf)


def _resolve_socks5_local_ip(canon: str, *, allow_local: bool) -> bytes | None:
    infos: Sequence[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]] = ()
    with contextlib.suppress(OSError):
        infos = socket.getaddrinfo(canon, None, 0, socket.SOCK_STREAM)
    chosen_sock: tuple[socket.AddressFamily, str] | None = None
    for fam, _, _, _, sa in infos:
        ip_s = str(sa[0])
        decoded = _decode_ip(ip_s)
        if decoded is None:
            continue
        if _is_always_forbidden_ip(decoded):
            solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
        if (decoded.encapsulated or not allow_local) and _is_hard_blocked_ssrf(decoded):
            solen_plugin.fail("blocked", "拒绝公网影视域名解析至内网或本机回环地址")
        is_usable_local = allow_local and _is_allowed_explicit_local_ip(decoded)
        if chosen_sock is None and (is_usable_local or not _is_non_public_ip(decoded.addr)):
            chosen_sock = (fam, ip_s)
    if chosen_sock is None:
        return None
    fam, ip_s = chosen_sock
    if fam == socket.AF_INET:
        return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, ip_s)
    if fam == socket.AF_INET6:
        return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, ip_s)
    return None


def encode_socks5_addr(host: str, *, remote_dns: bool, allow_local: bool) -> bytes:
    """编码 SOCKS5 目标地址（拦截私网重绑定；本地仅返回 Fake-IP 时交由代理远端解析域名）。"""
    canon = _canonical_host(host)
    if _decode_ip(canon) is not None:
        _verify_dial_sockaddr_ip(canon, allow_local=allow_local, allow_fake_ip=False)
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, canon)
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, canon)
    if not remote_dns:
        local_wire = _resolve_socks5_local_ip(canon, allow_local=allow_local)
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


@dataclass(frozen=True)
class _DialCtx:
    timeout: float
    ctx: solen_plugin.Context | None


@dataclass(frozen=True)
class _TargetAddr:
    scheme: str
    host: str
    port: int


def _shutdown_socket_quietly(sock: socket.socket) -> None:
    """跨线程协作取消仅执行 `SHUT_RDWR`，严禁跨线程 `close()` 引发并发线程 fd 复用竞态。"""
    with contextlib.suppress(OSError):
        socket.socket.shutdown(sock, socket.SHUT_RDWR)


def _close_socket_quietly(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    with contextlib.suppress(OSError):
        sock.close()


def _verify_dial_sockaddr_ip(raw_ip_str: str, *, allow_local: bool, allow_fake_ip: bool) -> None:
    decoded = _decode_ip(raw_ip_str)
    if decoded is None:
        return
    if _is_always_forbidden_ip(decoded):
        solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
    if not _is_dialable_decoded_ip(decoded, allow_local=allow_local, allow_fake_ip=allow_fake_ip):
        solen_plugin.fail("blocked", "拒绝公网影视域名解析至内网或本机回环地址")


def _verify_proxy_dns_infos(
    infos: Sequence[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]],
    *,
    allow_local: bool,
) -> None:
    resolved_addrs: list[_DecodedIp] = []
    for _af, _socktype, _proto, _canon_name, sockaddr in infos:
        decoded = _decode_ip(str(sockaddr[0]))
        if decoded is None:
            continue
        if _is_always_forbidden_ip(decoded):
            solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
        if (decoded.encapsulated or not allow_local) and _is_hard_blocked_ssrf(decoded):
            solen_plugin.fail("blocked", "拒绝公网影视域名解析至内网或本机回环地址")
        resolved_addrs.append(decoded)
    if resolved_addrs and not any(
        _is_dialable_decoded_ip(a, allow_local=allow_local, allow_fake_ip=True) for a in resolved_addrs
    ):
        solen_plugin.fail("blocked", "拒绝公网影视域名解析至内网或非公网保留地址")


def preflight_proxy_target_host(host: str, ctx: solen_plugin.Context | None) -> None:
    """代理模式下预检目标主机：拦截域名重绑定至回环、RFC1918 内网或云元数据，不被本机 Fake-IP 误杀。"""
    if ctx is not None:
        ctx.check_cancelled()
    canon = _canonical_host(host)
    if canon in _ALWAYS_BLOCKED_METADATA_HOSTS or _is_non_canonical_ipv4_host(canon):
        solen_plugin.fail("blocked", "拒绝访问云元数据或非规范内网地址")
    allow_local = is_explicit_local_host(canon)
    if _decode_ip(canon) is not None:
        _verify_dial_sockaddr_ip(canon, allow_local=allow_local, allow_fake_ip=False)
        return
    try:
        infos = socket.getaddrinfo(canon, None, 0, socket.SOCK_STREAM)
    except OSError:
        return
    _verify_proxy_dns_infos(infos, allow_local=allow_local)


def select_dial_addrinfos(
    infos: Sequence[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]],
    *,
    allow_local: bool,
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
        if (decoded.encapsulated or not allow_local) and _is_hard_blocked_ssrf(decoded):
            solen_plugin.fail("blocked", "拒绝公网影视域名解析至内网或本机回环地址")
        if _is_dialable_decoded_ip(decoded, allow_local=allow_local, allow_fake_ip=allow_fake_ip):
            candidates.append((0 if allow_local else _dial_priority(decoded), entry))
    if not candidates:
        solen_plugin.fail("blocked", "拒绝公网影视域名解析至内网或非公网保留地址")
    candidates.sort(key=lambda pair: pair[0])
    return [entry for _, entry in candidates]


def _dial_single_sockaddr(
    entry: tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]],
    connect_timeout: float,
    dial: _DialCtx,
) -> socket.socket:
    af, socktype, proto, _canon, sockaddr = entry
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


def _connect_socket_cancellable(
    host: str, port: int, dial: _DialCtx, *, allow_local_override: bool = False
) -> socket.socket:
    """建立 TCP 连接并在 `connect()` 前绑定协作取消回调，防止慢源阻塞触发宿主强杀常驻进程。"""
    if dial.ctx is not None:
        dial.ctx.check_cancelled()
    connect_timeout = min(dial.timeout, DEFAULT_CONNECT_TIMEOUT)
    canon = _canonical_host(host)
    allow_local = allow_local_override or is_explicit_local_host(canon)
    lit_ip = _decode_ip(canon)
    if lit_ip is not None:
        _verify_dial_sockaddr_ip(canon, allow_local=allow_local, allow_fake_ip=False)
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:
        msg = f"无法解析主机地址：{host}"
        raise OSError(msg)
    selected_infos = select_dial_addrinfos(infos, allow_local=allow_local, allow_fake_ip=lit_ip is None)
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
    """在 TLS 握手前绑定 `SSLSocket` 取消回调，避免 `wrap_socket` detach 原 fd 后握手无法协作取消。"""
    ssl_sock: ssl.SSLSocket | None = None
    try:
        if ctx is not None:
            ctx.check_cancelled()
        ssl_sock = ssl_ctx.wrap_socket(
            raw_sock,
            server_hostname=server_hostname,
            do_handshake_on_connect=False,
        )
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


def _open_socks5(proxy: ParsedProxy, target: _TargetAddr, dial: _DialCtx) -> socket.socket:
    allow_target_local = is_explicit_local_host(target.host)
    preflight_proxy_target_host(target.host, dial.ctx)
    try:
        sock = _connect_socket_cancellable(proxy.host, proxy.port, dial, allow_local_override=True)
    except OSError as err:
        solen_plugin.fail("proxy", f"无法连接 SOCKS5 代理 {proxy.host}:{proxy.port}", cause=err)
    try:
        sock.settimeout(dial.timeout)
        _socks5_auth(sock, proxy)
        addr_part = encode_socks5_addr(
            target.host,
            remote_dns=proxy.scheme == "socks5h",
            allow_local=allow_target_local,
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


def _tunnel_over_http_proxy(
    p_ssl: ssl.SSLContext | None,
    target_ssl: ssl.SSLContext,
    proxy: ParsedProxy,
    target: _TargetAddr,
    dial: _DialCtx,
) -> ssl.SSLSocket:
    raw_ps = _connect_socket_cancellable(proxy.host, proxy.port, dial, allow_local_override=True)
    tunnel_sock: socket.socket = (
        _wrap_tls_cancellable(raw_ps, p_ssl, proxy.host, dial.ctx) if p_ssl is not None else raw_ps
    )
    label = "HTTPS" if p_ssl is not None else "HTTP"
    try:
        _send_http_connect(tunnel_sock, proxy, target, label)
        return _wrap_tls_cancellable(tunnel_sock, target_ssl, target.host, dial.ctx)
    except BaseException:
        _close_socket_quietly(tunnel_sock)
        raise


def _open_http_proxy_conn(
    target: _TargetAddr,
    proxy: ParsedProxy,
    dial: _DialCtx,
) -> tuple[http.client.HTTPConnection, str | None]:
    preflight_proxy_target_host(target.host, dial.ctx)
    ssl_ctx = ssl.create_default_context() if target.scheme == "https" else None
    p_ssl = ssl.create_default_context() if proxy.scheme == "https" else None
    proxy_headers = _proxy_basic_auth(proxy)
    try:
        if ssl_ctx is not None:
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                target.host, target.port, timeout=dial.timeout, context=ssl_ctx
            )
            conn.sock = _tunnel_over_http_proxy(p_ssl, ssl_ctx, proxy, target, dial)
            return conn, None
        raw_ps = _connect_socket_cancellable(proxy.host, proxy.port, dial, allow_local_override=True)
        if p_ssl is not None:
            conn = http.client.HTTPSConnection(proxy.host, proxy.port, timeout=dial.timeout, context=p_ssl)
            conn.sock = _wrap_tls_cancellable(raw_ps, p_ssl, proxy.host, dial.ctx)
        else:
            conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=dial.timeout)
            conn.sock = raw_ps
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


def _check_api_host_policy(canon_host: str) -> None:
    if not canon_host or not _VALID_HOST_RE.fullmatch(canon_host):
        solen_plugin.fail("unsupported", "影视接口地址包含非法主机名字符")
    if canon_host in _ALWAYS_BLOCKED_METADATA_HOSTS:
        solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
    if _is_non_canonical_ipv4_host(canon_host):
        solen_plugin.fail("blocked", "拒绝使用非规范数字格式 IPv4 或数字末段主机名的接口地址")
    lit_ip = _decode_ip(canon_host)
    if lit_ip is not None:
        if _is_always_forbidden_ip(lit_ip):
            solen_plugin.fail("blocked", "拒绝访问云元数据、链路本地或保留地址")
        if not _is_dialable_decoded_ip(lit_ip, allow_local=is_explicit_local_host(canon_host), allow_fake_ip=False):
            solen_plugin.fail("blocked", "拒绝使用非公网保留或过渡封装 IP 的接口地址")


def _validate_url(url: str, secret_values: Sequence[str]) -> tuple[str, str, int, str]:
    parsed = safe_urlsplit(url)
    if parsed is None:
        solen_plugin.fail("unsupported", f"影视接口地址格式无效：{redact_secrets(url, secret_values)}")
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("unsupported", f"不支持的影视接口地址：{redact_secrets(url, secret_values)}")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        solen_plugin.fail("other", "影视接口地址禁止内嵌用户名或密码")
    _check_api_host_policy(_canonical_host(host))
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        solen_plugin.fail("unsupported", "影视接口端口无效", cause=err)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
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
        return solen_plugin.PluginError("reset", "影视接口网络连接被对端断开（站点可能已停服或拒绝连接）")
    if isinstance(err, TimeoutError):
        if connect_phase:
            return solen_plugin.PluginError("unreachable", "连接影视接口超时")
        return solen_plugin.PluginError("network", f"读取影视接口响应超时：{msg}")
    return solen_plugin.PluginError("network", f"影视接口网络请求失败：{msg}")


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
            solen_plugin.fail("other", f"影视接口响应超出安全上限（{max_bytes} 字节）")
        chunks.append(chunk)
    return b"".join(chunks)


@dataclass(frozen=True)
class _GetHop:
    url: str
    headers: Mapping[str, str]
    proxy: ParsedProxy | None
    timeout: float
    max_bytes: int
    secret_values: Sequence[str]


class StdVodTransport:
    """基于 Python 标准库 `http.client` 与 `ssl` 的视频目录只读 GET 传输实现。"""

    def get(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送只读 GET 请求；仅允许同源或同主机 HTTP->HTTPS 重定向，防止凭据跨源泄露。"""
        proxy = parse_proxy_url(req.proxy)
        secret_values = (
            *req.secrets,
            proxy.username if proxy else "",
            proxy.password if proxy else "",
        )
        cur_url = req.url
        cur_headers = dict(req.headers)

        for _ in range(MAX_REDIRECTS + 1):
            if ctx is not None:
                ctx.check_cancelled()
            hop = _GetHop(cur_url, cur_headers, proxy, req.timeout, req.max_bytes, secret_values)
            resp = self._single_get(hop, ctx)
            loc = resp.headers.get("location", "").strip()
            if resp.status in REDIRECT_STATUSES and loc:
                next_url = safe_urljoin(cur_url, loc)
                if next_url is None:
                    solen_plugin.fail("unsupported", "影视接口重定向地址格式无效")
                if not is_safe_redirect(cur_url, next_url, has_secrets=bool(req.secrets)):
                    solen_plugin.fail("blocked", "拒绝跨源重定向以保护访问凭据安全")
                cur_url = next_url
                continue
            return resp
        return solen_plugin.fail("network", "影视接口 HTTP 重定向次数超出上限")

    @staticmethod
    def _single_get(hop: _GetHop, ctx: solen_plugin.Context | None) -> HttpResponse:
        scheme, host, port, path = _validate_url(hop.url, hop.secret_values)
        try:
            conn, proxy_auth = _open_connection(
                _TargetAddr(scheme, host, port),
                hop.proxy,
                _DialCtx(hop.timeout, ctx),
            )
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_err(err, hop.secret_values, connect_phase=True) from err

        if ctx is not None:
            sock = conn.sock
            if isinstance(sock, socket.socket):
                ctx.on_cancel(functools.partial(_shutdown_socket_quietly, sock))
        req_target = (
            hop.url if (hop.proxy is not None and scheme == "http" and hop.proxy.scheme in {"http", "https"}) else path
        )
        wire_headers = dict(hop.headers)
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
            body = b"" if status in REDIRECT_STATUSES else _read_bounded(resp, hop.max_bytes, ctx)
            return HttpResponse(status=status, headers=resp_headers, body=body, final_url=hop.url)
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_err(err, hop.secret_values, connect_phase=False) from err
        finally:
            with contextlib.suppress(Exception):
                conn.close()


def is_safe_redirect(cur_url: str, next_url: str, *, has_secrets: bool) -> bool:
    """校验重定向目标是否同源，或为无凭据请求在同主机标准端口上的 HTTP -> HTTPS 升级。"""
    if _is_same_origin(cur_url, next_url):
        return True
    if has_secrets:
        return False
    pa = safe_urlsplit(cur_url)
    pb = safe_urlsplit(next_url)
    if pa is None or pb is None:
        return False
    try:
        port_a = pa.port or 80
        port_b = pb.port or 443
    except ValueError:
        return False
    same_or_default_upgrade = (port_a == HTTP_DEFAULT_PORT and port_b == HTTPS_DEFAULT_PORT) or (port_a == port_b)
    return (
        pa.scheme.lower() == "http"
        and pb.scheme.lower() == "https"
        and _canonical_host(pa.hostname or "") == _canonical_host(pb.hostname or "")
        and same_or_default_upgrade
    )


HTTP_DEFAULT_PORT = 80
HTTPS_DEFAULT_PORT = 443

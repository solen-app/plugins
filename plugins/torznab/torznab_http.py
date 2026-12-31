"""Torznab 只读连接器纯标准库 HTTP/HTTPS 与代理传输层（仅允许 `GET`，全量脱敏 `apikey`）。"""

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
    from collections.abc import Mapping, Sequence

DEFAULT_TIMEOUT = 20.0
DEFAULT_CONNECT_TIMEOUT = 5.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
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

_APIKEY_QUERY_RE = re.compile(
    r"(?i)((?:api_?key|access_?token|token|passkey|key|auth|secret|password|passwd|pwd)=)[^&\s\"']+"
)
_AUTH_RE = re.compile(r"(?i)\b(Basic|Bearer|Token)\s+[^\s\"',;]+")
_URL_CREDS_RE = re.compile(r"://[^/\s?#]*@")
_NAT64_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")
_TUN_FAKE_IP_NETWORK = ipaddress.IPv4Network("198.18.0.0/15")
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
    """安全调用 `urllib.parse.urljoin`，捕获畸形 `Location` 引发的 `ValueError`。"""
    try:
        return urllib.parse.urljoin(base_url, ref_url)
    except ValueError:
        return None


def _canonical_host(raw_host: str) -> str:
    return raw_host.strip().lower().strip("[]").rstrip(".")


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = host.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        if addr.sixtofour is not None:
            return addr.sixtofour
        if addr.teredo is not None:
            server_ip, client_ip = addr.teredo
            return client_ip if _is_non_public_ip(client_ip) else server_ip
        if addr in _NAT64_NETWORK:
            return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def _is_non_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _is_canonical_ipv4(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != _IPV4_OCTET_COUNT:
        return False
    return all(_CANONICAL_IPV4_OCTET_RE.fullmatch(p) is not None and int(p) <= _MAX_IPV4_OCTET for p in parts)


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
    return not _is_canonical_ipv4(host)


def is_explicit_local_host(raw_host: str) -> bool:
    """判断主机名是否为用户显式配置的本机/局域网私网实例主机（排除公网域名与云元数据保留地址）。"""
    host = _canonical_host(raw_host)
    if not host or host in _ALWAYS_BLOCKED_METADATA_HOSTS or _is_non_canonical_ipv4_host(host):
        return False
    addr = _parse_ip(host)
    if addr is not None:
        if addr in _ALWAYS_BLOCKED_METADATA_IPS or addr.is_link_local:
            return False
        if isinstance(addr, ipaddress.IPv4Address) and addr in _TUN_FAKE_IP_NETWORK:
            return False
        return _is_non_public_ip(addr)
    return host in _LOCAL_HOSTNAMES or host.endswith(_LOCAL_SUFFIXES) or "." not in host


def has_control_char(text: str) -> bool:
    """判断字符串是否包含任何 Unicode 控制字符（与宿主 `char::is_control()` 一致）。"""
    return any(unicodedata.category(ch) == "Cc" for ch in text)


def clean_single_line_utf8(raw: object, max_bytes: int) -> str:
    """去除 Unicode 控制字符并折叠为单行文本，严格按 UTF-8 字节数安全截断。"""
    if raw is None or isinstance(raw, bool):
        return ""
    cleaned = "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in solen_plugin.clean_str(str(raw)))
    collapsed = " ".join(cleaned.split())
    encoded = collapsed.encode("utf-8")
    if len(encoded) <= max_bytes:
        return collapsed
    return encoded[:max_bytes].decode("utf-8", errors="ignore").rstrip()


def redact_secrets(text: str, secret_values: Sequence[str] = ()) -> str:
    """脱敏报错与日志中的 Torznab API Key、查询参数口令与 Authorization 头。"""
    cleaned = solen_plugin.clean_str(text)
    for raw in secret_values:
        item = raw.strip()
        if len(item) >= MIN_SECRET_REDACT_LEN:
            cleaned = cleaned.replace(item, "<redacted>")
            for encoded in (urllib.parse.quote(item, safe=""), urllib.parse.quote_plus(item)):
                if len(encoded) >= MIN_SECRET_REDACT_LEN:
                    cleaned = cleaned.replace(encoded, "<redacted>")
    cleaned = _APIKEY_QUERY_RE.sub(r"\1<redacted>", cleaned)
    cleaned = _AUTH_RE.sub(r"\1 <redacted>", cleaned)
    return _URL_CREDS_RE.sub("://<redacted>@", cleaned)


def _empty_headers() -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class HttpResponse:
    """单次 Torznab GET 响应。"""

    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class HttpRequest:
    """单次 Torznab 只读 GET 请求。"""

    url: str
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = MAX_RESPONSE_BYTES
    secrets: tuple[str, ...] = ()


class TorznabTransport(Protocol):
    """可替换的 Torznab 传输层接口，便于离线单测。"""

    def get(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送只读 `GET` 请求并返回有界 XML 响应体。"""
        ...


@dataclass(frozen=True)
class ParsedProxy:
    """经校验的代理配置。"""

    scheme: str
    host: str
    port: int
    username: str
    password: str


def parse_proxy_url(proxy_url: str) -> ParsedProxy | None:
    """校验并解析代理 URL。"""
    trimmed = proxy_url.strip()
    if not trimmed:
        return None
    try:
        parsed = urllib.parse.urlsplit(trimmed)
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("proxy", "代理地址或端口格式无效", cause=err)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "socks5", "socks5h"}:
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


def _socks5_addr(host: str, *, remote_dns: bool, allow_local: bool) -> bytes:
    canon = _canonical_host(host)
    if _parse_ip(canon) is not None:
        _verify_dial_sockaddr_ip(canon, allow_local=allow_local, allow_fake_ip=False)
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, canon)
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, canon)
    if not remote_dns:
        infos = socket.getaddrinfo(canon, None, type=socket.SOCK_STREAM)
        if infos:
            for _f, _, _, _, sa in infos:
                _verify_dial_sockaddr_ip(str(sa[0]), allow_local=allow_local, allow_fake_ip=True)
            fam, _, _, _, sockaddr = infos[0]
            ip_s = str(sockaddr[0])
            if fam == socket.AF_INET:
                return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, ip_s)
            if fam == socket.AF_INET6:
                return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, ip_s)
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


def _close_socket_quietly(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    with contextlib.suppress(OSError):
        sock.close()


def _verify_dial_sockaddr_ip(raw_ip_str: str, *, allow_local: bool, allow_fake_ip: bool) -> None:
    raw_ip = _parse_ip(raw_ip_str)
    if raw_ip is None:
        return
    if raw_ip in _ALWAYS_BLOCKED_METADATA_IPS or raw_ip.is_link_local:
        solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
    is_tun_fake_ip = allow_fake_ip and isinstance(raw_ip, ipaddress.IPv4Address) and raw_ip in _TUN_FAKE_IP_NETWORK
    if not allow_local and not is_tun_fake_ip and _is_non_public_ip(raw_ip):
        solen_plugin.fail("blocked", "拒绝公网 Torznab 域名解析至内网或本机回环地址")


def _preflight_proxy_target_host(host: str, ctx: solen_plugin.Context | None) -> None:
    if ctx is not None:
        ctx.check_cancelled()
    canon = _canonical_host(host)
    allow_local = is_explicit_local_host(canon)
    if _parse_ip(canon) is not None:
        _verify_dial_sockaddr_ip(canon, allow_local=allow_local, allow_fake_ip=False)
        return
    if allow_local:
        return
    try:
        infos = socket.getaddrinfo(canon, None, 0, socket.SOCK_STREAM)
    except OSError:
        return
    for _af, _socktype, _proto, _canon_name, sockaddr in infos:
        _verify_dial_sockaddr_ip(str(sockaddr[0]), allow_local=False, allow_fake_ip=True)


def _connect_socket_cancellable(
    host: str, port: int, dial: _DialCtx, *, allow_local_override: bool = False
) -> socket.socket:
    """建立 TCP 连接并在 `connect()` 前绑定协作取消回调，确保 `multiplex` 常驻线程池秒级响应取消。"""
    if dial.ctx is not None:
        dial.ctx.check_cancelled()
    connect_timeout = min(dial.timeout, DEFAULT_CONNECT_TIMEOUT)
    canon = _canonical_host(host)
    allow_local = allow_local_override or is_explicit_local_host(canon)
    allow_fake_ip = _parse_ip(canon) is None
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:
        msg = f"无法解析主机地址：{host}"
        raise OSError(msg)
    last_err: OSError | None = None
    for af, socktype, proto, _canon, sockaddr in infos:
        _verify_dial_sockaddr_ip(str(sockaddr[0]), allow_local=allow_local, allow_fake_ip=allow_fake_ip)
        if dial.ctx is not None:
            dial.ctx.check_cancelled()
        sock = socket.socket(af, socktype, proto)
        sock.settimeout(connect_timeout)
        if dial.ctx is not None:
            dial.ctx.on_cancel(functools.partial(_shutdown_torznab_sock, sock))
        try:
            sock.connect(sockaddr)
        except OSError as err:
            last_err = err
            _close_socket_quietly(sock)
            if dial.ctx is not None and dial.ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
        else:
            sock.settimeout(dial.timeout)
            return sock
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
        ssl_sock = ssl_ctx.wrap_socket(
            raw_sock,
            server_hostname=server_hostname,
            do_handshake_on_connect=False,
        )
        if ctx is not None:
            ctx.on_cancel(functools.partial(_shutdown_torznab_sock, ssl_sock))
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
    _preflight_proxy_target_host(target.host, dial.ctx)
    try:
        sock = _connect_socket_cancellable(proxy.host, proxy.port, dial, allow_local_override=True)
    except OSError as err:
        solen_plugin.fail("proxy", f"无法连接 SOCKS5 代理 {proxy.host}:{proxy.port}", cause=err)
    try:
        sock.settimeout(dial.timeout)
        _socks5_auth(sock, proxy)
        addr_part = _socks5_addr(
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
    _preflight_proxy_target_host(target.host, dial.ctx)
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


def _validate_url(url: str, secret_values: Sequence[str]) -> tuple[str, str, int, str]:
    parsed = safe_urlsplit(url)
    if parsed is None:
        solen_plugin.fail("unsupported", f"Torznab 地址格式无效：{redact_secrets(url, secret_values)}")
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("unsupported", f"不支持的 Torznab 地址：{redact_secrets(url, secret_values)}")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        solen_plugin.fail("other", "Torznab 接口地址禁止内嵌用户名或密码")
    canon_host = _canonical_host(host)
    if not canon_host or not _VALID_HOST_RE.fullmatch(canon_host):
        solen_plugin.fail("unsupported", "Torznab 接口地址包含非法主机名字符")
    if canon_host in _ALWAYS_BLOCKED_METADATA_HOSTS:
        solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
    if _is_non_canonical_ipv4_host(canon_host):
        solen_plugin.fail("blocked", "拒绝使用非规范数字格式 IPv4 或数字末段主机名的 Torznab 地址")
    lit_ip = _parse_ip(canon_host)
    if lit_ip is not None and (lit_ip in _ALWAYS_BLOCKED_METADATA_IPS or lit_ip.is_link_local):
        solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        solen_plugin.fail("unsupported", "Torznab 接口端口无效", cause=err)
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
        return solen_plugin.PluginError("reset", f"Torznab 连接被重置：{msg}")
    if isinstance(err, TimeoutError):
        if connect_phase:
            return solen_plugin.PluginError("unreachable", "连接 Torznab 实例超时")
        return solen_plugin.PluginError("network", f"读取 Torznab 响应超时：{msg}")
    return solen_plugin.PluginError("network", f"Torznab 网络请求失败：{msg}")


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
            solen_plugin.fail("other", f"Torznab 响应超出安全上限（{max_bytes} 字节）")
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


class StdTorznabTransport:
    """基于 Python 标准库 `http.client` 与 `ssl` 的 Torznab 只读 GET 传输实现。"""

    def get(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送只读 GET 请求；仅允许同源重定向，防止跨源泄露 API Key。"""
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
                    solen_plugin.fail("unsupported", "Torznab 重定向地址格式无效")
                if not _is_same_origin(cur_url, next_url):
                    solen_plugin.fail("blocked", "拒绝跨源重定向以保护 Torznab API Key 安全")
                cur_url = next_url
                continue
            return resp
        return solen_plugin.fail("network", "Torznab HTTP 重定向次数超出上限")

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
                ctx.on_cancel(functools.partial(_shutdown_torznab_sock, sock))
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
            return HttpResponse(status=status, headers=resp_headers, body=body)
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_err(err, hop.secret_values, connect_phase=False) from err
        finally:
            with contextlib.suppress(Exception):
                conn.close()


def _shutdown_torznab_sock(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        socket.socket.shutdown(sock, socket.SHUT_RDWR)

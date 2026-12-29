"""AWS Signature Version 4（SigV4）纯标准库 S3 请求头签名与预签名直链生成器。

严格遵循 RFC 3986 URI 编码、Canonical Query String 排序与 S3 `UNSIGNED-PAYLOAD` 规范，
支持 `auto`、`virtual-hosted` 与 `path-style` 三种寻址模式，兼容 AWS S3、Cloudflare R2、
阿里云 OSS、腾讯云 COS 与 MinIO。
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import ipaddress
import re
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from collections.abc import Sequence

AddressStyle = Literal["auto", "virtual-hosted", "path-style"]
ResolvedStyle = Literal["virtual-hosted", "path-style"]

AWS4_ALGORITHM = "AWS4-HMAC-SHA256"
S3_SERVICE = "s3"
UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
DEFAULT_PRESIGN_EXPIRES = 3600
MAX_PRESIGN_EXPIRES = 604800
VALID_ADDRESS_STYLES: frozenset[str] = frozenset({"auto", "virtual-hosted", "path-style"})

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HTTP_DEFAULT_PORT = 80
_HTTPS_DEFAULT_PORT = 443


@dataclass(frozen=True)
class S3EndpointConfig:
    """单个 S3 兼容存储桶连接参数（只读访问）。"""

    endpoint_url: str
    region: str
    bucket: str
    access_key_id: str
    secret_access_key: str
    address_style: AddressStyle = "auto"
    root_prefix: str = ""


def uri_encode(value: str, *, encode_slash: bool = True) -> str:
    """按 RFC 3986 编码字符串（仅保留 `A-Za-z0-9-_.~`，可选保留 `/`）。"""
    safe = "-_.~" if encode_slash else "/-_.~"
    return urllib.parse.quote(value, safe=safe, encoding="utf-8")


def canonical_query_string(params: Sequence[tuple[str, str]] | Mapping[str, str]) -> str:
    """按 AWS SigV4 规范编码并按 `(encoded_key, encoded_value)` 字典序拼接查询参数。"""
    pairs = list(params.items()) if isinstance(params, Mapping) else list(params)
    encoded = [(uri_encode(str(k), encode_slash=True), uri_encode(str(v), encode_slash=True)) for k, v in pairs]
    encoded.sort(key=lambda item: (item[0], item[1]))
    return "&".join(f"{k}={v}" for k, v in encoded)


def _is_ip_literal(host: str) -> bool:
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
    except ValueError:
        return False
    return True


def _is_virtual_host_bucket(bucket: str) -> bool:
    # 含点号的 bucket 在 HTTPS 下无法匹配通配符证书，须走 path-style。
    return bool(_DNS_LABEL_RE.fullmatch(bucket))


def resolve_address_style(endpoint_url: str, bucket: str, requested: AddressStyle) -> ResolvedStyle:
    """按端点类型、桶名合规性与用户配置确定最终寻址风格。"""
    if requested == "virtual-hosted":
        return "virtual-hosted"
    if requested == "path-style":
        return "path-style"
    parsed = urllib.parse.urlsplit(endpoint_url)
    host = (parsed.hostname or "").lower().rstrip(".")
    base_path = (parsed.path or "").strip("/")
    if (
        not host
        or host == "localhost"
        or host.endswith((".local", ".localhost", ".r2.cloudflarestorage.com"))
        or _is_ip_literal(host)
        or bool(base_path)
        or not _is_virtual_host_bucket(bucket)
    ):
        return "path-style"
    return "virtual-hosted"


def _format_host_header(scheme: str, host: str, port: int | None) -> str:
    wire_host = f"[{host}]" if ":" in host else host
    default_port = _HTTPS_DEFAULT_PORT if scheme == "https" else _HTTP_DEFAULT_PORT
    if port is None or port == default_port:
        return wire_host
    return f"{wire_host}:{port}"


def _encode_object_key_path(object_key: str) -> str:
    cleaned = object_key.lstrip("/")
    if not cleaned:
        return ""
    return "/".join(uri_encode(seg, encode_slash=True) for seg in cleaned.split("/"))


_VIRTUAL_HOST_SERVICE_PREFIXES: tuple[str, ...] = ("s3.", "s3-", "oss-", "cos.", "obs.", "nos-")
_MIN_SERVICE_HOST_DOTS = 2


def _host_already_has_bucket(raw_host: str, bucket_lower: str) -> bool:
    """仅当 Endpoint Host 已呈现 `<bucket>.<service-endpoint>` 形态时跳过重复前缀拼接。"""
    prefix = f"{bucket_lower}."
    if not raw_host.startswith(prefix):
        return False
    rest = raw_host[len(prefix) :]
    return rest.startswith(_VIRTUAL_HOST_SERVICE_PREFIXES) and rest.count(".") >= _MIN_SERVICE_HOST_DOTS


def build_request_target(cfg: S3EndpointConfig, object_key: str = "") -> tuple[str, str, str, str]:
    """计算目标请求的 `(scheme, host_header, canonical_uri, base_url_without_query)`。"""
    parsed = urllib.parse.urlsplit(cfg.endpoint_url)
    scheme = parsed.scheme.lower()
    raw_host = (parsed.hostname or "").strip().lower()
    port = parsed.port
    base_segs = [seg for seg in (parsed.path or "").split("/") if seg]
    style = resolve_address_style(cfg.endpoint_url, cfg.bucket, cfg.address_style)
    encoded_key = _encode_object_key_path(object_key)

    if style == "virtual-hosted":
        if base_segs:
            msg = "Virtual-Hosted 寻址模式不支持带路径前缀的 Endpoint URL，请改用 Path-Style"
            raise ValueError(msg)
        bucket_lower = cfg.bucket.lower()
        target_host = raw_host if _host_already_has_bucket(raw_host, bucket_lower) else f"{bucket_lower}.{raw_host}"
        host_header = _format_host_header(scheme, target_host, port)
        canonical_uri = f"/{encoded_key}" if encoded_key else "/"
    else:
        host_header = _format_host_header(scheme, raw_host, port)
        prefix_parts = [uri_encode(seg, encode_slash=True) for seg in base_segs]
        bucket_seg = uri_encode(cfg.bucket, encode_slash=True)
        path_parts = [*prefix_parts, bucket_seg]
        canonical_uri = "/" + "/".join(path_parts) + "/" + encoded_key if encoded_key else "/" + "/".join(path_parts)

    base_url = f"{scheme}://{host_header}{canonical_uri}"
    return scheme, host_header, canonical_uri, base_url


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def derive_signing_key(secret_access_key: str, date_stamp: str, region: str, service: str = S3_SERVICE) -> bytes:
    """按 AWS SigV4 四步 HMAC-SHA256 派生签名密钥。"""
    k_date = _hmac_sha256(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def _utc_now(now: dt.datetime | None) -> tuple[str, str]:
    current = now.astimezone(dt.UTC) if now is not None else dt.datetime.now(dt.UTC)
    return current.strftime("%Y%m%dT%H%M%SZ"), current.strftime("%Y%m%d")


def _normalize_header_value(value: str) -> str:
    return " ".join(value.strip().split())


@dataclass(frozen=True)
class SignRequestOptions:
    """`sign_headers` 的可选请求签名参数。"""

    method: str = "GET"
    object_key: str = ""
    query_params: Sequence[tuple[str, str]] = ()
    extra_headers: Mapping[str, str] | None = None
    payload_hash: str = UNSIGNED_PAYLOAD
    now: dt.datetime | None = None


def sign_headers(
    cfg: S3EndpointConfig,
    *,
    object_key: str = "",
    query_params: Sequence[tuple[str, str]] = (),
    extra_headers: Mapping[str, str] | None = None,
    now: dt.datetime | None = None,
) -> tuple[str, dict[str, str]]:
    """生成带 AWS SigV4 `Authorization` 头的完整 GET 请求 URL 与请求头映射。"""
    return sign_request(
        cfg,
        SignRequestOptions(
            method="GET",
            object_key=object_key,
            query_params=query_params,
            extra_headers=extra_headers,
            now=now,
        ),
    )


def sign_request(cfg: S3EndpointConfig, opts: SignRequestOptions) -> tuple[str, dict[str, str]]:
    """按 `SignRequestOptions` 计算 AWS SigV4 请求头签名并返回 `(full_url, headers)`。"""
    amz_date, date_stamp = _utc_now(opts.now)
    _, host_header, canonical_uri, base_url = build_request_target(cfg, opts.object_key)
    canon_query = canonical_query_string(opts.query_params)

    canonical_map: dict[str, str] = {
        "host": host_header,
        "x-amz-content-sha256": opts.payload_hash,
        "x-amz-date": amz_date,
    }
    wire_headers: dict[str, str] = {
        "Host": host_header,
        "x-amz-content-sha256": opts.payload_hash,
        "x-amz-date": amz_date,
    }
    if opts.extra_headers:
        for k, v in opts.extra_headers.items():
            lk = k.strip().lower()
            if lk in {"authorization", "host", "x-amz-date", "x-amz-content-sha256"}:
                continue
            canonical_map[lk] = _normalize_header_value(v)
            wire_headers[k] = v

    sorted_keys = sorted(canonical_map)
    canonical_headers = "".join(f"{k}:{canonical_map[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)

    canonical_request = (
        f"{opts.method.upper()}\n{canonical_uri}\n{canon_query}\n{canonical_headers}\n"
        f"{signed_headers}\n{opts.payload_hash}"
    )
    credential_scope = f"{date_stamp}/{cfg.region}/{S3_SERVICE}/aws4_request"
    req_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    string_to_sign = f"{AWS4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{req_hash}"
    signing_key = derive_signing_key(cfg.secret_access_key, date_stamp, cfg.region)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    wire_headers["Authorization"] = (
        f"{AWS4_ALGORITHM} Credential={cfg.access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    full_url = f"{base_url}?{canon_query}" if canon_query else base_url
    return full_url, wire_headers


def presign_get_url(
    cfg: S3EndpointConfig,
    *,
    object_key: str,
    expires: int = DEFAULT_PRESIGN_EXPIRES,
    extra_query: Sequence[tuple[str, str]] = (),
    now: dt.datetime | None = None,
) -> str:
    """生成短期 SigV4 Query Presigned GET 直链（零长期 Secret Key 外泄）。"""
    if not (1 <= expires <= MAX_PRESIGN_EXPIRES):
        msg = f"预签名有效期须在 1..{MAX_PRESIGN_EXPIRES} 秒之间，收到 {expires}"
        raise ValueError(msg)
    amz_date, date_stamp = _utc_now(now)
    _, host_header, canonical_uri, base_url = build_request_target(cfg, object_key)
    credential_scope = f"{date_stamp}/{cfg.region}/{S3_SERVICE}/aws4_request"

    query_pairs: list[tuple[str, str]] = [
        *extra_query,
        ("X-Amz-Algorithm", AWS4_ALGORITHM),
        ("X-Amz-Credential", f"{cfg.access_key_id}/{credential_scope}"),
        ("X-Amz-Date", amz_date),
        ("X-Amz-Expires", str(expires)),
        ("X-Amz-SignedHeaders", "host"),
    ]
    canon_query = canonical_query_string(query_pairs)
    canonical_request = f"GET\n{canonical_uri}\n{canon_query}\nhost:{host_header}\n\nhost\n{UNSIGNED_PAYLOAD}"
    req_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    string_to_sign = f"{AWS4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{req_hash}"
    signing_key = derive_signing_key(cfg.secret_access_key, date_stamp, cfg.region)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{base_url}?{canon_query}&X-Amz-Signature={signature}"

"""多源磁力搜索与 Torznab 统一协议驱动（Knaben / Torrents-CSV / ApiBay / Bangumi.moe / YTS / EZTV / RSS / Torznab）。"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

import solen_plugin
from torznab_http import (
    HTTP_FORBIDDEN,
    HTTP_NOT_FOUND,
    HTTP_OK,
    HTTP_TOO_MANY_REQUESTS,
    HTTP_UNAUTHORIZED,
    HttpRequest,
    HttpResponse,
    TorznabTransport,
    clean_single_line_utf8,
    has_control_char,
    safe_urlsplit,
)
from torznab_xml import (
    MAX_INT64,
    MAX_INT64_DIGITS,
    TorznabItem,
    extract_infohash_from_magnet,
    normalize_infohash,
    parse_caps_xml,
    parse_human_size,
    parse_pub_date_iso,
    parse_rss_or_caps_probe,
    parse_search_feed,
    parse_unix_timestamp_iso,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

USER_AGENT = "Solen-Magnet-Search/0.2.0"
DEFAULT_PAGE_LIMIT = 50
MAX_OFFSET = 10000
MAX_JSON_BYTES = 8 * 1024 * 1024
JACKETT_DEFAULT_PORT = 9117
PROWLARR_DEFAULT_PORT = 9696
JACKETT_ALL_TORZNAB_PATH = "/api/v2.0/indexers/all/results/torznab/api"

SUPPORTED_DRIVER_KINDS: frozenset[str] = frozenset(
    {
        "auto",
        "torznab",
        "rss",
        "knaben",
        "torrents_csv",
        "apibay",
        "bangumi_moe",
        "yts",
        "eztv",
    }
)

_SECRET_QUERY_KEYS: frozenset[str] = frozenset(
    {"apikey", "api_key", "access_token", "token", "passkey", "key", "auth", "secret", "password", "passwd", "pwd"}
)
_CATEGORY_MAP: dict[str, str] = {
    "movie": "2000",
    "movies": "2000",
    "tv": "5000",
    "series": "5000",
    "anime": "5070",
    "audio": "3000",
    "music": "3000",
    "books": "7000",
    "software": "4000",
    "pc": "4000",
}
_DEFAULT_DRIVER_TITLES: dict[str, str] = {
    "knaben": "Knaben",
    "torrents_csv": "Torrents-CSV",
    "apibay": "ApiBay",
    "bangumi_moe": "Bangumi.moe",
    "yts": "YTS Movies",
    "eztv": "EZTV",
}
_IMDB_QUERY_RE = re.compile(r"^tt([0-9]{5,10})$", re.IGNORECASE)
_CURSOR_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_XML_ACCEPT = "application/rss+xml, application/xml, text/xml, */*"
_JSON_ACCEPT = "application/json"


@dataclass(frozen=True)
class InstanceConfig:
    """规范化后的单条搜索源实例配置。"""

    kind: str
    api_url: str
    name: str
    credential: str


@dataclass(frozen=True)
class SearchQuery:
    """单次搜索请求参数。"""

    q: str
    cursor: str
    category: str
    sort: str
    proxy: str


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_dict(value: object) -> dict[str, object] | None:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else None


def _as_list(value: object) -> list[object]:
    if isinstance(value, list):
        return cast("list[object]", value)
    return []


def _opt_non_neg_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if 0 <= value <= MAX_INT64 else None
    if isinstance(value, str):
        trimmed = value.strip()
        if trimmed.isascii() and trimmed.isdigit():
            normalized = trimmed.lstrip("0") or "0"
            if len(normalized) > MAX_INT64_DIGITS:
                return None
            parsed = int(normalized)
            return parsed if 0 <= parsed <= MAX_INT64 else None
    return None


def _non_neg_int(value: object) -> int:
    parsed = _opt_non_neg_int(value)
    return parsed if parsed is not None else 0


def parse_offset_cursor(raw_cursor: str) -> int:
    """将十进制偏移量游标解析为有界非负整数。"""
    trimmed = raw_cursor.strip()
    if not trimmed:
        return 0
    if not trimmed.isascii() or not trimmed.isdigit():
        solen_plugin.fail("other", f"无效的分页游标：{raw_cursor!r}")
    offset = int(trimmed)
    if offset > MAX_OFFSET:
        solen_plugin.fail("other", f"分页偏移超出上限（{MAX_OFFSET}）")
    return offset


def resolve_category_param(raw_category: str) -> str:
    """将通用分类别名映射为标准 Torznab/Newznab 数字分类号。"""
    trimmed = raw_category.strip().lower()
    if not trimmed or trimmed == "all":
        return ""
    if trimmed in _CATEGORY_MAP:
        return _CATEGORY_MAP[trimmed]
    parts = [p.strip() for p in trimmed.split(",") if p.strip()]
    if parts and all(p.isascii() and p.isdigit() for p in parts):
        return ",".join(parts)
    return ""


def collect_instance_secrets(raw_url: str, credential: str) -> tuple[str, ...]:
    """收集显式凭据与 URL 查询参数中的敏感字段值，用于全链路错误脱敏。"""
    found: list[str] = []
    if credential.strip():
        found.append(credential.strip())
    parsed = safe_urlsplit(raw_url.strip())
    if parsed is not None and parsed.query:
        for key, val in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False):
            if key.lower() in _SECRET_QUERY_KEYS and val.strip():
                found.append(val.strip())
    return tuple(found)


def _normalize_torznab_path(raw_path: str, port: int | None) -> str:
    trimmed = raw_path.strip()
    if not trimmed or trimmed == "/" or trimmed.lower().rstrip("/") == "/ui/dashboard":
        return JACKETT_ALL_TORZNAB_PATH if port == JACKETT_DEFAULT_PORT else "/api"
    no_slash = trimmed.rstrip("/")
    lower = no_slash.lower()
    if lower.endswith("/results/torznab"):
        return f"{no_slash}/api"
    if lower.endswith("/api"):
        return no_slash
    return trimmed


def normalize_endpoint_url(
    raw_url: str,
    *,
    torznab_mode: bool,
) -> tuple[str, str, int | None, list[tuple[str, str]]]:
    """校验并拆分用户输入的接口地址，返回 `(base_url, lower_host, port, existing_query_params)`。"""
    trimmed = raw_url.strip()
    if not trimmed or has_control_char(trimmed):
        solen_plugin.fail("other", "接口地址为空或包含非法控制字符")
    parsed = safe_urlsplit(trimmed)
    if parsed is None:
        solen_plugin.fail("other", "接口地址 URL 格式无效")
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("other", "接口地址须以 http:// 或 https:// 开头")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        solen_plugin.fail("other", "请勿在接口地址中拼接用户名或密码")
    try:
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("other", "接口地址端口无效", cause=err)
    default_port = 443 if scheme == "https" else 80
    wire_host = f"[{host}]" if ":" in host else host
    netloc = wire_host if (port is None or port == default_port) else f"{wire_host}:{port}"
    path = _normalize_torznab_path(parsed.path, port) if torznab_mode else (parsed.path or "/")
    existing_params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)
    return f"{scheme}://{netloc}{path}", host.lower(), port, existing_params


def _append_query_params(
    base_url: str,
    existing: Sequence[tuple[str, str]],
    extra: Sequence[tuple[str, str]],
    *,
    credential: str = "",
) -> str:
    override_keys = {k.lower() for k, _ in extra}
    if credential.strip():
        override_keys.add("apikey")
    merged: list[tuple[str, str]] = [(k, v) for k, v in existing if k.lower() not in override_keys]
    merged.extend(extra)
    if credential.strip():
        merged.append(("apikey", credential.strip()))
    if not merged:
        return base_url
    return f"{base_url}?{urllib.parse.urlencode(merged)}"


def _detect_builtin_driver(host: str, path_lower: str) -> str | None:
    checks: tuple[tuple[bool, str], ...] = (
        (host == "api.knaben.org" or "knaben." in host, "knaben"),
        ("torrents-csv." in host or path_lower.endswith("/service/search"), "torrents_csv"),
        ("apibay." in host or path_lower.endswith("/q.php"), "apibay"),
        (host.endswith("bangumi.moe") or "/api/v2/torrent/search" in path_lower, "bangumi_moe"),
        ("yts." in host or host == "movies-api.accel.li" or path_lower.endswith("/list_movies.json"), "yts"),
        ("eztv" in host and "/api/get-torrents" in path_lower, "eztv"),
    )
    return next((driver for matched, driver in checks if matched), None)


def detect_effective_kind(inst: InstanceConfig) -> str:
    """识别实例使用的具体驱动类型；`kind='auto'` 时按 URL 特征与凭据自适应识别。"""
    raw_kind = inst.kind.strip().lower() or "auto"
    if raw_kind not in SUPPORTED_DRIVER_KINDS:
        solen_plugin.fail("other", f"不支持的搜索源类型：{inst.kind!r}")
    if raw_kind != "auto":
        return raw_kind

    parsed = safe_urlsplit(inst.api_url.strip())
    if parsed is None:
        return "torznab"
    host = (parsed.hostname or "").strip().lower()
    path_lower = parsed.path.lower()
    query_keys = {k.lower() for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)}
    try:
        port = parsed.port
    except ValueError:
        port = None

    builtin = _detect_builtin_driver(host, path_lower)
    if builtin is not None:
        return builtin
    if (
        inst.credential.strip()
        or "apikey" in query_keys
        or port in {JACKETT_DEFAULT_PORT, PROWLARR_DEFAULT_PORT}
        or "torznab" in path_lower
    ):
        return "torznab"
    if (
        path_lower.endswith(".xml")
        or "rss" in path_lower
        or query_keys & {"page", "keyword", "searchstr", "term"}
        or "{q}" in inst.api_url
    ):
        return "rss"
    return "auto"


def _parse_json_payload(raw_body: bytes, source_label: str) -> object:
    if len(raw_body) > MAX_JSON_BYTES:
        solen_plugin.fail("other", f"{source_label} JSON 响应超出体积上限（{MAX_JSON_BYTES} 字节）")
    try:
        return json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as err:
        return solen_plugin.fail("other", f"{source_label} 返回了无法解析的 JSON 响应", cause=err)


def _check_http_status(resp: HttpResponse, label: str) -> None:
    if resp.status in {HTTP_UNAUTHORIZED, HTTP_FORBIDDEN}:
        solen_plugin.fail("blocked", f"{label} 拒绝访问或鉴权失败（HTTP {resp.status}）")
    if resp.status == HTTP_NOT_FOUND:
        solen_plugin.fail("other", f"{label} 接口路径不存在（HTTP 404）")
    if resp.status == HTTP_TOO_MANY_REQUESTS:
        solen_plugin.fail("rate_limited", f"{label} 请求过于频繁（HTTP 429），请稍后重试")
    if resp.status != HTTP_OK:
        solen_plugin.fail("network", f"{label} 返回异常状态码 HTTP {resp.status}")


def _rss_query_param_name(host: str, path_lower: str) -> str:
    if "dmhy." in host or "acgnx." in host:
        return "keyword"
    if "mikanani." in host or "mikanime." in host or "/rss/search" in path_lower:
        return "searchstr"
    if host.endswith("acg.rip"):
        return "term"
    return "q"


def _build_rss_search_url(raw_api: str, query: str) -> str:
    trimmed = raw_api.strip()
    if "{q}" in trimmed:
        replaced = trimmed.replace("{q}", urllib.parse.quote(query, safe=""))
        normalize_endpoint_url(replaced, torznab_mode=False)
        return replaced
    base_url, host, _port, existing = normalize_endpoint_url(trimmed, torznab_mode=False)
    parsed_base = safe_urlsplit(base_url)
    path_lower = (parsed_base.path if parsed_base is not None else "").lower()
    param_key = _rss_query_param_name(host, path_lower)
    return _append_query_params(base_url, existing, ((param_key, query),))


def _search_torznab_or_auto(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    inst: InstanceConfig,
    sq: SearchQuery,
    secrets: tuple[str, ...],
) -> tuple[list[TorznabItem], str | None]:
    offset = parse_offset_cursor(sq.cursor)
    category = resolve_category_param(sq.category)
    base_url, _host, _port, existing = normalize_endpoint_url(inst.api_url, torznab_mode=True)
    params: list[tuple[str, str]] = [
        ("t", "search"),
        ("q", sq.q),
        ("offset", str(offset)),
        ("limit", str(DEFAULT_PAGE_LIMIT)),
    ]
    if category:
        params.append(("cat", category))
    search_url = _append_query_params(base_url, existing, params, credential=inst.credential)
    resp = transport.get(
        HttpRequest(
            url=search_url,
            headers={"User-Agent": USER_AGENT, "Accept": _XML_ACCEPT},
            proxy=sq.proxy,
            secrets=secrets,
        ),
        ctx=ctx,
    )
    if resp.status in {HTTP_UNAUTHORIZED, HTTP_FORBIDDEN}:
        solen_plugin.fail("blocked", f"Torznab API Key 无效或无权访问（HTTP {resp.status}）")
    _check_http_status(resp, "Torznab 搜索接口")
    feed = parse_search_feed(resp.body)
    next_offset = offset + feed.raw_item_count
    has_more = (
        feed.total is not None and feed.raw_item_count > 0 and next_offset < feed.total and next_offset <= MAX_OFFSET
    ) or (feed.total is None and feed.raw_item_count >= DEFAULT_PAGE_LIMIT and next_offset <= MAX_OFFSET)
    return list(feed.items), str(next_offset) if has_more else None


def _search_rss(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    inst: InstanceConfig,
    sq: SearchQuery,
    secrets: tuple[str, ...],
) -> tuple[list[TorznabItem], str | None]:
    if parse_offset_cursor(sq.cursor) > 0:
        return [], None
    search_url = _build_rss_search_url(inst.api_url, sq.q)
    resp = transport.get(
        HttpRequest(
            url=search_url,
            headers={"User-Agent": USER_AGENT, "Accept": _XML_ACCEPT},
            proxy=sq.proxy,
            secrets=secrets,
        ),
        ctx=ctx,
    )
    _check_http_status(resp, "RSS 搜索源")
    feed = parse_search_feed(resp.body)
    return list(feed.items), None


def _search_knaben(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    inst: InstanceConfig,
    sq: SearchQuery,
    secrets: tuple[str, ...],
) -> tuple[list[TorznabItem], str | None]:
    offset = parse_offset_cursor(sq.cursor)
    base_url, _host, _port, existing = normalize_endpoint_url(inst.api_url, torznab_mode=False)
    target_url = _append_query_params(base_url, existing, ())
    payload = json.dumps(
        {"query": sq.q, "size": DEFAULT_PAGE_LIMIT, "from": offset, "hide_unsafe": False},
        ensure_ascii=False,
    ).encode("utf-8")
    resp = transport.get(
        HttpRequest(
            url=target_url,
            method="POST",
            body=payload,
            headers={"User-Agent": USER_AGENT, "Accept": _JSON_ACCEPT, "Content-Type": "application/json"},
            proxy=sq.proxy,
            secrets=secrets,
        ),
        ctx=ctx,
    )
    _check_http_status(resp, "Knaben 搜索接口")
    doc = _as_dict(_parse_json_payload(resp.body, "Knaben"))
    if doc is None or not isinstance(doc.get("hits"), list):
        solen_plugin.fail("other", "Knaben 响应缺少 hits 数组")
    hits = _as_list(doc.get("hits"))
    items: list[TorznabItem] = []
    for raw_hit in hits:
        hit = _as_dict(raw_hit)
        if hit is None:
            continue
        title = clean_single_line_utf8(hit.get("title"), 512)
        infohash = normalize_infohash(_as_str(hit.get("hash"))) or extract_infohash_from_magnet(
            _as_str(hit.get("magnetUrl"))
        )
        if not title or infohash is None:
            continue
        seeders = _opt_non_neg_int(hit.get("seeders"))
        if seeders is None:
            seeders = _non_neg_int(hit.get("liveSeeders"))
        peers = _opt_non_neg_int(hit.get("peers"))
        if peers is None:
            peers = _non_neg_int(hit.get("livePeers"))
        items.append(
            TorznabItem(
                name=title,
                infohash=infohash,
                size=_non_neg_int(hit.get("bytes")),
                seeders=seeders,
                leechers=peers,
                published_at=parse_pub_date_iso(_as_str(hit.get("date"))),
            )
        )
    total_obj = _as_dict(doc.get("total"))
    total_val = _opt_non_neg_int(total_obj.get("value")) if total_obj is not None else None
    next_offset = offset + len(hits)
    has_more = (
        len(hits) > 0
        and next_offset <= MAX_OFFSET
        and (
            (total_val is not None and next_offset < total_val)
            or (total_val is None and len(hits) >= DEFAULT_PAGE_LIMIT)
        )
    )
    return items, str(next_offset) if has_more else None


def _search_torrents_csv(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    inst: InstanceConfig,
    sq: SearchQuery,
    secrets: tuple[str, ...],
) -> tuple[list[TorznabItem], str | None]:
    base_url, _host, _port, existing = normalize_endpoint_url(inst.api_url, torznab_mode=False)
    params: list[tuple[str, str]] = [("q", sq.q), ("size", str(DEFAULT_PAGE_LIMIT))]
    cursor = sq.cursor.strip()
    if cursor:
        if not _CURSOR_TOKEN_RE.fullmatch(cursor):
            solen_plugin.fail("other", f"无效的 Torrents-CSV 分页游标：{cursor!r}")
        params.append(("after", cursor))
    target_url = _append_query_params(base_url, existing, params)
    resp = transport.get(
        HttpRequest(
            url=target_url,
            headers={"User-Agent": USER_AGENT, "Accept": _JSON_ACCEPT},
            proxy=sq.proxy,
            secrets=secrets,
        ),
        ctx=ctx,
    )
    _check_http_status(resp, "Torrents-CSV 搜索接口")
    doc = _as_dict(_parse_json_payload(resp.body, "Torrents-CSV"))
    if doc is None or not isinstance(doc.get("torrents"), list):
        solen_plugin.fail("other", "Torrents-CSV 响应缺少 torrents 数组")
    rows = _as_list(doc.get("torrents"))
    items: list[TorznabItem] = []
    for raw_row in rows:
        row = _as_dict(raw_row)
        if row is None:
            continue
        title = clean_single_line_utf8(row.get("name"), 512)
        infohash = normalize_infohash(_as_str(row.get("infohash")))
        if not title or infohash is None:
            continue
        items.append(
            TorznabItem(
                name=title,
                infohash=infohash,
                size=_non_neg_int(row.get("size_bytes")),
                seeders=_non_neg_int(row.get("seeders")),
                leechers=_non_neg_int(row.get("leechers")),
                published_at=parse_unix_timestamp_iso(row.get("created_unix")),
            )
        )
    raw_next = doc.get("next")
    next_token = str(raw_next).strip() if isinstance(raw_next, (str, int)) and not isinstance(raw_next, bool) else ""
    has_next = bool(rows and next_token and _CURSOR_TOKEN_RE.fullmatch(next_token))
    return items, next_token if has_next else None


def _search_apibay(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    inst: InstanceConfig,
    sq: SearchQuery,
    secrets: tuple[str, ...],
) -> tuple[list[TorznabItem], str | None]:
    if parse_offset_cursor(sq.cursor) > 0:
        return [], None
    base_url, _host, _port, existing = normalize_endpoint_url(inst.api_url, torznab_mode=False)
    target_url = _append_query_params(base_url, existing, (("q", sq.q),))
    resp = transport.get(
        HttpRequest(
            url=target_url,
            headers={"User-Agent": USER_AGENT, "Accept": _JSON_ACCEPT},
            proxy=sq.proxy,
            secrets=secrets,
        ),
        ctx=ctx,
    )
    _check_http_status(resp, "ApiBay 搜索接口")
    parsed = _parse_json_payload(resp.body, "ApiBay")
    if not isinstance(parsed, list):
        solen_plugin.fail("other", "ApiBay 响应须为 JSON 数组")
    items: list[TorznabItem] = []
    for raw_row in cast("list[object]", parsed):
        row = _as_dict(raw_row)
        if row is None:
            continue
        infohash = normalize_infohash(_as_str(row.get("info_hash")))
        title = clean_single_line_utf8(row.get("name"), 512)
        if infohash is None or not title:
            continue
        num_files = _opt_non_neg_int(row.get("num_files"))
        items.append(
            TorznabItem(
                name=title,
                infohash=infohash,
                size=_non_neg_int(row.get("size")),
                seeders=_non_neg_int(row.get("seeders")),
                leechers=_non_neg_int(row.get("leechers")),
                files_count=num_files if (num_files is not None and num_files > 0) else None,
                published_at=parse_unix_timestamp_iso(row.get("added")),
            )
        )
    return items, None


def _search_bangumi_moe(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    inst: InstanceConfig,
    sq: SearchQuery,
    secrets: tuple[str, ...],
) -> tuple[list[TorznabItem], str | None]:
    offset = parse_offset_cursor(sq.cursor)
    page = (offset // DEFAULT_PAGE_LIMIT) + 1
    base_url, _host, _port, existing = normalize_endpoint_url(inst.api_url, torznab_mode=False)
    target_url = _append_query_params(base_url, existing, ())
    payload = json.dumps({"query": sq.q, "p": page}, ensure_ascii=False).encode("utf-8")
    resp = transport.get(
        HttpRequest(
            url=target_url,
            method="POST",
            body=payload,
            headers={"User-Agent": USER_AGENT, "Accept": _JSON_ACCEPT, "Content-Type": "application/json"},
            proxy=sq.proxy,
            secrets=secrets,
        ),
        ctx=ctx,
    )
    _check_http_status(resp, "Bangumi.moe 搜索接口")
    doc = _as_dict(_parse_json_payload(resp.body, "Bangumi.moe"))
    if doc is None or not isinstance(doc.get("torrents"), list):
        solen_plugin.fail("other", "Bangumi.moe 响应缺少 torrents 数组")
    rows = _as_list(doc.get("torrents"))
    items: list[TorznabItem] = []
    for raw_row in rows:
        row = _as_dict(raw_row)
        if row is None:
            continue
        title = clean_single_line_utf8(row.get("title"), 512)
        infohash = normalize_infohash(_as_str(row.get("infoHash"))) or extract_infohash_from_magnet(
            _as_str(row.get("magnet"))
        )
        if not title or infohash is None:
            continue
        items.append(
            TorznabItem(
                name=title,
                infohash=infohash,
                size=parse_human_size(row.get("size")),
                seeders=_non_neg_int(row.get("seeders")),
                leechers=_non_neg_int(row.get("leechers")),
                published_at=parse_pub_date_iso(_as_str(row.get("publish_time"))),
            )
        )
    page_count = _non_neg_int(doc.get("page_count"))
    next_offset = page * DEFAULT_PAGE_LIMIT
    has_more = bool(rows and page < page_count and next_offset <= MAX_OFFSET)
    return items, str(next_offset) if has_more else None


def _expand_yts_movie_torrents(movie: Mapping[str, object]) -> list[TorznabItem]:
    base_title = _as_str(movie.get("title_long")).strip() or _as_str(movie.get("title")).strip()
    if not base_title:
        return []
    expanded: list[TorznabItem] = []
    for raw_tor in _as_list(movie.get("torrents")):
        tor = _as_dict(raw_tor)
        if tor is None:
            continue
        infohash = normalize_infohash(_as_str(tor.get("hash")))
        if infohash is None:
            continue
        quality = _as_str(tor.get("quality")).strip()
        ttype = _as_str(tor.get("type")).strip()
        badge = " ".join(part for part in (quality, ttype, "YTS") if part)
        title = clean_single_line_utf8(f"{base_title} [{badge}]", 512)
        size = _non_neg_int(tor.get("size_bytes")) or parse_human_size(tor.get("size"))
        pub_iso = parse_unix_timestamp_iso(tor.get("date_uploaded_unix")) or parse_pub_date_iso(
            _as_str(tor.get("date_uploaded"))
        )
        expanded.append(
            TorznabItem(
                name=title,
                infohash=infohash,
                size=size,
                seeders=_non_neg_int(tor.get("seeds")),
                leechers=_non_neg_int(tor.get("peers")),
                published_at=pub_iso,
            )
        )
    return expanded


def _search_yts(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    inst: InstanceConfig,
    sq: SearchQuery,
    secrets: tuple[str, ...],
) -> tuple[list[TorznabItem], str | None]:
    offset = parse_offset_cursor(sq.cursor)
    page = (offset // DEFAULT_PAGE_LIMIT) + 1
    base_url, _host, _port, existing = normalize_endpoint_url(inst.api_url, torznab_mode=False)
    params = (("query_term", sq.q), ("limit", str(DEFAULT_PAGE_LIMIT)), ("page", str(page)))
    target_url = _append_query_params(base_url, existing, params)
    resp = transport.get(
        HttpRequest(
            url=target_url,
            headers={"User-Agent": USER_AGENT, "Accept": _JSON_ACCEPT},
            proxy=sq.proxy,
            secrets=secrets,
        ),
        ctx=ctx,
    )
    _check_http_status(resp, "YTS 搜索接口")
    doc = _as_dict(_parse_json_payload(resp.body, "YTS"))
    if doc is None or _as_str(doc.get("status")).lower() != "ok":
        solen_plugin.fail("other", "YTS 搜索接口返回非预期状态")
    data_obj = _as_dict(doc.get("data")) or {}
    movies = _as_list(data_obj.get("movies"))
    items: list[TorznabItem] = []
    for raw_movie in movies:
        movie = _as_dict(raw_movie)
        if movie is not None:
            items.extend(_expand_yts_movie_torrents(movie))
    movie_count = _non_neg_int(data_obj.get("movie_count"))
    next_offset = page * DEFAULT_PAGE_LIMIT
    has_more = bool(movies and next_offset < movie_count and next_offset <= MAX_OFFSET)
    return items, str(next_offset) if has_more else None


def _search_eztv(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    inst: InstanceConfig,
    sq: SearchQuery,
    secrets: tuple[str, ...],
) -> tuple[list[TorznabItem], str | None]:
    matched_imdb = _IMDB_QUERY_RE.fullmatch(sq.q.strip())
    if matched_imdb is None:
        return [], None
    offset = parse_offset_cursor(sq.cursor)
    page = (offset // DEFAULT_PAGE_LIMIT) + 1
    base_url, _host, _port, existing = normalize_endpoint_url(inst.api_url, torznab_mode=False)
    params = (("imdb_id", matched_imdb.group(1)), ("limit", str(DEFAULT_PAGE_LIMIT)), ("page", str(page)))
    target_url = _append_query_params(base_url, existing, params)
    resp = transport.get(
        HttpRequest(
            url=target_url,
            headers={"User-Agent": USER_AGENT, "Accept": _JSON_ACCEPT},
            proxy=sq.proxy,
            secrets=secrets,
        ),
        ctx=ctx,
    )
    _check_http_status(resp, "EZTV 搜索接口")
    doc = _as_dict(_parse_json_payload(resp.body, "EZTV"))
    if doc is None:
        solen_plugin.fail("other", "EZTV 响应格式无效")
    rows = _as_list(doc.get("torrents"))
    items: list[TorznabItem] = []
    for raw_row in rows:
        row = _as_dict(raw_row)
        if row is None:
            continue
        title = clean_single_line_utf8(row.get("title") or row.get("filename"), 512)
        infohash = normalize_infohash(_as_str(row.get("hash"))) or extract_infohash_from_magnet(
            _as_str(row.get("magnet_url"))
        )
        if not title or infohash is None:
            continue
        items.append(
            TorznabItem(
                name=title,
                infohash=infohash,
                size=_non_neg_int(row.get("size_bytes")),
                seeders=_non_neg_int(row.get("seeds")),
                leechers=_non_neg_int(row.get("peers")),
                published_at=parse_unix_timestamp_iso(row.get("date_released_unix")),
            )
        )
    total_count = _non_neg_int(doc.get("torrents_count"))
    next_offset = page * DEFAULT_PAGE_LIMIT
    has_more = bool(rows and next_offset < total_count and next_offset <= MAX_OFFSET)
    return items, str(next_offset) if has_more else None


def execute_source_search(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    inst: InstanceConfig,
    sq: SearchQuery,
    secrets: tuple[str, ...],
) -> tuple[list[TorznabItem], str | None]:
    """按实例驱动类型分发搜索请求并返回 `(items, next_cursor)`。"""
    driver = detect_effective_kind(inst)
    handlers = {
        "torznab": _search_torznab_or_auto,
        "auto": _search_torznab_or_auto,
        "rss": _search_rss,
        "knaben": _search_knaben,
        "torrents_csv": _search_torrents_csv,
        "apibay": _search_apibay,
        "bangumi_moe": _search_bangumi_moe,
        "yts": _search_yts,
        "eztv": _search_eztv,
    }
    return handlers[driver](transport, ctx, inst, sq, secrets)


@dataclass(frozen=True)
class _ProbeRequest:
    inst: InstanceConfig
    proxy: str
    secrets: tuple[str, ...]


def _probe_torznab_or_auto(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    probe: _ProbeRequest,
    *,
    strict_caps: bool,
) -> str:
    base_url, _host, _port, existing = normalize_endpoint_url(probe.inst.api_url, torznab_mode=True)
    caps_url = _append_query_params(base_url, existing, (("t", "caps"),), credential=probe.inst.credential)
    resp = transport.get(
        HttpRequest(
            url=caps_url,
            headers={"User-Agent": USER_AGENT, "Accept": _XML_ACCEPT},
            proxy=probe.proxy,
            secrets=probe.secrets,
        ),
        ctx=ctx,
    )
    if resp.status in {HTTP_UNAUTHORIZED, HTTP_FORBIDDEN}:
        solen_plugin.fail("blocked", f"Torznab 鉴权失败（HTTP {resp.status}），请检查 API Key")
    if resp.status == HTTP_NOT_FOUND:
        solen_plugin.fail("other", "Torznab 接口路径不存在（HTTP 404），请确认地址")
    if resp.status != HTTP_OK:
        solen_plugin.fail("network", f"Torznab 实例返回异常状态码 HTTP {resp.status}")
    if strict_caps:
        return parse_caps_xml(resp.body).server_title
    return parse_rss_or_caps_probe(resp.body)


def _probe_rss(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    probe: _ProbeRequest,
) -> str:
    probe_url = _build_rss_search_url(probe.inst.api_url, "1080p")
    resp = transport.get(
        HttpRequest(
            url=probe_url,
            headers={"User-Agent": USER_AGENT, "Accept": _XML_ACCEPT},
            proxy=probe.proxy,
            secrets=probe.secrets,
        ),
        ctx=ctx,
    )
    _check_http_status(resp, "RSS 搜索源")
    return parse_rss_or_caps_probe(resp.body)


def probe_source_instance(
    transport: TorznabTransport,
    ctx: solen_plugin.Context,
    inst: InstanceConfig,
    proxy: str,
    secrets: tuple[str, ...],
) -> str:
    """对任意类型搜索源执行轻量连通性与鉴权探活，返回服务端自报标题（无则空串）。"""
    driver = detect_effective_kind(inst)
    probe = _ProbeRequest(inst=inst, proxy=proxy, secrets=secrets)
    if driver == "torznab":
        return _probe_torznab_or_auto(transport, ctx, probe, strict_caps=True)
    if driver == "auto":
        return _probe_torznab_or_auto(transport, ctx, probe, strict_caps=False)
    if driver == "rss":
        return _probe_rss(transport, ctx, probe)

    probe_sq = SearchQuery(
        q="tt0944947" if driver == "eztv" else "ubuntu",
        cursor="",
        category="",
        sort="",
        proxy=proxy,
    )
    execute_source_search(transport, ctx, inst, probe_sq, secrets)
    return _DEFAULT_DRIVER_TITLES.get(driver, "")

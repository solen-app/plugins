"""Solen 官方零内置站点 Torznab 标准协议搜索连接器（协议第 3 版 `provides.torrent`）。"""

from __future__ import annotations

import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING

import solen_plugin
from torznab_http import (
    HTTP_FORBIDDEN,
    HTTP_NOT_FOUND,
    HTTP_OK,
    HTTP_TOO_MANY_REQUESTS,
    HTTP_UNAUTHORIZED,
    HttpRequest,
    StdTorznabTransport,
    TorznabTransport,
    clean_single_line_utf8,
    has_control_char,
    redact_secrets,
    safe_urlsplit,
)
from torznab_xml import TorznabItem, parse_caps_xml, parse_search_feed

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

PLUGIN_ID = "torznab"
MANIFEST_PATH = Path(__file__).resolve().parent / "plugin.json"
USER_AGENT = "Solen-Torznab-Plugin/0.1.1"
DEFAULT_PAGE_LIMIT = 50
MAX_OFFSET = 10000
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


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_dict(value: object) -> dict[str, object]:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else {}


def _effective_proxy(req: Mapping[str, object], ctx: solen_plugin.Context) -> str:
    raw = req.get("proxy")
    return raw.strip() if isinstance(raw, str) else ctx.proxy


def _normalize_api_url(raw_url: str) -> tuple[str, list[tuple[str, str]]]:
    """校验并拆分用户输入的 Torznab API 地址，保留其基础路径与已有非冲突查询参数。"""
    trimmed = raw_url.strip()
    if not trimmed or has_control_char(trimmed):
        solen_plugin.fail("other", "Torznab 接口地址为空或包含非法字符")
    parsed = safe_urlsplit(trimmed)
    if parsed is None:
        solen_plugin.fail("other", "Torznab 接口地址 URL 格式无效")
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("other", "Torznab 接口地址须以 http:// 或 https:// 开头")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        solen_plugin.fail("other", "请勿在接口地址中拼接用户名或密码")
    try:
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("other", "Torznab 接口地址端口无效", cause=err)
    default_port = 443 if scheme == "https" else 80
    wire_host = f"[{host}]" if ":" in host else host
    netloc = wire_host if (port is None or port == default_port) else f"{wire_host}:{port}"
    path = parsed.path or "/api"
    existing_params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)
    base_url = f"{scheme}://{netloc}{path}"
    return base_url, existing_params


def _build_torznab_url(
    raw_api: str,
    *,
    api_key: str,
    params: Sequence[tuple[str, str]],
) -> tuple[str, tuple[str, ...]]:
    base_url, existing = _normalize_api_url(raw_api)
    override_keys = {k.lower() for k, _ in params}
    if api_key.strip():
        override_keys.add("apikey")
    merged: list[tuple[str, str]] = [(k, v) for k, v in existing if k.lower() not in override_keys]
    merged.extend(params)
    secret_values: list[str] = []
    for k, v in existing:
        if k.lower() in _SECRET_QUERY_KEYS and v.strip():
            secret_values.append(v.strip())
    if api_key.strip():
        merged.append(("apikey", api_key.strip()))
        secret_values.append(api_key.strip())
    query = urllib.parse.urlencode(merged)
    return f"{base_url}?{query}", tuple(secret_values)


def _extract_instance_fields(req: Mapping[str, object]) -> tuple[str, str, str]:
    raw_instance = _as_dict(req.get("instance"))
    fields = _as_dict(raw_instance.get("fields")) if "fields" in raw_instance else raw_instance
    if not fields:
        fields = _as_dict(req.get("fields"))
    api_url = _as_str(fields.get("api")).strip()
    name = _as_str(fields.get("name")).strip()
    api_key = _as_str(fields.get("api_key")).strip()
    return api_url, name, api_key


def _parse_offset_cursor(raw_cursor: str) -> int:
    trimmed = raw_cursor.strip()
    if not trimmed:
        return 0
    if not trimmed.isascii() or not trimmed.isdigit():
        solen_plugin.fail("other", f"无效的 Torznab 分页游标：{raw_cursor!r}")
    offset = int(trimmed)
    if offset > MAX_OFFSET:
        solen_plugin.fail("other", f"Torznab 分页偏移超出上限（{MAX_OFFSET}）")
    return offset


def _resolve_category_param(raw_category: str) -> str:
    trimmed = raw_category.strip().lower()
    if not trimmed or trimmed == "all":
        return ""
    if trimmed in _CATEGORY_MAP:
        return _CATEGORY_MAP[trimmed]
    parts = [p.strip() for p in trimmed.split(",") if p.strip()]
    if parts and all(p.isascii() and p.isdigit() for p in parts):
        return ",".join(parts)
    return ""


def _dedupe_and_sort(items: Sequence[TorznabItem], sort_mode: str) -> list[TorznabItem]:
    by_hash: dict[str, TorznabItem] = {}
    order: list[str] = []
    for item in items:
        existing = by_hash.get(item.infohash)
        if existing is None:
            by_hash[item.infohash] = item
            order.append(item.infohash)
        elif (item.seeders, item.size) > (existing.seeders, existing.size):
            by_hash[item.infohash] = item

    deduped = [by_hash[h] for h in order]
    normalized_sort = sort_mode.strip().lower()
    if normalized_sort in {"seeders", "seeds"}:
        deduped.sort(key=lambda it: (it.seeders, it.leechers, it.size), reverse=True)
    elif normalized_sort == "size":
        deduped.sort(key=lambda it: (it.size, it.seeders), reverse=True)
    elif normalized_sort in {"date", "newest", "published_at"}:
        deduped.sort(key=lambda it: (it.published_at or "", it.seeders), reverse=True)
    return deduped


def _item_to_wire(item: TorznabItem) -> dict[str, object]:
    safe_name = clean_single_line_utf8(item.name, 512) or item.infohash
    out: dict[str, object] = {
        "name": safe_name,
        "infohash": item.infohash,
        "size": item.size,
        "seeders": item.seeders,
        "leechers": item.leechers,
    }
    if item.files_count is not None:
        out["files_count"] = item.files_count
    if item.published_at is not None:
        out["published_at"] = item.published_at
    return out


class TorznabService:
    """零内置站点 Torznab 标准协议搜索服务。"""

    def __init__(self, transport_factory: Callable[[], TorznabTransport] = StdTorznabTransport) -> None:
        """注入可替换的只读 HTTP 传输层工厂。"""
        self._transport = transport_factory()

    def handle_validate_instance(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """调用 `?t=caps` 校验 Torznab 实例有效性并返回默认实例名称。"""
        api_url, custom_name, api_key = _extract_instance_fields(req)
        effective_proxy = _effective_proxy(req, ctx)
        all_secrets: tuple[str, ...] = (api_key,) if api_key else ()
        try:
            caps_url, all_secrets = _build_torznab_url(api_url, api_key=api_key, params=(("t", "caps"),))
            resp = self._transport.get(
                HttpRequest(
                    url=caps_url,
                    headers={"User-Agent": USER_AGENT, "Accept": "application/xml, application/rss+xml, text/xml"},
                    proxy=effective_proxy,
                    secrets=all_secrets,
                ),
                ctx=ctx,
            )
            if resp.status in {HTTP_UNAUTHORIZED, HTTP_FORBIDDEN}:
                return {"ok": False, "reason": f"Torznab 鉴权失败（HTTP {resp.status}），请检查 API Key"}
            if resp.status == HTTP_NOT_FOUND:
                return {"ok": False, "reason": "Torznab 接口路径不存在（HTTP 404），请确认地址"}
            if resp.status != HTTP_OK:
                return {"ok": False, "reason": f"Torznab 实例返回异常状态码 HTTP {resp.status}"}
            caps = parse_caps_xml(resp.body)
        except solen_plugin.CancelledError:
            raise
        except solen_plugin.PluginError as err:
            if err.kind == "cancelled":
                raise
            reason = clean_single_line_utf8(redact_secrets(err.detail, all_secrets), 256) or "Torznab 实例校验失败"
            return {"ok": False, "reason": reason}

        parsed_api = safe_urlsplit(api_url)
        host_fallback = (parsed_api.hostname if parsed_api is not None else None) or "Torznab"
        final_name = (
            clean_single_line_utf8(custom_name, 128)
            or clean_single_line_utf8(caps.server_title, 128)
            or clean_single_line_utf8(host_fallback, 128)
            or "Torznab"
        )
        return {"ok": True, "name": final_name}

    def handle_search(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """向用户配置的 Torznab 实例发起标准 `?t=search` 查询并返回去重排序后的种子列表。"""
        api_url, _name, api_key = _extract_instance_fields(req)
        if not api_url:
            solen_plugin.fail("other", "缺少 Torznab 实例接口地址")
        query = _as_str(req.get("q")).strip()
        if not query:
            return {"torrents": []}
        offset = _parse_offset_cursor(_as_str(req.get("cursor")))
        category = _resolve_category_param(_as_str(req.get("category")))
        sort_mode = _as_str(req.get("sort"))

        params: list[tuple[str, str]] = [
            ("t", "search"),
            ("q", query),
            ("offset", str(offset)),
            ("limit", str(DEFAULT_PAGE_LIMIT)),
        ]
        if category:
            params.append(("cat", category))

        search_url, secret_values = _build_torznab_url(api_url, api_key=api_key, params=params)
        resp = self._transport.get(
            HttpRequest(
                url=search_url,
                headers={"User-Agent": USER_AGENT, "Accept": "application/rss+xml, application/xml, text/xml"},
                proxy=_effective_proxy(req, ctx),
                secrets=secret_values,
            ),
            ctx=ctx,
        )
        if resp.status in {HTTP_UNAUTHORIZED, HTTP_FORBIDDEN}:
            solen_plugin.fail("blocked", f"Torznab API Key 无效或无权访问（HTTP {resp.status}）")
        if resp.status == HTTP_TOO_MANY_REQUESTS:
            solen_plugin.fail("rate_limited", "Torznab 实例请求过于频繁（HTTP 429），请稍后重试")
        if resp.status != HTTP_OK:
            solen_plugin.fail("network", f"Torznab 搜索接口返回 HTTP {resp.status}")

        try:
            feed = parse_search_feed(resp.body)
        except solen_plugin.PluginError as err:
            raise solen_plugin.PluginError(
                err.kind,
                redact_secrets(err.detail, secret_values),
                reason=err.reason,
                account_id=err.account_id,
            ) from err
        torrents = _dedupe_and_sort(feed.items, sort_mode)
        out: dict[str, object] = {"torrents": [_item_to_wire(item) for item in torrents]}

        next_offset = offset + feed.raw_item_count
        has_more = (
            feed.total is not None
            and feed.raw_item_count > 0
            and next_offset < feed.total
            and next_offset <= MAX_OFFSET
        ) or (feed.total is None and feed.raw_item_count >= DEFAULT_PAGE_LIMIT and next_offset <= MAX_OFFSET)
        if has_more:
            out["next"] = str(next_offset)
        return out


def create_plugin(
    transport_factory: Callable[[], TorznabTransport] = StdTorznabTransport,
) -> tuple[solen_plugin.Plugin, TorznabService]:
    """装配并返回 Torznab 协议 3 插件实例与服务对象。"""
    app = solen_plugin.Plugin.from_manifest(MANIFEST_PATH)
    svc = TorznabService(transport_factory)
    app.on_hello(lambda _ctx: None)
    app.register("torrent.validate_instance", svc.handle_validate_instance)
    app.register("torrent.search", svc.handle_search)
    return app, svc


plugin, service = create_plugin()


if __name__ == "__main__":
    plugin.run()

"""Solen 官方磁力聚合搜索与 Torznab 连接器（协议第 3 版 `provides.torrent`）。"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import solen_plugin
from torznab_http import (
    StdTorznabTransport,
    TorznabTransport,
    clean_single_line_utf8,
    redact_secrets,
    safe_urlsplit,
)
from torznab_sources import (
    DEFAULT_PAGE_LIMIT,
    MAX_OFFSET,
    USER_AGENT,
    InstanceConfig,
    SearchQuery,
    collect_instance_secrets,
    execute_source_search,
    parse_offset_cursor,
    probe_source_instance,
    resolve_category_param,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from torznab_xml import TorznabItem

PLUGIN_ID = "torznab"
MANIFEST_PATH = Path(__file__).resolve().parent / "plugin.json"

__all__ = [
    "DEFAULT_PAGE_LIMIT",
    "MANIFEST_PATH",
    "MAX_OFFSET",
    "PLUGIN_ID",
    "USER_AGENT",
    "TorznabService",
    "create_plugin",
    "parse_offset_cursor",
    "plugin",
    "resolve_category_param",
    "service",
]


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_dict(value: object) -> dict[str, object]:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else {}


def _effective_proxy(req: Mapping[str, object], ctx: solen_plugin.Context) -> str:
    raw = req.get("proxy")
    return raw.strip() if isinstance(raw, str) else ctx.proxy


def _extract_instance_config(req: Mapping[str, object]) -> InstanceConfig:
    raw_instance = _as_dict(req.get("instance"))
    fields = _as_dict(raw_instance.get("fields")) if "fields" in raw_instance else raw_instance
    if not fields:
        fields = _as_dict(req.get("fields"))
    return InstanceConfig(
        kind=_as_str(fields.get("kind")).strip().lower() or "auto",
        api_url=_as_str(fields.get("api")).strip(),
        name=_as_str(fields.get("name")).strip(),
        credential=_as_str(fields.get("api_key")).strip(),
    )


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
    """多源磁力聚合搜索与 Torznab 协议服务。"""

    def __init__(self, transport_factory: Callable[[], TorznabTransport] = StdTorznabTransport) -> None:
        """注入可替换的只读 HTTP 传输层工厂。"""
        self._transport = transport_factory()

    def handle_validate_instance(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """对预置或用户自定义搜索源执行轻量连通性与鉴权探活，并返回默认实例名称。"""
        inst = _extract_instance_config(req)
        effective_proxy = _effective_proxy(req, ctx)
        all_secrets = collect_instance_secrets(inst.api_url, inst.credential)
        try:
            detected_title = probe_source_instance(self._transport, ctx, inst, effective_proxy, all_secrets)
        except solen_plugin.CancelledError:
            raise
        except solen_plugin.PluginError as err:
            if err.kind == "cancelled":
                raise
            reason = clean_single_line_utf8(redact_secrets(err.detail, all_secrets), 256) or "搜索源实例校验失败"
            return {"ok": False, "reason": reason}

        parsed_api = safe_urlsplit(inst.api_url)
        host_fallback = (parsed_api.hostname if parsed_api is not None else None) or "Torznab"
        final_name = (
            clean_single_line_utf8(inst.name, 128)
            or clean_single_line_utf8(detected_title, 128)
            or clean_single_line_utf8(host_fallback, 128)
            or "Torznab"
        )
        return {"ok": True, "name": final_name}

    def handle_search(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """向搜索源实例发起关键词查询并返回规范化、按 `infohash` 去重排序后的种子列表。"""
        inst = _extract_instance_config(req)
        if not inst.api_url:
            solen_plugin.fail("other", "缺少搜索源接口地址")
        query = _as_str(req.get("q")).strip()
        if not query:
            return {"torrents": []}

        sq = SearchQuery(
            q=query,
            cursor=_as_str(req.get("cursor")),
            category=_as_str(req.get("category")),
            sort=_as_str(req.get("sort")),
            proxy=_effective_proxy(req, ctx),
        )
        all_secrets = collect_instance_secrets(inst.api_url, inst.credential)
        try:
            raw_items, next_cursor = execute_source_search(self._transport, ctx, inst, sq, all_secrets)
        except solen_plugin.CancelledError:
            raise
        except solen_plugin.PluginError as err:
            raise solen_plugin.PluginError(
                err.kind,
                redact_secrets(err.detail, all_secrets),
                reason=err.reason,
                account_id=err.account_id,
            ) from err

        torrents = _dedupe_and_sort(raw_items, sq.sort)
        out: dict[str, object] = {"torrents": [_item_to_wire(item) for item in torrents]}
        if next_cursor is not None:
            out["next"] = next_cursor
        return out


def create_plugin(
    transport_factory: Callable[[], TorznabTransport] = StdTorznabTransport,
) -> tuple[solen_plugin.Plugin, TorznabService]:
    """装配并返回磁力聚合搜索协议 3 插件实例与服务对象。"""
    app = solen_plugin.Plugin.from_manifest(MANIFEST_PATH)
    svc = TorznabService(transport_factory)
    app.on_hello(lambda _ctx: None)
    app.register("torrent.validate_instance", svc.handle_validate_instance)
    app.register("torrent.search", svc.handle_search)
    return app, svc


plugin, service = create_plugin()


if __name__ == "__main__":
    plugin.run()

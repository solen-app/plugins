"""Solen 官方零内置站点通用视频目录协议连接器（协议第 3 版 `provides.video`）。"""

from __future__ import annotations

import base64
import binascii
import concurrent.futures
import contextlib
import hashlib
import json
import os
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import solen_plugin
from vod_http import (
    HTTP_FORBIDDEN,
    HTTP_NOT_FOUND,
    HTTP_OK,
    HTTP_TOO_MANY_REQUESTS,
    HTTP_UNAUTHORIZED,
    HttpRequest,
    HttpResponse,
    StdVodTransport,
    VodTransport,
    has_control_char,
    is_explicit_local_host,
    redact_secrets,
    safe_urlsplit,
    validate_stream_url,
)
from vod_parser import (
    KIND_DISPLAY_LABELS,
    CatalogPage,
    ParsedLine,
    RawCategory,
    RawWork,
    as_semantic_kind,
    clean_single_line,
    detect_stream_format,
    is_adult_label,
    parse_catalog_response,
    parse_play_lines,
    work_to_wire,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from solen_plugin import VideoCategoryKind, VideoResolveKind

PLUGIN_ID = "vod-api"
MANIFEST_PATH = Path(__file__).resolve().parent / "plugin.json"
USER_AGENT = "Solen-VodApi-Plugin/0.2.0"
ACCEPT_HEADER = "application/json, application/xml, text/xml, */*;q=0.8"
MAX_PAGE = 500
MAX_EPISODE_ID_BYTES = 240
CATEGORY_CACHE_TTL_SECONDS = 600.0
CATEGORY_CACHE_MAX_ENTRIES = 128
PARENT_FALLBACK_MIN_WORKS = 5
PARENT_FALLBACK_MAX_CHILDREN = 24
ADULT_CATS_CACHE_FILENAME = "vod_adult_categories.json"
ADULT_CATS_CACHE_MAX_ENTRIES = 256
_EMPTY_ADULT_IDS: frozenset[str] = frozenset()
_MULTI_SLASH_RE = re.compile(r"/{2,}")
MIN_REF_PARTS = 3
MIN_INLINE_PARTS = 3
MAX_REASON_BYTES = 256
DEFAULT_PORT_HTTP = 80
DEFAULT_PORT_HTTPS = 443
_SECRET_QUERY_KEYS: frozenset[str] = frozenset(
    {"apikey", "api_key", "access_token", "token", "passkey", "key", "auth", "secret", "password", "passwd", "pwd"}
)


@dataclass(frozen=True)
class _InstanceConfig:
    api_url: str
    custom_name: str
    api_key: str
    include_adult: bool
    host: str
    local_origin: tuple[str, str, int] | None = None
    proxy: str | None = None


@dataclass(frozen=True)
class _CategoryCacheEntry:
    fetched_at: float
    categories: tuple[RawCategory, ...]


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    if isinstance(value, int):
        return value != 0
    return False


def _as_dict(value: object) -> dict[str, object]:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else {}


def _extract_instance(req: Mapping[str, object]) -> _InstanceConfig:
    raw_instance = _as_dict(req.get("instance"))
    fields = _as_dict(raw_instance.get("fields")) if "fields" in raw_instance else raw_instance
    if not fields:
        fields = _as_dict(req.get("fields"))
    api_url = _as_str(fields.get("api")).strip()
    custom_name = _as_str(fields.get("name")).strip()
    api_key = _as_str(fields.get("api_key")).strip()
    include_adult = _as_bool(fields.get("adult"))
    raw_proxy = req.get("proxy")
    req_proxy = raw_proxy.strip() if isinstance(raw_proxy, str) else None
    parsed = safe_urlsplit(api_url)
    scheme = parsed.scheme.lower() if parsed is not None else ""
    host = (parsed.hostname or "").strip().lower() if parsed is not None else ""
    local_origin: tuple[str, str, int] | None = None
    if parsed is not None:
        try:
            port = parsed.port or (DEFAULT_PORT_HTTPS if scheme == "https" else DEFAULT_PORT_HTTP)
        except ValueError:
            host = ""
        else:
            if scheme in {"http", "https"} and is_explicit_local_host(host):
                local_origin = (scheme, host, port)
    return _InstanceConfig(
        api_url=api_url,
        custom_name=custom_name,
        api_key=api_key,
        include_adult=include_adult,
        host=host,
        local_origin=local_origin,
        proxy=req_proxy,
    )


def _normalize_api_url(raw_url: str) -> tuple[str, list[tuple[str, str]]]:
    """校验并拆分用户输入的视频目录接口地址，保留基础路径与既有非冲突查询参数。"""
    trimmed = raw_url.strip()
    if not trimmed or has_control_char(trimmed):
        solen_plugin.fail("other", "影视接口地址为空或包含非法字符")
    parsed = safe_urlsplit(trimmed)
    if parsed is None:
        solen_plugin.fail("other", "影视接口地址 URL 格式无效")
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("other", "影视接口地址须以 http:// 或 https:// 开头")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        solen_plugin.fail("other", "请勿在接口地址中拼接用户名或密码")
    try:
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("other", "影视接口地址端口无效", cause=err)
    default_port = DEFAULT_PORT_HTTPS if scheme == "https" else DEFAULT_PORT_HTTP
    wire_host = f"[{host}]" if ":" in host else host
    netloc = wire_host if (port is None or port == default_port) else f"{wire_host}:{port}"
    path = _MULTI_SLASH_RE.sub("/", parsed.path or "/")
    existing_params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)
    base_url = f"{scheme}://{netloc}{path}"
    return base_url, existing_params


def _build_api_request(
    inst: _InstanceConfig,
    params: Sequence[tuple[str, str]],
) -> tuple[str, dict[str, str], tuple[str, ...]]:
    base_url, existing = _normalize_api_url(inst.api_url)
    override_keys = {k.lower() for k, _ in params}
    if inst.api_key:
        override_keys.add("apikey")
    merged: list[tuple[str, str]] = [(k, v) for k, v in existing if k.lower() not in override_keys]
    merged.extend(params)
    secret_values: list[str] = []
    for k, v in existing:
        if k.lower() in _SECRET_QUERY_KEYS and v.strip():
            secret_values.append(v.strip())
    headers: dict[str, str] = {"User-Agent": USER_AGENT, "Accept": ACCEPT_HEADER}
    if inst.api_key:
        merged.append(("apikey", inst.api_key))
        headers["Authorization"] = f"Bearer {inst.api_key}"
        secret_values.append(inst.api_key)
    query = urllib.parse.urlencode(merged)
    return f"{base_url}?{query}", headers, tuple(secret_values)


def _parse_page_cursor(raw_cursor: str) -> int:
    trimmed = raw_cursor.strip()
    if not trimmed:
        return 1
    if not trimmed.isascii() or not trimmed.isdigit():
        solen_plugin.fail("other", f"无效的分页游标：{raw_cursor!r}")
    page = int(trimmed)
    if page < 1:
        solen_plugin.fail("other", f"分页页码须为正整数：{raw_cursor!r}")
    if page > MAX_PAGE:
        solen_plugin.fail("other", f"分页页码超出上限（{MAX_PAGE}）")
    return page


def _friendly_host_name(raw_url: str) -> str:
    parsed = safe_urlsplit(raw_url)
    host = (parsed.hostname or "").strip().lower() if parsed is not None else ""
    if not host:
        return "视频目录源"
    cleaned = host.removeprefix("www.").removeprefix("api.")
    return clean_single_line(cleaned or host, 128) or "视频目录源"


def _encode_episode_id(work_id: str, line_idx: int, ep_idx: int, url: str, resolve_kind: VideoResolveKind) -> str:
    """编码分集 ID：短直链无状态自包含（O(1) 解析），超长直链降级紧凑引用避免超出 256 字节契约上限。"""
    kind_flag = "h" if resolve_kind == "hls" else "f"
    encoded_url = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    inline_id = f"u:{kind_flag}:{encoded_url}"
    if len(inline_id.encode("utf-8")) <= MAX_EPISODE_ID_BYTES:
        return inline_id
    return f"r:{work_id}:{line_idx}:{ep_idx}"


def _decode_inline_episode_id(episode_id: str) -> tuple[VideoResolveKind, str] | None:
    if not episode_id.startswith("u:"):
        return None
    parts = episode_id.split(":", 2)
    if len(parts) != MIN_INLINE_PARTS or parts[1] not in {"h", "f"} or not parts[2]:
        solen_plugin.fail("other", "无效的分集标识格式")
    kind: VideoResolveKind = "hls" if parts[1] == "h" else "file"
    padded = parts[2] + "=" * ((4 - len(parts[2]) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError) as err:
        solen_plugin.fail("other", "分集标识解码失败", cause=err)
    return kind, decoded


def _decode_ref_episode_id(episode_id: str) -> tuple[str, int, int] | None:
    if not episode_id.startswith("r:"):
        return None
    body = episode_id.removeprefix("r:")
    parts = body.rsplit(":", 2)
    if len(parts) != MIN_REF_PARTS:
        solen_plugin.fail("other", "无效的分集引用标识")
    work_id, raw_line_idx, raw_ep_idx = parts
    if (
        not work_id
        or not (raw_line_idx.isascii() and raw_line_idx.isdigit())
        or not (raw_ep_idx.isascii() and raw_ep_idx.isdigit())
    ):
        solen_plugin.fail("other", "分集引用索引非法")
    return work_id, int(raw_line_idx), int(raw_ep_idx)


def _resolve_kind_for_url(url: str) -> VideoResolveKind:
    return "hls" if detect_stream_format(url) == "m3u8" else "file"


def _is_work_adult(
    work: RawWork,
    cat_map: Mapping[str, RawCategory],
    persisted_adult_ids: frozenset[str] = _EMPTY_ADULT_IDS,
) -> bool:
    cat_adult = bool(
        work.type_id
        and (work.type_id in persisted_adult_ids or ((cat := cat_map.get(work.type_id)) is not None and cat.is_adult))
    )
    return cat_adult or is_adult_label(work.type_name) or is_adult_label(work.vod_class)


def _resolve_acyclic_parent_ids(visible: Sequence[RawCategory]) -> dict[str, str]:
    """基于当前可见分类集合构建无环父指针表，过滤孤儿、自环及 2+ 节点循环引用。"""
    visible_ids = {c.id for c in visible}
    raw_parents: dict[str, str] = {
        cat.id: cat.pid for cat in visible if cat.pid and cat.pid not in {"0", cat.id} and cat.pid in visible_ids
    }
    safe_parents: dict[str, str] = {}
    for cid, pid in raw_parents.items():
        visited: set[str] = {cid}
        cursor: str | None = pid
        in_cycle = False
        while cursor is not None:
            if cursor == cid:
                in_cycle = True
                break
            if cursor in visited:
                break
            visited.add(cursor)
            cursor = raw_parents.get(cursor)
        if not in_cycle:
            safe_parents[cid] = pid
    return safe_parents


@dataclass(frozen=True)
class _BrowseQuery:
    type_id: str | None
    page_num: int
    year_filter: str
    region_filter: str


def _build_browse_params(query: _BrowseQuery, type_id: str | None = None) -> list[tuple[str, str]]:
    effective_tid = query.type_id if type_id is None else type_id
    params: list[tuple[str, str]] = [("pg", str(query.page_num))]
    if effective_tid:
        params.append(("t", effective_tid))
    if query.year_filter:
        params.append(("y", query.year_filter))
    if query.region_filter:
        params.append(("area", query.region_filter))
    return params


def _interleave_unique_works(base_works: Sequence[RawWork], pages: Sequence[CatalogPage]) -> list[RawWork]:
    """将父分类少量结果与各子分类同页作品按轮询交错去重合并，避免单个子分类占满首屏。"""
    merged: list[RawWork] = []
    seen_ids: set[str] = set()
    for work in base_works:
        if work.id not in seen_ids:
            seen_ids.add(work.id)
            merged.append(work)
    max_len = max((len(p.works) for p in pages), default=0)
    for idx in range(max_len):
        for page in pages:
            if idx < len(page.works):
                work = page.works[idx]
                if work.id not in seen_ids:
                    seen_ids.add(work.id)
                    merged.append(work)
    return merged


@dataclass(frozen=True)
class _WorkFilter:
    include_adult: bool
    year: str = ""
    region: str = ""
    sort: str = ""


def _filter_works(
    works: Sequence[RawWork],
    cat_map: Mapping[str, RawCategory],
    flt: _WorkFilter,
    persisted_adult_ids: frozenset[str] = _EMPTY_ADULT_IDS,
) -> list[RawWork]:
    filtered: list[RawWork] = []
    target_year = int(flt.year) if flt.year.isascii() and flt.year.isdigit() else None
    target_region = flt.region.strip().lower()

    for work in works:
        if not flt.include_adult and _is_work_adult(work, cat_map, persisted_adult_ids):
            continue
        if target_year is not None and work.year is not None and work.year != target_year:
            continue
        if target_region and work.region and target_region not in work.region.lower():
            continue
        filtered.append(work)

    normalized_sort = flt.sort.strip().lower()
    if normalized_sort in {"rating", "score"}:
        filtered.sort(key=lambda w: float(w.rating) if w.rating else -1.0, reverse=True)
    elif normalized_sort in {"year", "newest"}:
        filtered.sort(key=lambda w: w.year or 0, reverse=True)
    return filtered


def _select_semantic_category_id(categories: Sequence[RawCategory], target_kind: VideoCategoryKind) -> str | None:
    """将一级语义类（`movie`/`series` 等）解析为实例对应的顶层父分类或首个匹配分类 ID。"""
    matching = [c for c in categories if c.kind == target_kind]
    if not matching:
        return None

    parent_ids = {c.pid for c in categories if c.pid not in {"", "0"}}
    # 1. 优先选择同时为顶层（pid == "0"）且下挂子分类的真实父分类
    for cat in matching:
        if cat.pid == "0" and cat.id in parent_ids:
            return cat.id
    # 2. 次选顶层且名称直接对应语义大类（如“电影”“剧集”“动漫”）
    default_label = KIND_DISPLAY_LABELS[target_kind]
    for cat in matching:
        if cat.pid == "0" and (cat.name == default_label or default_label in cat.name):
            return cat.id
    # 3. 再选任意 pid == "0" 的匹配分类
    for cat in matching:
        if cat.pid == "0":
            return cat.id
    # 4. 兜底返回首个匹配子分类
    return matching[0].id


def _lines_to_wire(work_id: str, lines: Sequence[ParsedLine]) -> list[dict[str, object]]:
    out_lines: list[dict[str, object]] = []
    for line_idx, line in enumerate(lines):
        wire_eps: list[dict[str, object]] = []
        seen_ep_ids: set[str] = set()
        for ep_idx, ep in enumerate(line.episodes):
            res_kind: VideoResolveKind = "hls" if (ep.stream_format == "m3u8" or line.format == "m3u8") else "file"
            ep_id = _encode_episode_id(work_id, line_idx, ep_idx, ep.url, res_kind)
            if ep_id in seen_ep_ids:
                ep_id = f"r:{work_id}:{line_idx}:{ep_idx}"
            seen_ep_ids.add(ep_id)
            wire_eps.append({"id": ep_id, "name": ep.name})

        wire_line: dict[str, object] = {
            "id": line.id,
            "name": line.name,
            "episodes": wire_eps,
        }
        if line.format is not None:
            wire_line["format"] = line.format
        if line.quality is not None:
            wire_line["quality"] = line.quality
        out_lines.append(wire_line)
    return out_lines


def _build_next_cursor(page: CatalogPage, requested_page: int) -> str | None:
    effective_page = max(requested_page, page.page)
    if page.pagecount > effective_page and page.works and effective_page < MAX_PAGE:
        return str(effective_page + 1)
    return None


class VodApiService:
    """零内置站点通用视频目录协议服务（兼容 JSON 与 XML 双格式）。"""

    def __init__(self, transport_factory: Callable[[], VodTransport] = StdVodTransport) -> None:
        """注入可替换的只读 HTTP 传输层工厂。"""
        self._transport = transport_factory()
        self._cat_lock = threading.Lock()
        self._cat_cache: dict[tuple[str, str], _CategoryCacheEntry] = {}
        self._adult_ids_disk_cache: dict[str, dict[str, tuple[str, ...]]] = {}

    @staticmethod
    def _cache_key(inst: _InstanceConfig) -> tuple[str, str]:
        key_digest = hashlib.sha256(inst.api_key.encode("utf-8")).hexdigest() if inst.api_key else ""
        try:
            canon_url, existing = _normalize_api_url(inst.api_url)
            if existing:
                canon_url = f"{canon_url}?{urllib.parse.urlencode(existing)}"
        except solen_plugin.PluginError:
            canon_url = inst.api_url
        return (canon_url, key_digest)

    @classmethod
    def _adult_cache_hash(cls, inst: _InstanceConfig) -> str:
        api_url, key_digest = cls._cache_key(inst)
        return hashlib.sha256(f"{api_url}\0{key_digest}".encode()).hexdigest()[:24]

    def _load_adult_disk_map_locked(self, cache_dir: str) -> dict[str, tuple[str, ...]]:
        existing = self._adult_ids_disk_cache.get(cache_dir)
        if existing is not None:
            return existing
        loaded: dict[str, tuple[str, ...]] = {}
        path = Path(cache_dir) / ADULT_CATS_CACHE_FILENAME
        with contextlib.suppress(OSError, ValueError, TypeError):
            if path.is_file():
                raw_obj: object = json.loads(path.read_text(encoding="utf-8"))
                mapped = solen_plugin.as_mapping(raw_obj)
                if mapped is not None:
                    for k, v in mapped.items():
                        ids = tuple(x for x in solen_plugin.as_list(v) if isinstance(x, str) and x)
                        loaded[k] = ids
        self._adult_ids_disk_cache[cache_dir] = loaded
        return loaded

    def _persist_adult_ids(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
        categories: Sequence[RawCategory],
    ) -> None:
        cache_dir = getattr(ctx, "cache_dir", "")
        if not cache_dir:
            return
        adult_ids = tuple(sorted({c.id for c in categories if c.is_adult and c.id}))
        inst_hash = self._adult_cache_hash(inst)
        with self._cat_lock:
            disk_map = self._load_adult_disk_map_locked(cache_dir)
            if disk_map.get(inst_hash) == adult_ids:
                return
            if len(disk_map) >= ADULT_CATS_CACHE_MAX_ENTRIES and inst_hash not in disk_map:
                disk_map.pop(next(iter(disk_map)))
            disk_map[inst_hash] = adult_ids
            payload = {k: list(v) for k, v in disk_map.items()}
            path = Path(cache_dir) / ADULT_CATS_CACHE_FILENAME
            tmp_path = Path(cache_dir) / f"{ADULT_CATS_CACHE_FILENAME}.{os.getpid()}.{threading.get_ident()}.tmp"
            with contextlib.suppress(OSError):
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp_path.write_text(json.dumps(payload, ensure_ascii=True, separators=(",", ":")), encoding="utf-8")
                tmp_path.replace(path)

    def _peek_adult_type_ids(self, ctx: solen_plugin.Context, inst: _InstanceConfig) -> tuple[bool, frozenset[str]]:
        cache_dir = getattr(ctx, "cache_dir", "")
        if not cache_dir:
            return False, _EMPTY_ADULT_IDS
        inst_hash = self._adult_cache_hash(inst)
        with self._cat_lock:
            disk_map = self._load_adult_disk_map_locked(cache_dir)
            if inst_hash in disk_map:
                return True, frozenset(disk_map[inst_hash])
            return False, _EMPTY_ADULT_IDS

    def _resolve_adult_filter_context(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
        cat_map: dict[str, RawCategory],
    ) -> tuple[dict[str, RawCategory], frozenset[str]]:
        if inst.include_adult:
            return cat_map, _EMPTY_ADULT_IDS
        _, persisted_ids = self._peek_adult_type_ids(ctx, inst)
        return cat_map, persisted_ids

    def _request_raw(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
        params: Sequence[tuple[str, str]],
    ) -> tuple[HttpResponse, tuple[str, ...]]:
        url, headers, secret_values = _build_api_request(inst, params)
        effective_proxy = inst.proxy if inst.proxy is not None else ctx.proxy
        resp = self._transport.get(
            HttpRequest(
                url=url,
                headers=headers,
                proxy=effective_proxy,
                secrets=secret_values,
            ),
            ctx=ctx,
        )
        return resp, secret_values

    def _fetch_catalog(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
        params: Sequence[tuple[str, str]],
    ) -> CatalogPage:
        resp, secret_values = self._request_raw(ctx, inst, params)
        if resp.status in {HTTP_UNAUTHORIZED, HTTP_FORBIDDEN}:
            solen_plugin.fail("blocked", f"影视接口访问被拒绝或令牌无效（HTTP {resp.status}）")
        if resp.status == HTTP_TOO_MANY_REQUESTS:
            solen_plugin.fail("rate_limited", "影视接口请求过于频繁（HTTP 429），请稍后重试")
        if resp.status != HTTP_OK:
            solen_plugin.fail("network", f"影视接口返回异常状态码 HTTP {resp.status}")
        try:
            return parse_catalog_response(resp.body, base_url=resp.final_url or inst.api_url)
        except solen_plugin.PluginError as err:
            raise solen_plugin.PluginError(
                err.kind,
                redact_secrets(err.detail, secret_values),
                reason=err.reason,
                account_id=err.account_id,
            ) from err

    def _fetch_with_fallback(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
        extra_params: Sequence[tuple[str, str]],
        *,
        require_works: bool = False,
    ) -> CatalogPage:
        """优先请求 `ac=videolist` 获取完整海报与详情，失败或不支持时平滑回退 `ac=detail`。"""
        primary_err: solen_plugin.PluginError | None = None
        try:
            page = self._fetch_catalog(ctx, inst, (("ac", "videolist"), *extra_params))
            if page.has_list_field and (not require_works or page.works):
                return page
        except solen_plugin.PluginError as err:
            if err.kind in {"cancelled", "proxy", "rate_limited", "blocked"}:
                raise
            primary_err = err

        try:
            return self._fetch_catalog(ctx, inst, (("ac", "detail"), *extra_params))
        except solen_plugin.PluginError:
            if primary_err is not None:
                raise primary_err from None
            raise

    def _peek_cached_categories(self, inst: _InstanceConfig, *, allow_stale: bool = False) -> tuple[RawCategory, ...]:
        """纯内存读取已缓存的分类表，绝不发起额外远端 HTTP 请求。"""
        cache_key = self._cache_key(inst)
        now = time.monotonic()
        with self._cat_lock:
            entry = self._cat_cache.get(cache_key)
            if entry is not None and (allow_stale or (now - entry.fetched_at) <= CATEGORY_CACHE_TTL_SECONDS):
                return entry.categories
        return ()

    def _store_categories_cache(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
        categories: tuple[RawCategory, ...],
    ) -> None:
        if not categories:
            return
        cache_key = self._cache_key(inst)
        now = time.monotonic()
        with self._cat_lock:
            if len(self._cat_cache) >= CATEGORY_CACHE_MAX_ENTRIES and cache_key not in self._cat_cache:
                oldest_key = min(self._cat_cache, key=lambda k: self._cat_cache[k].fetched_at)
                self._cat_cache.pop(oldest_key, None)
            self._cat_cache[cache_key] = _CategoryCacheEntry(fetched_at=now, categories=categories)
        self._persist_adult_ids(ctx, inst, categories)

    def _get_categories_cached(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
        *,
        force_refresh: bool = False,
    ) -> tuple[RawCategory, ...]:
        if not force_refresh:
            cached = self._peek_cached_categories(inst)
            if cached:
                return cached

        page = self._fetch_catalog(ctx, inst, (("ac", "list"),))
        categories = page.categories
        if categories:
            self._store_categories_cache(ctx, inst, categories)
        else:
            self._persist_adult_ids(ctx, inst, ())
        return categories

    def handle_validate_instance(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """调用 `?ac=list&pg=1` 探活并校验视频目录接口合法性，返回默认片源名称或脱敏失败原因。"""
        inst = _extract_instance(req)
        secret_values: tuple[str, ...] = (inst.api_key,) if inst.api_key else ()
        try:
            resp, secret_values = self._request_raw(ctx, inst, (("ac", "list"), ("pg", "1")))
            if resp.status in {HTTP_UNAUTHORIZED, HTTP_FORBIDDEN}:
                return {"ok": False, "reason": f"影视接口鉴权失败（HTTP {resp.status}），请检查访问令牌"}
            if resp.status == HTTP_NOT_FOUND:
                return {"ok": False, "reason": "影视接口路径不存在（HTTP 404），请确认地址"}
            if resp.status != HTTP_OK:
                return {"ok": False, "reason": f"影视接口返回异常状态码 HTTP {resp.status}"}
            catalog = parse_catalog_response(resp.body, base_url=resp.final_url or inst.api_url)
            if not catalog.has_list_field and not catalog.has_class_field:
                return {"ok": False, "reason": "接口未返回有效的视频列表或分类目录"}
        except solen_plugin.CancelledError:
            raise
        except solen_plugin.PluginError as err:
            if err.kind == "cancelled":
                raise
            reason = (
                clean_single_line(redact_secrets(err.detail, secret_values), MAX_REASON_BYTES) or "影视接口校验失败"
            )
            return {"ok": False, "reason": reason}

        if catalog.categories:
            self._store_categories_cache(ctx, inst, catalog.categories)

        header_name = clean_single_line(
            resp.headers.get("x-site-name") or resp.headers.get("x-catalog-name") or "",
            128,
        )
        final_name = (
            clean_single_line(inst.custom_name, 128)
            or catalog.site_name
            or header_name
            or _friendly_host_name(inst.api_url)
        )
        return {"ok": True, "name": final_name}

    def handle_categories(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """拉取 `?ac=list` 并返回映射后的一二级分类列表（默认过滤成人分类并透传有效 `parent_id`）。"""
        inst = _extract_instance(req)
        if not inst.api_url:
            solen_plugin.fail("other", "缺少影视实例接口地址")
        categories = self._get_categories_cached(ctx, inst, force_refresh=True)
        visible = [c for c in categories if inst.include_adult or not c.is_adult]
        safe_parents = _resolve_acyclic_parent_ids(visible)
        wire_categories: list[dict[str, object]] = []
        for cat in visible:
            entry: dict[str, object] = {
                "id": cat.id,
                "label": cat.name,
                "kind": cat.kind,
            }
            parent_id = safe_parents.get(cat.id)
            if parent_id is not None:
                entry["parent_id"] = parent_id
            wire_categories.append(entry)
        return {"categories": wire_categories}

    def _resolve_browse_category_param(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
        raw_category: str,
    ) -> tuple[str | None, VideoCategoryKind, dict[str, RawCategory], bool]:
        """解析 `video.browse` 的 `category` 参数，返回 `(源站 type_id, 语义类, 分类表, 是否直接空结果)`。"""
        trimmed = raw_category.strip()
        if not trimmed or trimmed.lower() == "all":
            categories = self._peek_cached_categories(inst)
            return None, "other", {c.id: c for c in categories}, False

        semantic = as_semantic_kind(trimmed)
        if semantic is None:
            categories = self._peek_cached_categories(inst)
            return trimmed, "other", {c.id: c for c in categories}, False

        categories = self._get_categories_cached(ctx, inst)
        visible = [c for c in categories if inst.include_adult or not c.is_adult]
        cat_map = {c.id: c for c in categories}
        matched_id = _select_semantic_category_id(visible, semantic)
        if matched_id is None:
            return None, semantic, cat_map, True
        return matched_id, semantic, cat_map, False

    def handle_browse(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """按具体分类 ID 或一级语义大类、年份、地区、排序与分页游标浏览视频目录。"""
        inst = _extract_instance(req)
        if not inst.api_url:
            solen_plugin.fail("other", "缺少影视实例接口地址")
        page_num = _parse_page_cursor(_as_str(req.get("cursor")))
        year_filter = _as_str(req.get("year")).strip()
        region_filter = _as_str(req.get("region")).strip()
        sort_mode = _as_str(req.get("sort")).strip()

        type_id, fallback_kind, cat_map, empty_semantic = self._resolve_browse_category_param(
            ctx,
            inst,
            _as_str(req.get("category")),
        )
        if empty_semantic:
            return {"works": []}

        browse_query = _BrowseQuery(
            type_id=type_id,
            page_num=page_num,
            year_filter=year_filter,
            region_filter=region_filter,
        )
        catalog = self._fetch_with_fallback(ctx, inst, _build_browse_params(browse_query))
        if catalog.categories:
            self._store_categories_cache(ctx, inst, catalog.categories)
            cat_map = {**cat_map, **{c.id: c for c in catalog.categories}}

        effective_works, next_cursor, cat_map = self._resolve_browse_works(ctx, inst, browse_query, catalog, cat_map)
        cat_map, persisted_adult_ids = self._resolve_adult_filter_context(ctx, inst, cat_map)
        works = _filter_works(
            effective_works,
            cat_map,
            _WorkFilter(
                include_adult=inst.include_adult,
                year=year_filter,
                region=region_filter,
                sort=sort_mode,
            ),
            persisted_adult_ids,
        )
        out: dict[str, object] = {
            "works": [work_to_wire(w, category_map=cat_map, fallback_kind=fallback_kind) for w in works]
        }
        if next_cursor is not None:
            out["next"] = next_cursor
        return out

    def _resolve_browse_works(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
        query: _BrowseQuery,
        catalog: CatalogPage,
        cat_map: dict[str, RawCategory],
    ) -> tuple[Sequence[RawWork], str | None, dict[str, RawCategory]]:
        """必要时对返回稀疏结果的父分类并发聚合其直接子分类；叶子空分类如实返回空。"""
        # 许多视频目录接口仅按精确叶子 type_id 查询，传一级父分类 ID 时返回空或仅 1-4 条误挂杂项；
        # 仅当结果为空或已知该分类存在子分类（且无自身多页数据）时并发聚合子分类，正常叶子分类严格只发 1 次 HTTP。
        next_cursor = _build_next_cursor(catalog, query.page_num)
        if not query.type_id or ctx.is_cancelled:
            return catalog.works, next_cursor, cat_map
        if len(catalog.works) >= PARENT_FALLBACK_MIN_WORKS:
            return catalog.works, next_cursor, cat_map

        categories = self._peek_cached_categories(inst, allow_stale=True)
        if not categories and not catalog.works:
            categories = self._load_categories_best_effort(ctx, inst)
        if categories:
            cat_map = {**cat_map, **{c.id: c for c in categories}}
        children = [
            c
            for c in categories
            if c.pid == query.type_id and c.id != query.type_id and (inst.include_adult or not c.is_adult)
        ][:PARENT_FALLBACK_MAX_CHILDREN]
        if not children:
            return catalog.works, next_cursor, cat_map

        pages = self._fetch_child_pages(ctx, inst, query, [c.id for c in children])
        if not pages:
            return catalog.works if query.page_num == 1 else (), None, cat_map
        base_works = catalog.works if (query.page_num == 1 or catalog.page >= query.page_num) else ()
        merged = _interleave_unique_works(base_works, pages)
        has_more = any(_build_next_cursor(p, query.page_num) is not None for p in pages)
        agg_next = str(query.page_num + 1) if (has_more and merged and query.page_num < MAX_PAGE) else None
        return merged, agg_next, cat_map

    def _load_categories_best_effort(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
    ) -> tuple[RawCategory, ...]:
        categories = self._peek_cached_categories(inst)
        if categories:
            return categories
        try:
            return self._get_categories_cached(ctx, inst)
        except solen_plugin.PluginError as err:
            if err.kind == "cancelled":
                raise
            return ()

    def _fetch_single_child_page(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
        query: _BrowseQuery,
        child_id: str,
    ) -> CatalogPage | None:
        if ctx.is_cancelled:
            return None
        try:
            page = self._fetch_with_fallback(ctx, inst, _build_browse_params(query, child_id))
        except solen_plugin.PluginError as err:
            if err.kind == "cancelled":
                raise
            return None
        if query.page_num > 1 and (
            (page.pagecount > 0 and query.page_num > page.pagecount) or page.page < query.page_num
        ):
            return None
        return page

    def _fetch_child_pages(
        self,
        ctx: solen_plugin.Context,
        inst: _InstanceConfig,
        query: _BrowseQuery,
        child_ids: Sequence[str],
    ) -> list[CatalogPage]:
        pages: list[CatalogPage] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(child_ids), PARENT_FALLBACK_MAX_CHILDREN)) as ex:
            futures = [ex.submit(self._fetch_single_child_page, ctx, inst, query, cid) for cid in child_ids]
            for fut in futures:
                if ctx.is_cancelled:
                    break
                page = self._await_child_future(fut)
                if page is not None:
                    pages.append(page)
        if ctx.is_cancelled:
            solen_plugin.fail("cancelled", "请求已取消")
        return pages

    @staticmethod
    def _await_child_future(fut: concurrent.futures.Future[CatalogPage | None]) -> CatalogPage | None:
        try:
            return fut.result()
        except solen_plugin.CancelledError:
            return None
        except solen_plugin.PluginError as err:
            if err.kind == "cancelled":
                return None
            return None

    def handle_search(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """按关键词与分页游标跨源搜索作品（单次搜索严格仅发 1 次 HTTP，不额外请求分类目录）。"""
        inst = _extract_instance(req)
        if not inst.api_url:
            solen_plugin.fail("other", "缺少影视实例接口地址")
        keyword = _as_str(req.get("q")).strip()
        if not keyword:
            return {"works": []}
        page_num = _parse_page_cursor(_as_str(req.get("cursor")))
        params = (("wd", keyword), ("pg", str(page_num)))
        catalog = self._fetch_with_fallback(ctx, inst, params)
        cat_map = {c.id: c for c in self._peek_cached_categories(inst)}
        if catalog.categories:
            self._store_categories_cache(ctx, inst, catalog.categories)
            cat_map.update({c.id: c for c in catalog.categories})

        cat_map, persisted_adult_ids = self._resolve_adult_filter_context(ctx, inst, cat_map)
        works = _filter_works(
            catalog.works,
            cat_map,
            _WorkFilter(include_adult=inst.include_adult),
            persisted_adult_ids,
        )
        out: dict[str, object] = {"works": [work_to_wire(w, category_map=cat_map) for w in works]}
        next_cursor = _build_next_cursor(catalog, page_num)
        if next_cursor is not None:
            out["next"] = next_cursor
        return out

    def _fetch_work_detail(self, ctx: solen_plugin.Context, inst: _InstanceConfig, work_id: str) -> RawWork:
        catalog = self._fetch_with_fallback(ctx, inst, (("ids", work_id),), require_works=True)
        for item in catalog.works:
            if item.id == work_id:
                return item
        if catalog.works:
            return catalog.works[0]
        return solen_plugin.fail("not_found", f"未找到编号为 {work_id} 的作品详情")

    def handle_detail(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """获取单部作品详情、多线路与分集列表（自动优选 `.m3u8` / `.mp4` 直链线路，仅发 1 次 HTTP）。"""
        inst = _extract_instance(req)
        if not inst.api_url:
            solen_plugin.fail("other", "缺少影视实例接口地址")
        work_id = _as_str(req.get("work_id")).strip()
        if not work_id or has_control_char(work_id):
            solen_plugin.fail("other", "作品编号无效")

        work = self._fetch_work_detail(ctx, inst, work_id)
        cat_map = {c.id: c for c in self._peek_cached_categories(inst)}
        cat_map, persisted_adult_ids = self._resolve_adult_filter_context(ctx, inst, cat_map)
        if not inst.include_adult and _is_work_adult(work, cat_map, persisted_adult_ids):
            solen_plugin.fail("blocked", "该作品属于成人分类内容，当前已按设置隐藏")
        lines = parse_play_lines(work)
        return {
            "work": work_to_wire(work, category_map=cat_map),
            "lines": _lines_to_wire(work.id, lines),
        }

    def handle_resolve(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """解析指定分集的播放/下载直链（O(1) 无状态解包或超长引用回源），并执行 SSRF 安全校验。"""
        inst = _extract_instance(req)
        episode_id = _as_str(req.get("episode_id")).strip()
        if not episode_id or has_control_char(episode_id):
            solen_plugin.fail("other", "分集标识无效")

        inline = _decode_inline_episode_id(episode_id)
        if inline is not None:
            resolve_kind, raw_url = inline
        else:
            ref = _decode_ref_episode_id(episode_id)
            if ref is None:
                solen_plugin.fail("other", "无法识别的分集标识格式")
            if not inst.api_url:
                solen_plugin.fail("other", "缺少影视实例接口地址")
            work_id, line_idx, ep_idx = ref
            work = self._fetch_work_detail(ctx, inst, work_id)
            lines = parse_play_lines(work)
            if line_idx >= len(lines) or ep_idx >= len(lines[line_idx].episodes):
                solen_plugin.fail("not_found", "指定分集已不存在或线路列表已变化")
            ep = lines[line_idx].episodes[ep_idx]
            raw_url = ep.url
            resolve_kind = "hls" if (ep.stream_format == "m3u8" or lines[line_idx].format == "m3u8") else "file"

        safe_url = validate_stream_url(
            raw_url,
            allowed_local_origin=inst.local_origin,
            resolve_dns=True,
        )
        final_kind: VideoResolveKind = (
            "hls" if (resolve_kind == "hls" or _resolve_kind_for_url(safe_url) == "hls") else "file"
        )
        return solen_plugin.video_resolve_result(
            safe_url,
            final_kind,
            headers={"User-Agent": USER_AGENT},
        )


def create_plugin(
    transport_factory: Callable[[], VodTransport] = StdVodTransport,
) -> tuple[solen_plugin.Plugin, VodApiService]:
    """装配并返回通用视频目录协议 3 插件实例与服务对象。"""
    app = solen_plugin.Plugin.from_manifest(MANIFEST_PATH)
    svc = VodApiService(transport_factory)
    app.on_hello(lambda _ctx: None)
    app.register("video.validate_instance", svc.handle_validate_instance)
    app.register("video.categories", svc.handle_categories)
    app.register("video.browse", svc.handle_browse)
    app.register("video.search", svc.handle_search)
    app.register("video.detail", svc.handle_detail)
    app.register("video.resolve", svc.handle_resolve)
    return app, svc


plugin, service = create_plugin()


if __name__ == "__main__":
    plugin.run()

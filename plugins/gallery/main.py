"""图文与播客合集 Solen 协议第 2 版（`ui.version = 2`）官方插件。

纯 Python 标准库零第三方依赖，覆盖：
- Wikimedia Commons 公开分类（`Category:`）与单文件（`File:`）API；
- 标准 Podcast RSS 2.0 / Atom 1.0 订阅源（Expat 双重防 XXE）；
- JSON Feed 1.1 媒体合集。
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import sqlite3
import threading
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import solen_plugin
from gallery_feeds import (
    AUDIO_EXTS,
    VIDEO_EXTS,
    CollectionPage,
    MediaItem,
    parse_commons_category_response,
    parse_json_feed,
    parse_rss_or_atom,
)
from gallery_http import (
    HTTP_GONE,
    HTTP_NOT_FOUND,
    HTTP_OK,
    HTTP_TOO_MANY_REQUESTS,
    GalleryTransport,
    HttpRequest,
    StdGalleryTransport,
)
from gallery_views import (
    EXTEND_BUDGET_BYTES,
    MAX_LABEL_BYTES,
    CollectionViewSpec,
    i18n,
    render_collection_view,
    render_source_input_view,
    single_line,
    slice_item_batch,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Mapping, Sequence

PLUGIN_ID = "gallery"
MANIFEST_PATH = Path(__file__).resolve().parent / "plugin.json"
USER_AGENT = "Solen-Gallery-Plugin/0.2.1 (+https://solenapp.org)"
BROWSE_HOST = "gallery.solen.invalid"
BROWSE_PREFIX = f"https://{BROWSE_HOST}/"
COMMONS_API_DEFAULT = "https://commons.wikimedia.org/w/api.php"

MAX_COMMONS_PAGES = 6
COMMONS_PAGE_LIMIT = 50
MAX_EXPORT_ENTRIES = 500
VALID_KIND_FILTERS: frozenset[str] = frozenset({"all", "image", "audio", "video", "document"})


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_dict(value: object) -> dict[str, object]:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else {}


def _as_str_list(value: object) -> list[str]:
    return [item for item in solen_plugin.as_list(value) if isinstance(item, str)]


def _entry_url_for(media_url: str) -> str:
    digest = hashlib.sha256(media_url.encode("utf-8")).hexdigest()
    return f"{BROWSE_PREFIX}{digest}"


def _format_entry_title(item: MediaItem) -> str:
    prefix = single_line(item.collection_title, 80, fallback="collection")
    name = single_line(item.title, 140, fallback="item")
    return single_line(f"{prefix} - {item.index:03d} - {name}", MAX_LABEL_BYTES)


def _tracks_for_item(item: MediaItem) -> tuple[str | None, str | None]:
    if item.kind == "video" or item.ext in VIDEO_EXTS:
        return None, None
    if item.kind == "audio" or item.ext in AUDIO_EXTS:
        return "none", item.ext or "mp3"
    return "none", "none"


def parse_commons_target(raw_input: str) -> tuple[str, str] | None:
    """识别 Wikimedia Commons `Category:` 或 `File:` 链接或简写名称，返回 `(kind, name)`。"""
    trimmed = raw_input.strip()
    if trimmed.startswith(("Category:", "category:")):
        name = trimmed.split(":", 1)[1].strip()
        return ("category", name) if name else None
    if trimmed.startswith(("File:", "file:")):
        name = trimmed.split(":", 1)[1].strip()
        return ("file", name) if name else None
    parsed = urllib.parse.urlsplit(trimmed)
    host = (parsed.hostname or "").lower()
    if host != "commons.wikimedia.org":
        return None
    path = urllib.parse.unquote(parsed.path or "")
    if path.startswith("/wiki/Category:"):
        name = path.removeprefix("/wiki/Category:").strip()
        return ("category", name) if name else None
    if path.startswith("/wiki/File:"):
        name = path.removeprefix("/wiki/File:").strip()
        return ("file", name) if name else None
    return None


@contextlib.contextmanager
def _item_cache(data_dir: str) -> Generator[sqlite3.Connection, None, None]:
    try:
        with contextlib.closing(sqlite3.connect(Path(data_dir) / "gallery_items.sqlite3")) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS items ("
                "url TEXT PRIMARY KEY, "
                "item_id TEXT NOT NULL, "
                "media_url TEXT NOT NULL, "
                "title TEXT NOT NULL, "
                "collection_title TEXT NOT NULL, "
                "kind TEXT NOT NULL, "
                "ext TEXT, "
                "size INTEGER, "
                "mime_type TEXT NOT NULL DEFAULT ''"
                ") WITHOUT ROWID"
            )
            yield db
    except sqlite3.Error as err:
        solen_plugin.fail("other", f"无法读写合集本地条目缓存：{err}", cause=err)


def _record_items(data_dir: str, items: Sequence[MediaItem]) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    with _item_cache(data_dir) as db:
        for item in items:
            entry_url = _entry_url_for(item.media_url)
            db.execute(
                "INSERT OR REPLACE INTO items "
                "(url, item_id, media_url, title, collection_title, kind, ext, size, mime_type) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    entry_url,
                    item.item_id,
                    item.media_url,
                    item.title,
                    item.collection_title,
                    item.kind,
                    item.ext,
                    item.size,
                    item.mime_type,
                ),
            )
            entry: dict[str, object] = {
                "url": entry_url,
                "id": item.item_id,
                "title": _format_entry_title(item),
            }
            if item.size is not None and item.size >= 0:
                entry["size"] = item.size
            out.append(entry)
    return out


def _lookup_cached_item(data_dir: str, entry_url: str) -> MediaItem | None:
    with _item_cache(data_dir) as db:
        row = db.execute(
            "SELECT item_id, media_url, title, collection_title, kind, ext, size, mime_type FROM items WHERE url = ?",
            (entry_url,),
        ).fetchone()
    if row is None:
        return None
    item_id, media_url, title, col_title, kind, ext, size, mime = row
    return MediaItem(
        item_id=str(item_id),
        title=str(title),
        media_url=str(media_url),
        collection_title=str(col_title),
        kind=str(kind),
        ext=str(ext) if ext is not None else None,
        size=int(size) if size is not None else None,
        mime_type=str(mime or ""),
    )


@dataclass
class _BrowseFlow:
    rev: int = 1
    source_input: str = ""
    source_kind: str = ""
    commons_category: str = ""
    collection_title: str = ""
    all_items: list[MediaItem] = field(default_factory=list)
    seen_urls: set[str] = field(default_factory=set)
    next_cursor: str | None = None
    kind_filter: str = "all"
    keyword: str = ""
    filtered_items: list[MediaItem] = field(default_factory=list)
    item_by_id: dict[str, MediaItem] = field(default_factory=dict)
    emitted_count: int = 0
    staged: dict[str, MediaItem] = field(default_factory=dict)


class GalleryService:
    """图文与播客合集协议第 2 版服务。"""

    def __init__(
        self,
        transport_factory: Callable[[], GalleryTransport] = StdGalleryTransport,
        *,
        commons_api_url: str = COMMONS_API_DEFAULT,
        allow_loopback_http: bool = False,
    ) -> None:
        """初始化可注入传输层与 Commons API 端点（便于离线测试）。"""
        self._transport = transport_factory()
        self._commons_api_url = commons_api_url
        self._allow_loopback_http = allow_loopback_http
        self._lock = threading.Lock()
        self._flows: dict[str, _BrowseFlow] = {}

    def _get_checked(self, url: str, ctx: solen_plugin.Context) -> tuple[bytes, str]:
        resp = self._transport.get(
            HttpRequest(url=url, headers={"User-Agent": USER_AGENT}, proxy=ctx.proxy),
            ctx=ctx,
        )
        if resp.status == HTTP_TOO_MANY_REQUESTS:
            solen_plugin.fail("rate_limited", "目标站点请求过于频繁（HTTP 429），请稍后重试")
        if resp.status in {HTTP_NOT_FOUND, HTTP_GONE}:
            solen_plugin.fail("unavailable", "目标图集或订阅源不存在")
        if resp.status != HTTP_OK:
            solen_plugin.fail("network", f"请求合集失败（HTTP {resp.status}）")
        return resp.body, resp.header("content-type").lower()

    def _fetch_commons_category_page(
        self,
        category_name: str,
        ctx: solen_plugin.Context,
        *,
        cursor: str | None = None,
    ) -> CollectionPage:
        params: dict[str, str] = {
            "action": "query",
            "format": "json",
            "generator": "categorymembers",
            "gcmtitle": f"Category:{category_name}",
            "gcmnamespace": "6",
            "gcmlimit": str(COMMONS_PAGE_LIMIT),
            "prop": "imageinfo",
            "iiprop": "url|size|mime|timestamp",
        }
        if cursor:
            params["gcmcontinue"] = cursor
        api_url = f"{self._commons_api_url}?{urllib.parse.urlencode(params)}"
        resp = self._transport.get(
            HttpRequest(url=api_url, headers={"User-Agent": USER_AGENT}, proxy=ctx.proxy),
            ctx=ctx,
        )
        if resp.status == HTTP_TOO_MANY_REQUESTS:
            solen_plugin.fail("rate_limited", "Wikimedia Commons 请求过于频繁，请稍后重试")
        if resp.status != HTTP_OK:
            solen_plugin.fail("network", f"Wikimedia Commons API 返回 HTTP {resp.status}")
        return parse_commons_category_response(
            resp.json_obj(),
            category_name=category_name.replace("_", " "),
            allow_loopback_http=self._allow_loopback_http,
        )

    def _fetch_commons_single_file(self, file_name: str, ctx: solen_plugin.Context) -> MediaItem:
        params = {
            "action": "query",
            "format": "json",
            "titles": f"File:{file_name}",
            "prop": "imageinfo",
            "iiprop": "url|size|mime|timestamp",
        }
        api_url = f"{self._commons_api_url}?{urllib.parse.urlencode(params)}"
        resp = self._transport.get(
            HttpRequest(url=api_url, headers={"User-Agent": USER_AGENT}, proxy=ctx.proxy),
            ctx=ctx,
        )
        if resp.status == HTTP_TOO_MANY_REQUESTS:
            solen_plugin.fail("rate_limited", "Wikimedia Commons 请求过于频繁，请稍后重试")
        if resp.status != HTTP_OK:
            solen_plugin.fail("network", f"Wikimedia Commons API 返回 HTTP {resp.status}")
        page = parse_commons_category_response(
            resp.json_obj(),
            category_name="Wikimedia Commons",
            allow_loopback_http=self._allow_loopback_http,
        )
        if not page.items:
            solen_plugin.fail("unavailable", f"未找到 Wikimedia Commons 文件：{file_name}")
        return page.items[0]

    def _fetch_feed_collection(self, feed_url: str, ctx: solen_plugin.Context) -> CollectionPage:
        body, content_type = self._get_checked(feed_url, ctx)
        stripped = body.lstrip()
        if "json" in content_type or stripped.startswith(b"{"):
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as err:
                solen_plugin.fail("other", f"无法解析 JSON Feed：{err}", cause=err)
            return parse_json_feed(payload, allow_loopback_http=self._allow_loopback_http)
        return parse_rss_or_atom(body, allow_loopback_http=self._allow_loopback_http)

    # --- resolve ---

    def _media_response(self, item: MediaItem, page_url: str) -> dict[str, object]:
        video_track, audio_track = _tracks_for_item(item)
        fmt: dict[str, object] = {
            "id": "original",
            "url": item.media_url,
            "protocol": "http",
            "ext": item.ext,
            "video": video_track,
            "audio": audio_track,
            "download": "auto",
            "headers": {"User-Agent": USER_AGENT},
        }
        if item.size is not None and item.size >= 0:
            fmt["size"] = {"bytes": item.size, "exact": True}
        return {
            "media": {
                "source": PLUGIN_ID,
                "id": item.item_id,
                "title": single_line(item.title, MAX_LABEL_BYTES),
                "page_url": page_url,
                "uploader": single_line(item.collection_title, MAX_LABEL_BYTES),
                "formats": [fmt],
            }
        }

    def _resolve_commons_category(self, name: str, ctx: solen_plugin.Context) -> list[MediaItem]:
        all_items: list[MediaItem] = []
        seen: set[str] = set()
        cursor: str | None = None
        for _ in range(MAX_COMMONS_PAGES):
            page = self._fetch_commons_category_page(name, ctx, cursor=cursor)
            for item in page.items:
                if item.media_url not in seen and len(all_items) < MAX_EXPORT_ENTRIES:
                    seen.add(item.media_url)
                    all_items.append(
                        MediaItem(
                            item_id=item.item_id,
                            title=item.title,
                            media_url=item.media_url,
                            collection_title=item.collection_title,
                            kind=item.kind,
                            ext=item.ext,
                            size=item.size,
                            mime_type=item.mime_type,
                            published=item.published,
                            index=len(all_items) + 1,
                        )
                    )
            cursor = page.next_cursor
            if not cursor or len(all_items) >= MAX_EXPORT_ENTRIES:
                break
        if not all_items:
            solen_plugin.fail("unavailable", f"分类 {name} 下没有可下载的媒体文件")
        return all_items

    def handle_resolve(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """解析合集（展开为去重 `entries`）或单条媒体（返回宿主直下 `media`）。"""
        raw_url = _as_str(req.get("url")).strip()
        if not raw_url:
            solen_plugin.fail("unsupported", "resolve 请求缺少 url")
        expected_id = _as_str(req.get("expected_id")).strip()

        if raw_url.startswith(BROWSE_PREFIX):
            cached = _lookup_cached_item(ctx.data_dir, raw_url)
            if cached is None:
                solen_plugin.fail("unavailable", "本机没有这条合集条目记录，请重新从合集浏览导入")
            if expected_id and expected_id != cached.item_id:
                solen_plugin.fail("changed", "条目编号与原任务不一致，请重新解析")
            return self._media_response(cached, raw_url)

        commons = parse_commons_target(raw_url)
        if commons is not None:
            kind, name = commons
            if kind == "file":
                item = self._fetch_commons_single_file(name, ctx)
                if expected_id and expected_id != item.item_id:
                    solen_plugin.fail("changed", "文件标识与原任务不一致，请重新解析")
                return self._media_response(item, raw_url)
            return {"entries": _record_items(ctx.data_dir, self._resolve_commons_category(name, ctx))}

        page = self._fetch_feed_collection(raw_url, ctx)
        if not page.items:
            solen_plugin.fail("unavailable", "该订阅源中未找到可下载的媒体附件")
        return {"entries": _record_items(ctx.data_dir, page.items[:MAX_EXPORT_ENTRIES])}

    # --- 协议第 3 版：claims.resolve_url ---

    @staticmethod
    def _to_contract_download_item(item: MediaItem, *, formatted_title: bool) -> dict[str, object]:
        out: dict[str, object] = {
            "id": item.item_id,
            "title": _format_entry_title(item) if formatted_title else single_line(item.title, MAX_LABEL_BYTES),
            "url": item.media_url,
            "headers": {"User-Agent": USER_AGENT},
        }
        if item.size is not None and item.size >= 0:
            out["size"] = item.size
        return out

    def handle_claims_resolve_url(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """解析图集/播客链接，返回协议第 3 版 `{ download: Item[] }` 批次下载项。"""
        raw_url = _as_str(req.get("url")).strip()
        if not raw_url:
            solen_plugin.fail("unsupported", "claims.resolve_url 请求缺少 url")
        if raw_url.startswith(BROWSE_PREFIX):
            cached = _lookup_cached_item(ctx.data_dir, raw_url)
            if cached is None:
                solen_plugin.fail("unavailable", "本机没有这条合集条目记录")
            return {"download": [self._to_contract_download_item(cached, formatted_title=False)]}
        commons = parse_commons_target(raw_url)
        if commons is not None:
            kind, name = commons
            if kind == "file":
                single = self._fetch_commons_single_file(name, ctx)
                return {"download": [self._to_contract_download_item(single, formatted_title=False)]}
            items = self._resolve_commons_category(name, ctx)
            return {"download": [self._to_contract_download_item(it, formatted_title=True) for it in items]}
        page = self._fetch_feed_collection(raw_url, ctx)
        if not page.items:
            solen_plugin.fail("unavailable", "该订阅源中未找到可下载的媒体附件")
        return {
            "download": [
                self._to_contract_download_item(it, formatted_title=True) for it in page.items[:MAX_EXPORT_ENTRIES]
            ]
        }

    # --- browse ---

    def handle_browse(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """浏览图集与播客合集：支持切换筛选条件按稳定 ID 重新核对选择、分页与跨批多选。"""
        flow_id = _as_str(req.get("flow")).strip()
        event = _as_str(req.get("event")).strip()
        if not flow_id:
            solen_plugin.fail("other", "browse 请求缺少 flow")
        if event == "cancel":
            with self._lock:
                self._flows.pop(flow_id, None)
            return {"cancelled": True}
        if event == "open":
            flow = _BrowseFlow(rev=1)
            with self._lock:
                self._flows[flow_id] = flow
            return render_source_input_view(1)
        if event == "extend":
            return self._browse_extend(ctx, req, flow_id)
        if event == "submit":
            return self._browse_submit(ctx, req, flow_id)
        return solen_plugin.fail("other", f"未知的 browse 事件：{event}")

    def _append_items(self, flow: _BrowseFlow, items: Sequence[MediaItem]) -> None:
        for item in items:
            if item.media_url in flow.seen_urls:
                continue
            flow.seen_urls.add(item.media_url)
            numbered = MediaItem(
                item_id=item.item_id,
                title=item.title,
                media_url=item.media_url,
                collection_title=item.collection_title,
                kind=item.kind,
                ext=item.ext,
                size=item.size,
                mime_type=item.mime_type,
                published=item.published,
                index=len(flow.all_items) + 1,
            )
            flow.all_items.append(numbered)
            flow.item_by_id[numbered.item_id] = numbered

    def _rebuild_filtered(self, flow: _BrowseFlow) -> None:
        kw = flow.keyword.strip().lower()
        out: list[MediaItem] = []
        for item in flow.all_items:
            if flow.kind_filter not in {"all", item.kind}:
                continue
            if kw and kw not in item.title.lower() and kw not in (item.ext or "").lower():
                continue
            out.append(item)
        flow.filtered_items = out
        flow.emitted_count = 0

    def _render_flow(
        self,
        req_id: int,
        flow: _BrowseFlow,
        *,
        selected_ids: Sequence[str] = (),
        notice: Mapping[str, str] | None = None,
        error_notice: bool = False,
    ) -> dict[str, object]:
        emitted: list[str] = []
        result = render_collection_view(
            CollectionViewSpec(
                req_id=req_id,
                rev=flow.rev,
                collection_title=flow.collection_title,
                kind_filter=flow.kind_filter,
                keyword=flow.keyword,
                candidate_items=flow.filtered_items,
                selected_ids=selected_ids,
                staged_ids=frozenset(flow.staged),
                has_remote_more=flow.next_cursor is not None,
                notice=notice,
                error_notice=error_notice,
                emitted_ids=emitted,
            )
        )
        flow.emitted_count = len(emitted)
        return result

    def _browse_extend(self, ctx: solen_plugin.Context, req: Mapping[str, object], flow_id: str) -> dict[str, object]:
        with self._lock:
            flow = self._flows.get(flow_id)
        if flow is None:
            solen_plugin.fail("other", "浏览会话已失效，请重新打开")
        if _as_str(req.get("key")).strip() != "items":
            solen_plugin.fail("other", "不支持的翻页列表键")

        if flow.emitted_count >= len(flow.filtered_items) and flow.next_cursor and flow.source_kind == "commons":
            page = self._fetch_commons_category_page(flow.commons_category, ctx, cursor=flow.next_cursor)
            flow.next_cursor = page.next_cursor
            self._append_items(flow, page.items)
            prev_emitted = flow.emitted_count
            self._rebuild_filtered(flow)
            flow.emitted_count = min(prev_emitted, len(flow.filtered_items))

        remaining = flow.filtered_items[flow.emitted_count :]
        items, consumed = slice_item_batch(remaining, budget=EXTEND_BUDGET_BYTES, staged_ids=frozenset(flow.staged))
        flow.emitted_count += consumed
        has_more = flow.emitted_count < len(flow.filtered_items) or flow.next_cursor is not None
        return {"items": items, "more": has_more}

    def _browse_submit(self, ctx: solen_plugin.Context, req: Mapping[str, object], flow_id: str) -> dict[str, object]:
        with self._lock:
            flow = self._flows.get(flow_id)
        if flow is None:
            solen_plugin.fail("other", "浏览会话已失效，请重新打开")
        action = _as_str(req.get("action")).strip()
        values = _as_dict(req.get("values"))

        if action == "open_source":
            return self._open_source(ctx, flow, _as_str(values.get("source_url")).strip())
        if action == "change_source":
            flow.rev += 1
            return render_source_input_view(flow.rev, source_url=flow.source_input)
        if action == "apply_filter":
            kind = _as_str(values.get("kind")).strip() or "all"
            flow.kind_filter = kind if kind in VALID_KIND_FILTERS else "all"
            flow.keyword = _as_str(values.get("keyword")).strip()
            prior_selected = _as_str_list(values.get("items"))
            self._rebuild_filtered(flow)
            flow.rev += 1
            return self._render_flow(ctx.req_id, flow, selected_ids=prior_selected)
        if action == "stage_items":
            return self._stage_items(ctx.req_id, flow, _as_str_list(values.get("items")))
        if action == "import_items":
            return self._import_items(ctx, flow, flow_id, _as_str_list(values.get("items")))
        return solen_plugin.fail("other", f"未知的 browse 动作：{action}")

    def _open_source(self, ctx: solen_plugin.Context, flow: _BrowseFlow, raw_source: str) -> dict[str, object]:
        flow.source_input = raw_source
        flow.all_items.clear()
        flow.seen_urls.clear()
        flow.item_by_id.clear()
        flow.staged.clear()
        flow.kind_filter = "all"
        flow.keyword = ""
        flow.next_cursor = None

        try:
            commons = parse_commons_target(raw_source)
            if commons is not None and commons[0] == "category":
                flow.source_kind = "commons"
                flow.commons_category = commons[1]
                page = self._fetch_commons_category_page(commons[1], ctx)
            elif commons is not None and commons[0] == "file":
                flow.source_kind = "file"
                single = self._fetch_commons_single_file(commons[1], ctx)
                page = CollectionPage(title=single.title, items=(single,))
            else:
                flow.source_kind = "feed"
                page = self._fetch_feed_collection(raw_source, ctx)
        except solen_plugin.PluginError as err:
            flow.rev += 1
            return render_source_input_view(
                flow.rev,
                source_url=raw_source,
                error_msg=i18n(err.detail, err.detail, err.detail),
            )

        if not page.items:
            flow.rev += 1
            return render_source_input_view(
                flow.rev,
                source_url=raw_source,
                error_msg=i18n(
                    "该合集或订阅源中没有找到可下载的媒体条目。",
                    "該合集或訂閱源中沒有找到可下載的媒體項目。",
                    "No downloadable media items found in this collection or feed.",
                ),
            )

        flow.collection_title = page.title
        flow.next_cursor = page.next_cursor
        self._append_items(flow, page.items)
        self._rebuild_filtered(flow)
        flow.rev += 1
        return self._render_flow(ctx.req_id, flow)

    def _stage_items(self, req_id: int, flow: _BrowseFlow, selected_ids: Sequence[str]) -> dict[str, object]:
        added = 0
        for item_id in selected_ids:
            item = flow.item_by_id.get(item_id)
            if item is not None and item.item_id not in flow.staged and len(flow.staged) < MAX_EXPORT_ENTRIES:
                flow.staged[item.item_id] = item
                added += 1
        flow.rev += 1
        if added == 0 and not selected_ids:
            return self._render_flow(
                req_id,
                flow,
                notice=i18n(
                    "请先在下方列表勾选要加入待下载的条目。",
                    "請先在下方清單勾選要加入待下載的項目。",
                    "Select items in the list before adding to the batch.",
                ),
                error_notice=True,
            )
        return self._render_flow(req_id, flow)

    def _import_items(
        self,
        ctx: solen_plugin.Context,
        flow: _BrowseFlow,
        flow_id: str,
        selected_ids: Sequence[str],
    ) -> dict[str, object]:
        combined: dict[str, MediaItem] = dict(flow.staged)
        for item_id in selected_ids:
            item = flow.item_by_id.get(item_id)
            if item is not None and len(combined) < MAX_EXPORT_ENTRIES:
                combined[item.item_id] = item
        if not combined:
            flow.rev += 1
            return self._render_flow(
                ctx.req_id,
                flow,
                notice=i18n(
                    "请至少勾选一个条目后再进入批量预览。",
                    "請至少勾選一個項目後再進入批次預覽。",
                    "Select at least one item before reviewing downloads.",
                ),
                error_notice=True,
            )
        entries = _record_items(ctx.data_dir, list(combined.values()))
        with self._lock:
            self._flows.pop(flow_id, None)
        return {"entries": entries}


def create_plugin(
    transport_factory: Callable[[], GalleryTransport] = StdGalleryTransport,
    *,
    commons_api_url: str = COMMONS_API_DEFAULT,
    allow_loopback_http: bool = False,
) -> tuple[solen_plugin.Plugin, GalleryService]:
    """装配并返回 Gallery 协议 3 插件与服务对象。"""
    app = solen_plugin.Plugin.from_manifest(MANIFEST_PATH)
    svc = GalleryService(
        transport_factory,
        commons_api_url=commons_api_url,
        allow_loopback_http=allow_loopback_http,
    )
    app.on_hello(lambda _ctx: None)
    app.register("resolve", svc.handle_resolve)
    app.register("claims.resolve_url", svc.handle_claims_resolve_url)
    return app, svc


plugin, service = create_plugin()


if __name__ == "__main__":
    plugin.run()

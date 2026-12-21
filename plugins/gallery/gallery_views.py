"""图文与播客合集插件协议第 2 版（`ui.version = 2`）简繁英三语声明式视图构造器。"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import solen_plugin

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from gallery_feeds import MediaItem

MAX_LABEL_BYTES = 256
MAX_NOTE_BYTES = 4096
MAX_LIST_ITEMS = 100
MAX_BROWSE_REPLY_BYTES = 256 * 1024
EXTEND_BUDGET_BYTES = MAX_BROWSE_REPLY_BYTES - 2048
ELLIPSIS_BYTES = 3
BYTES_PER_KIB = 1024
BYTES_PER_MIB = 1024 * 1024
BYTES_PER_GIB = 1024 * 1024 * 1024


def i18n(zh_hans: str, zh_hant: str, en: str) -> dict[str, str]:
    """构造简/繁/英三语字典。"""
    return {"zh-Hans": zh_hans, "zh-Hant": zh_hant, "en": en}


def truncate_utf8(text: str, max_bytes: int) -> str:
    """按 UTF-8 字节上限安全截断字符串并补省略号。"""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    if max_bytes <= ELLIPSIS_BYTES:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    cut = encoded[: max_bytes - ELLIPSIS_BYTES].decode("utf-8", errors="ignore").rstrip()
    return f"{cut}..." if cut else "..."


def single_line(text: str, max_bytes: int = MAX_LABEL_BYTES, *, fallback: str = "—") -> str:
    """清洗控制字符与多余空白，满足宿主单行标签约束。"""
    cleaned = "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in text)
    collapsed = " ".join(cleaned.split())
    if not collapsed:
        return fallback
    return truncate_utf8(collapsed, max_bytes)


def format_bytes(size: int | None) -> str:
    """将字节数格式化为易读体积文本。"""
    if size is None or size < 0:
        return ""
    if size == 0:
        return "0 B"
    if size >= BYTES_PER_GIB:
        return f"{size / BYTES_PER_GIB:.2f} GB"
    if size >= BYTES_PER_MIB:
        return f"{size / BYTES_PER_MIB:.1f} MB"
    if size >= BYTES_PER_KIB:
        return f"{size / BYTES_PER_KIB:.1f} KB"
    return f"{size} B"


def make_action(action_id: str, label: Mapping[str, str], send: list[str]) -> dict[str, object]:
    """构造带三语译文的 `UiAction`。"""
    return {"id": action_id, "label": label["zh-Hans"], "label_i18n": dict(label), "send": send}


def _clean_multiline(text: str) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = "".join(" " if unicodedata.category(ch) == "Cc" and ch not in "\n\t" else ch for ch in normalized)
    return truncate_utf8(cleaned.strip() or "—", MAX_NOTE_BYTES)


def make_note(message: Mapping[str, str], *, error: bool = False) -> dict[str, object]:
    """构造带三语译文的 `note` 内容块。"""
    block: dict[str, object] = {
        "type": "note",
        "text": _clean_multiline(message["zh-Hans"]),
        "text_i18n": {k: _clean_multiline(v) for k, v in message.items()},
    }
    if error:
        block["tone"] = "error"
    return block


def render_source_input_view(
    rev: int,
    *,
    source_url: str = "",
    error_msg: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """渲染输入 Wikimedia Commons 分类、Podcast RSS/Atom 或 JSON Feed 1.1 地址的首屏视图。"""
    blocks: list[dict[str, object]] = []
    if error_msg is not None:
        blocks.append(make_note(error_msg, error=True))
    blocks.append(
        make_note(
            i18n(
                "输入公开合规的 Wikimedia Commons 分类链接（或直接填 Category:名称）、标准 Podcast RSS 2.0 / Atom "
                "或 JSON Feed 1.1 地址，即可筛选并多选批量下载。",
                "輸入公開合規的 Wikimedia Commons 分類連結（或直接填 Category:名稱）、標準 Podcast RSS 2.0 / Atom "
                "或 JSON Feed 1.1 位址，即可篩選並多選批次下載。",
                "Enter a public Wikimedia Commons category URL (or Category:Name), a standard Podcast RSS 2.0 / Atom "
                "feed URL, or a JSON Feed 1.1 URL to browse, filter, and batch-download media.",
            )
        )
    )
    src_label = i18n("合集或订阅源地址", "合集或訂閱源位址", "Collection or feed URL")
    src_ph = i18n(
        "例如 https://commons.wikimedia.org/wiki/Category:Featured_pictures_of_astronomy 或播客 RSS 地址",
        "例如 https://commons.wikimedia.org/wiki/Category:Featured_pictures_of_astronomy 或播客 RSS 位址",
        "e.g. https://commons.wikimedia.org/wiki/Category:Featured_pictures_of_astronomy or a podcast RSS URL",
    )
    blocks.append(
        {
            "type": "form",
            "fields": [
                {
                    "type": "text",
                    "key": "source_url",
                    "label": src_label["zh-Hans"],
                    "label_i18n": src_label,
                    "placeholder": src_ph["zh-Hans"],
                    "placeholder_i18n": src_ph,
                    "value": single_line(source_url, MAX_LABEL_BYTES, fallback="") if source_url.strip() else "",
                    "required": True,
                }
            ],
        }
    )
    title = i18n("浏览图集与播客合集", "瀏覽圖集與播客合集", "Browse galleries & podcasts")
    actions = [make_action("open_source", i18n("加载合集", "載入合集", "Load collection"), ["source_url"])]
    return {"view": {"rev": rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": actions}}


def item_to_ui(item: MediaItem, *, staged: bool) -> dict[str, object]:
    """将单条 `MediaItem` 转换为符合 `UiListItem` 白名单的列表项。"""
    title = single_line(f"{item.index:03d} · {item.title}", MAX_LABEL_BYTES)
    parts: list[str] = []
    if item.ext:
        parts.append(item.ext.upper())
    size_str = format_bytes(item.size)
    if size_str:
        parts.append(size_str)
    if item.published:
        parts.append(item.published[:16])
    if staged:
        parts.append("已暂存")
    detail = single_line(" · ".join(parts) if parts else item.kind, MAX_LABEL_BYTES)
    return {"id": item.item_id, "title": title, "detail": detail}


@dataclass(frozen=True)
class CollectionViewSpec:
    """渲染合集筛选、分页与跨批多选视图的快照。"""

    req_id: int
    rev: int
    collection_title: str
    kind_filter: str
    keyword: str
    candidate_items: Sequence[MediaItem]
    selected_ids: Sequence[str]
    staged_ids: frozenset[str]
    has_remote_more: bool
    notice: Mapping[str, str] | None = None
    error_notice: bool = False
    emitted_ids: list[str] = field(default_factory=list)


def _filter_fields(kind_filter: str, keyword: str) -> list[dict[str, object]]:
    k_label = i18n("媒体类型", "媒體類型", "Media type")
    kw_label = i18n("标题筛选", "標題篩選", "Title filter")
    kw_ph = i18n("输入关键词，按回车筛选", "輸入關鍵字，按 Enter 篩選", "Filter by title, press Enter")
    return [
        {
            "type": "enum",
            "key": "kind",
            "on_change": "apply_filter",
            "label": k_label["zh-Hans"],
            "label_i18n": k_label,
            "value": kind_filter,
            "options": [
                {"value": "all", "label": "全部条目", "label_i18n": i18n("全部条目", "全部項目", "All items")},
                {"value": "image", "label": "图片", "label_i18n": i18n("图片", "圖片", "Images")},
                {
                    "value": "audio",
                    "label": "音频 / 播客",
                    "label_i18n": i18n("音频 / 播客", "音訊 / 播客", "Audio / Podcast"),
                },
                {"value": "video", "label": "视频", "label_i18n": i18n("视频", "影片", "Video")},
                {"value": "document", "label": "文档", "label_i18n": i18n("文档", "文件", "Documents")},
            ],
        },
        {
            "type": "text",
            "key": "keyword",
            "label": kw_label["zh-Hans"],
            "label_i18n": kw_label,
            "placeholder": kw_ph["zh-Hans"],
            "placeholder_i18n": kw_ph,
            "value": keyword,
        },
    ]


def render_collection_view(spec: CollectionViewSpec) -> dict[str, object]:
    """构造合集筛选表单与按稳定 ID 核对勾选的 `multi_list` 视图。"""
    blocks: list[dict[str, object]] = []
    if spec.notice is not None:
        blocks.append(make_note(spec.notice, error=spec.error_notice))
    elif spec.staged_ids:
        n = len(spec.staged_ids)
        blocks.append(
            make_note(
                i18n(
                    f"已跨批暂存 {n} 项（按稳定条目 ID 去重）；可继续切换筛选或翻页加入更多条目，或点「预览下载」。",
                    f"已跨批暫存 {n} 項（按穩定項目 ID 去重）；可繼續切換篩選或翻頁加入更多項目，或點「預覽下載」。",
                    f"{n} item(s) staged by stable ID. Change filters or paginate to add more, or click Review.",
                )
            )
        )

    blocks.append({"type": "form", "fields": _filter_fields(spec.kind_filter, spec.keyword)})

    list_label = i18n(
        f"合集条目（匹配 {len(spec.candidate_items)} 项）",
        f"合集項目（符合 {len(spec.candidate_items)} 項）",
        f"Collection items ({len(spec.candidate_items)} matched)",
    )
    multi_block: dict[str, object] = {
        "type": "multi_list",
        "key": "items",
        "label": list_label["zh-Hans"],
        "label_i18n": list_label,
        "items": [],
        "value": [],
        "more": False,
    }
    blocks.append(multi_block)

    staged_n = len(spec.staged_ids)
    review_label = (
        i18n(f"预览下载（已暂存 {staged_n}）", f"預覽下載（已暫存 {staged_n}）", f"Review ({staged_n} staged)")
        if staged_n > 0
        else i18n("预览下载", "預覽下載", "Review")
    )
    actions = [
        make_action("import_items", review_label, ["items"]),
        make_action("stage_items", i18n("加入待下载", "加入待下載", "Add to batch"), ["items"]),
        make_action("apply_filter", i18n("筛选", "篩選", "Filter"), ["kind", "keyword", "items"]),
        make_action("change_source", i18n("更换合集", "更換合集", "Change source"), []),
    ]
    result: dict[str, object] = {
        "view": {
            "rev": spec.rev,
            "title": single_line(spec.collection_title, MAX_LABEL_BYTES),
            "blocks": blocks,
            "actions": actions,
        }
    }
    _fill_initial_items(spec.req_id, result, multi_block, spec)
    return result


def _fill_initial_items(
    req_id: int,
    result: dict[str, object],
    multi_block: dict[str, object],
    spec: CollectionViewSpec,
) -> None:
    base_len = len(json.dumps({"id": req_id, "ok": result}, ensure_ascii=True, allow_nan=False)) + 1
    budget = MAX_BROWSE_REPLY_BYTES - base_len
    if budget < 0:
        solen_plugin.fail("other", "浏览响应超出单行 256 KiB 协议上限")
    items, consumed = slice_item_batch(spec.candidate_items, budget=budget, staged_ids=spec.staged_ids)
    emitted = [row.item_id for row in spec.candidate_items[:consumed]]
    emitted_set = set(emitted)
    spec.emitted_ids.extend(emitted)
    # 严格按稳定 ID 核对当前可见批次中仍存在的勾选项，绝不按列表序号盲目复用。
    valid_selected = [item_id for item_id in spec.selected_ids if item_id in emitted_set]
    multi_block["items"] = items
    multi_block["value"] = valid_selected
    multi_block["more"] = consumed < len(spec.candidate_items) or spec.has_remote_more


def slice_item_batch(
    items: Sequence[MediaItem],
    *,
    budget: int = EXTEND_BUDGET_BYTES,
    staged_ids: frozenset[str] = frozenset(),
) -> tuple[list[dict[str, object]], int]:
    """按单批最多 100 项与剩余 ASCII JSON 字节预算切出一批 `UiListItem`。"""
    out: list[dict[str, object]] = []
    remaining = budget
    consumed = 0
    for row in items[:MAX_LIST_ITEMS]:
        ui_item = item_to_ui(row, staged=row.item_id in staged_ids)
        cost = len(json.dumps(ui_item, ensure_ascii=True, allow_nan=False)) + 2
        if cost > remaining:
            break
        remaining -= cost
        out.append(ui_item)
        consumed += 1
    return out, consumed

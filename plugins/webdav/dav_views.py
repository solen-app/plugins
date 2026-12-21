"""WebDAV / OpenList 插件协议第 2 版（`ui.version = 2`）简繁英三语声明式视图构造器。"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import solen_plugin

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from dav_xml import DavEntry

MAX_LABEL_BYTES = 256
MAX_NOTE_BYTES = 4096
MAX_LIST_ITEMS = 100
MAX_BROWSE_REPLY_BYTES = 256 * 1024
EXTEND_BUDGET_BYTES = MAX_BROWSE_REPLY_BYTES - 2048
ELLIPSIS_BYTES = 3
BYTES_PER_KIB = 1024
BYTES_PER_MIB = 1024 * 1024
BYTES_PER_GIB = 1024 * 1024 * 1024

PARENT_DIR_ID = "__up__"
ROOT_DIR_ID = "__root__"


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


def render_login_view(
    rev: int,
    *,
    server_url: str = "",
    display_name: str = "",
    username: str = "",
    error_msg: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """渲染 WebDAV / OpenList 服务器连接与认证视图（`password` 绝不携带初始 `value`）。"""
    blocks: list[dict[str, object]] = []
    if error_msg is not None:
        blocks.append(make_note(error_msg, error=True))
    blocks.append(
        make_note(
            i18n(
                "仅以只读方式连接 OpenList、AList、Nextcloud、群晖或标准 WebDAV 服务（绝不上传、改名或删除远端文件）。"
                "密码仅保存在本账号隔离目录中，不会写入任务库。",
                "僅以唯讀方式連線 OpenList、AList、Nextcloud、群暉或標準 WebDAV 服務（絕不上傳、改名或刪除遠端檔案）。"
                "密碼僅儲存在本帳號隔離目錄中，不會寫入任務庫。",
                "Connects in read-only mode to OpenList, AList, Nextcloud, Synology, or RFC 4918 WebDAV servers "
                "(never uploads, renames, or deletes remote files). Credentials stay isolated in this account slot.",
            )
        )
    )
    url_label = i18n("WebDAV 服务器地址", "WebDAV 伺服器位址", "WebDAV server URL")
    url_ph = i18n(
        "例如 https://nas.example.com:5244/dav 或 http://192.168.1.10:5244/dav",
        "例如 https://nas.example.com:5244/dav 或 http://192.168.1.10:5244/dav",
        "e.g. https://nas.example.com:5244/dav or http://192.168.1.10:5244/dav",
    )
    name_label = i18n("显示名称（可选）", "顯示名稱（選填）", "Display name (optional)")
    name_ph = i18n("例如 家庭 NAS / OpenList", "例如 家庭 NAS / OpenList", "e.g. Home NAS / OpenList")
    user_label = i18n("用户名（匿名只读可留空）", "使用者名稱（匿名唯讀可留空）", "Username (optional for anonymous)")
    pass_label = i18n("密码或应用专用密码（可选）", "密碼或應用程式密碼（選填）", "Password / app password (optional)")

    blocks.append(
        {
            "type": "form",
            "fields": [
                {
                    "type": "text",
                    "key": "server_url",
                    "label": url_label["zh-Hans"],
                    "label_i18n": url_label,
                    "placeholder": url_ph["zh-Hans"],
                    "placeholder_i18n": url_ph,
                    "value": single_line(server_url, MAX_LABEL_BYTES, fallback="") if server_url.strip() else "",
                    "required": True,
                },
                {
                    "type": "text",
                    "key": "display_name",
                    "label": name_label["zh-Hans"],
                    "label_i18n": name_label,
                    "placeholder": name_ph["zh-Hans"],
                    "placeholder_i18n": name_ph,
                    "value": single_line(display_name, MAX_LABEL_BYTES, fallback="") if display_name.strip() else "",
                },
                {
                    "type": "text",
                    "key": "username",
                    "label": user_label["zh-Hans"],
                    "label_i18n": user_label,
                    "value": single_line(username, MAX_LABEL_BYTES, fallback="") if username.strip() else "",
                },
                {
                    "type": "password",
                    "key": "password",
                    "label": pass_label["zh-Hans"],
                    "label_i18n": pass_label,
                },
            ],
        }
    )
    title = i18n("连接 WebDAV / OpenList", "連線 WebDAV / OpenList", "Connect WebDAV / OpenList")
    actions = [
        make_action(
            "connect",
            i18n("测试并连接", "測試並連線", "Verify & connect"),
            ["server_url", "display_name", "username", "password"],
        )
    ]
    return {"view": {"rev": rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": actions}}


@dataclass(frozen=True)
class DavFileRow:
    """目录浏览中的单个文件行快照（`item_id` 为紧凑稳定短编号）。"""

    item_id: str
    entry: DavEntry

    def to_ui_item(self, *, staged: bool) -> dict[str, object]:
        """转换为符合 `UiListItem` 白名单的多选列表条目。"""
        title = single_line(self.entry.name, MAX_LABEL_BYTES)
        parts: list[str] = []
        size_str = format_bytes(self.entry.size)
        if size_str:
            parts.append(size_str)
        if self.entry.last_modified:
            parts.append(self.entry.last_modified)
        if staged:
            parts.append("已加入待下载")
        detail = single_line(" · ".join(parts) if parts else "文件", MAX_LABEL_BYTES)
        item: dict[str, object] = {"id": self.item_id, "title": title, "detail": detail}
        if "/" in self.entry.rel_path:
            item["caption"] = single_line(f"/{self.entry.rel_path}", MAX_LABEL_BYTES)
        return item


@dataclass(frozen=True)
class BrowseViewSpec:
    """渲染 WebDAV 目录浏览与跨目录多选视图的完整快照。"""

    req_id: int
    rev: int
    server_title: str
    current_rel: str
    dir_items: Sequence[dict[str, object]]
    kind_filter: str
    keyword: str
    candidate_rows: Sequence[DavFileRow]
    staged_paths: frozenset[str]
    notice: Mapping[str, str] | None = None
    error_notice: bool = False
    emitted_ids: list[str] = field(default_factory=list)


def _filter_fields(kind_filter: str, keyword: str) -> list[dict[str, object]]:
    k_label = i18n("文件类型", "檔案類型", "File type")
    kw_label = i18n("文件名筛选", "檔案名稱篩選", "Filename filter")
    kw_ph = i18n("输入关键词，按回车筛选", "輸入關鍵字，按 Enter 篩選", "Filter by filename, press Enter")
    return [
        {
            "type": "enum",
            "key": "kind",
            "on_change": "apply_filter",
            "label": k_label["zh-Hans"],
            "label_i18n": k_label,
            "value": kind_filter,
            "options": [
                {"value": "all", "label": "全部文件", "label_i18n": i18n("全部文件", "全部檔案", "All files")},
                {"value": "video", "label": "视频", "label_i18n": i18n("视频", "影片", "Video")},
                {"value": "audio", "label": "音频", "label_i18n": i18n("音频", "音訊", "Audio")},
                {"value": "image", "label": "图片", "label_i18n": i18n("图片", "圖片", "Image")},
                {
                    "value": "archive",
                    "label": "压缩包与镜像",
                    "label_i18n": i18n("压缩包与镜像", "壓縮檔與映像", "Archives"),
                },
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


def render_browse_view(spec: BrowseViewSpec) -> dict[str, object]:
    """构造 WebDAV 目录导航 + 筛选表单 + 跨目录多选文件列表视图。"""
    path_display = f"/{spec.current_rel}" if spec.current_rel else "/"
    dir_label = i18n(
        single_line(f"目录：{path_display}", MAX_LABEL_BYTES),
        single_line(f"目錄：{path_display}", MAX_LABEL_BYTES),
        single_line(f"Folder: {path_display}", MAX_LABEL_BYTES),
    )
    tools = [make_action("refresh_dir", i18n("刷新", "重新整理", "Refresh"), [])]
    if spec.current_rel:
        tools.insert(0, make_action("go_root", i18n("根目录", "根目錄", "Root"), []))

    nav_block: dict[str, object] = {
        "type": "navigation",
        "key": "folder",
        "action": "open_dir",
        "label": dir_label["zh-Hans"],
        "label_i18n": dir_label,
        "items": list(spec.dir_items[:MAX_LIST_ITEMS]),
        "tools": tools,
    }

    blocks: list[dict[str, object]] = [nav_block]
    if spec.notice is not None:
        blocks.append(make_note(spec.notice, error=spec.error_notice))
    elif spec.staged_paths:
        staged_n = len(spec.staged_paths)
        blocks.append(
            make_note(
                i18n(
                    f"已跨目录暂存 {staged_n} 个文件；可继续切换目录勾选并点击「加入待下载」，或直接点「预览下载」。",
                    f"已跨目錄暫存 {staged_n} 個檔案；可繼續切換目錄勾選並點擊「加入待下載」，或直接點「預覽下載」。",
                    f"{staged_n} file(s) staged across folders. Browse other folders to add more, or click Review.",
                )
            )
        )

    blocks.append({"type": "form", "fields": _filter_fields(spec.kind_filter, spec.keyword)})

    files_label = i18n(
        f"当前目录文件（{len(spec.candidate_rows)}）",
        f"目前目錄檔案（{len(spec.candidate_rows)}）",
        f"Files in folder ({len(spec.candidate_rows)})",
    )
    multi_block: dict[str, object] = {
        "type": "multi_list",
        "key": "files",
        "label": files_label["zh-Hans"],
        "label_i18n": files_label,
        "items": [],
        "value": [],
        "more": False,
    }
    blocks.append(multi_block)

    staged_count = len(spec.staged_paths)
    review_label = (
        i18n(f"预览下载（已选 {staged_count}+）", f"預覽下載（已選 {staged_count}+）", f"Review ({staged_count}+)")
        if staged_count > 0
        else i18n("预览下载", "預覽下載", "Review")
    )
    actions = [
        make_action("import_files", review_label, ["files"]),
        make_action("stage_files", i18n("加入待下载", "加入待下載", "Add to batch"), ["files"]),
        make_action("apply_filter", i18n("筛选", "篩選", "Filter"), ["kind", "keyword"]),
    ]
    if staged_count > 0:
        actions.append(make_action("clear_staged", i18n("清空暂存", "清空暫存", "Clear staged"), []))

    result: dict[str, object] = {
        "view": {
            "rev": spec.rev,
            "title": single_line(spec.server_title, MAX_LABEL_BYTES),
            "blocks": blocks,
            "actions": actions,
        }
    }
    _fill_initial_files_within_budget(spec.req_id, result, multi_block, spec)
    return result


def _fill_initial_files_within_budget(
    req_id: int,
    result: dict[str, object],
    multi_block: dict[str, object],
    spec: BrowseViewSpec,
) -> None:
    base_len = len(json.dumps({"id": req_id, "ok": result}, ensure_ascii=True, allow_nan=False)) + 1
    budget = MAX_BROWSE_REPLY_BYTES - base_len
    if budget < 0:
        solen_plugin.fail("other", "浏览响应超出单行 256 KiB 协议上限")
    items, consumed = slice_file_batch(spec.candidate_rows, budget=budget, staged_paths=spec.staged_paths)
    spec.emitted_ids.extend(row.item_id for row in spec.candidate_rows[:consumed])
    multi_block["items"] = items
    multi_block["more"] = consumed < len(spec.candidate_rows)


def slice_file_batch(
    rows: Sequence[DavFileRow],
    *,
    budget: int = EXTEND_BUDGET_BYTES,
    staged_paths: frozenset[str] = frozenset(),
) -> tuple[list[dict[str, object]], int]:
    """按单批最多 100 项与剩余 ASCII JSON 字节预算切出一批 `UiListItem`。"""
    out: list[dict[str, object]] = []
    remaining = budget
    consumed = 0
    for row in rows[:MAX_LIST_ITEMS]:
        ui_item = row.to_ui_item(staged=row.entry.rel_path in staged_paths)
        cost = len(json.dumps(ui_item, ensure_ascii=True, allow_nan=False)) + 2
        if cost > remaining:
            break
        remaining -= cost
        out.append(ui_item)
        consumed += 1
    return out, consumed

"""Hugging Face 插件协议第 2 版（`ui.version = 2`）三语声明式视图构造器。"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

import solen_plugin
from hf_quant import HfRepoCoord, RepoType, build_canonical_resolve_url, format_hf_file_badge

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

MAX_LABEL_BYTES = 256
MAX_NOTE_BYTES = 4096
MAX_LIST_ITEMS = 100
MAX_BROWSE_REPLY_BYTES = 256 * 1024
EXTEND_BUDGET_BYTES = MAX_BROWSE_REPLY_BYTES - 2048
ELLIPSIS_BYTES = 3
SHORT_SHA_LEN = 7
SHORT_DIGEST_LEN = 16
BYTES_PER_KIB = 1024
BYTES_PER_MIB = 1024 * 1024
BYTES_PER_GIB = 1024 * 1024 * 1024

ALL_FOLDERS_ID = "__all__"
ROOT_FOLDER_ID = "__root__"
type MyRepoScope = Literal["models", "datasets"]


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
    """清洗控制字符与多余空白，确保满足宿主单行标签约束。"""
    cleaned = "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in text)
    collapsed = " ".join(cleaned.split())
    if not collapsed:
        return fallback
    return truncate_utf8(collapsed, max_bytes)


def format_bytes(size: int) -> str:
    """将字节数格式化为易读体积文本。"""
    if size <= 0:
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


def make_note(message: Mapping[str, str], *, error: bool = False) -> dict[str, object]:
    """构造带三语译文的 `note` 内容块。"""
    block: dict[str, object] = {
        "type": "note",
        "text": truncate_utf8(message["zh-Hans"], MAX_NOTE_BYTES),
        "text_i18n": {k: truncate_utf8(v, MAX_NOTE_BYTES) for k, v in message.items()},
    }
    if error:
        block["tone"] = "error"
    return block


def render_hf_login_view(rev: int, *, error_msg: Mapping[str, str] | None = None) -> dict[str, object]:
    """渲染 Hugging Face Access Token 登录视图（`password` 控件绝不带初始 `value`）。"""
    blocks: list[dict[str, object]] = []
    if error_msg is not None:
        blocks.append(make_note(error_msg, error=True))
    blocks.append(
        make_note(
            i18n(
                "填入 Hugging Face User Access Token（建议使用 Read 只读权限，若需下载 Llama 等受限 Gated 模型，"
                "请勾选对受限仓库的读取权限并先在模型主页同意许可协议）。",
                "填入 Hugging Face User Access Token（建議使用 Read 唯讀權限，若需下載 Llama 等受限 Gated 模型，"
                "請勾選對受限儲存庫的讀取權限並先在模型首頁同意授權條款）。",
                "Enter a Hugging Face User Access Token (Read role recommended; enable gated repository read "
                "permission and accept the license on the model page for gated models such as Llama).",
            )
        )
    )
    tok_label = i18n("访问令牌（Access Token）", "存取權杖（Access Token）", "User Access Token")
    tok_ph = i18n("hf_...", "hf_...", "hf_...")
    blocks.append(
        {
            "type": "form",
            "fields": [
                {
                    "type": "password",
                    "key": "token",
                    "label": tok_label["zh-Hans"],
                    "label_i18n": tok_label,
                    "placeholder": tok_ph["zh-Hans"],
                    "placeholder_i18n": tok_ph,
                    "required": True,
                }
            ],
        }
    )
    title = i18n("登录 Hugging Face", "登入 Hugging Face", "Sign in to Hugging Face")
    actions = [make_action("auth_token", i18n("验证并登录", "驗證並登入", "Verify & sign in"), ["token"])]
    return {"view": {"rev": rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": actions}}


def render_repo_input_view(
    rev: int,
    *,
    repo_value: str,
    repo_type: RepoType,
    from_my_repos: bool = False,
    error_msg: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """渲染输入 Hugging Face 仓库标识（`owner/repo`）或粘贴完整模型/数据集链接的首屏视图。"""
    blocks: list[dict[str, object]] = []
    if error_msg is not None:
        blocks.append(make_note(error_msg, error=True))

    type_label = i18n("仓库类型", "儲存庫類型", "Repository type")
    repo_label = i18n("仓库标识或链接", "儲存庫標識或連結", "Repository ID or URL")
    repo_ph = i18n(
        "例如 Qwen/Qwen2.5-7B-Instruct-GGUF 或粘贴 huggingface.co / hf-mirror.com 链接",
        "例如 Qwen/Qwen2.5-7B-Instruct-GGUF 或貼上 huggingface.co / hf-mirror.com 連結",
        "e.g. Qwen/Qwen2.5-7B-Instruct-GGUF or paste a huggingface.co / hf-mirror.com URL",
    )
    blocks.append(
        {
            "type": "form",
            "fields": [
                {
                    "type": "enum",
                    "key": "repo_type",
                    "label": type_label["zh-Hans"],
                    "label_i18n": type_label,
                    "value": repo_type,
                    "options": [
                        {
                            "value": "model",
                            "label": "模型（Model）",
                            "label_i18n": i18n("模型（Model）", "模型（Model）", "Model"),
                        },
                        {
                            "value": "dataset",
                            "label": "数据集（Dataset）",
                            "label_i18n": i18n("数据集（Dataset）", "資料集（Dataset）", "Dataset"),
                        },
                        {
                            "value": "space",
                            "label": "应用空间（Space）",
                            "label_i18n": i18n("应用空间（Space）", "應用空間（Space）", "Space"),
                        },
                    ],
                },
                {
                    "type": "text",
                    "key": "repo",
                    "label": repo_label["zh-Hans"],
                    "label_i18n": repo_label,
                    "placeholder": repo_ph["zh-Hans"],
                    "placeholder_i18n": repo_ph,
                    "value": single_line(repo_value, MAX_LABEL_BYTES, fallback="") if repo_value.strip() else "",
                    "required": True,
                },
            ],
        }
    )
    actions = [make_action("open_repo", i18n("浏览文件", "瀏覽檔案", "Browse files"), ["repo_type", "repo"])]
    if from_my_repos:
        actions.append(make_action("back_my_repos", i18n("返回我的仓库", "返回我的儲存庫", "Back to my repos"), []))
    title = i18n("浏览 Hugging Face 仓库", "瀏覽 Hugging Face 儲存庫", "Browse Hugging Face repository")
    return {"view": {"rev": rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": actions}}


def render_my_repos_view(
    rev: int,
    repo_items: Sequence[dict[str, object]],
    *,
    scope: MyRepoScope,
    has_more: bool,
    error_msg: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """渲染当前登录账号名下的模型与数据集双栏导航视图（首栏不带 `more`/`reuse`）。"""
    scope_label = i18n("仓库分类", "儲存庫分類", "Category")
    models_t = i18n("我的模型", "我的模型", "My models")
    datasets_t = i18n("我的数据集", "我的資料集", "My datasets")
    manual_t = i18n("输入指定仓库", "輸入指定儲存庫", "Enter repository")
    first_nav: dict[str, object] = {
        "type": "navigation",
        "key": "my_scope",
        "action": "switch_my_scope",
        "label": scope_label["zh-Hans"],
        "label_i18n": scope_label,
        "items": [
            {"id": "models", "title": models_t["zh-Hans"], "title_i18n": models_t},
            {"id": "datasets", "title": datasets_t["zh-Hans"], "title_i18n": datasets_t},
            {"id": "manual", "title": manual_t["zh-Hans"], "title_i18n": manual_t},
        ],
        "value": scope,
        "tools": [make_action("refresh_my_repos", i18n("刷新", "重新整理", "Refresh"), [])],
    }

    list_label = models_t if scope == "models" else datasets_t
    second_nav: dict[str, object] = {
        "type": "navigation",
        "key": "my_repo",
        "action": "pick_my_repo",
        "label": list_label["zh-Hans"],
        "label_i18n": list_label,
        "items": list(repo_items[:MAX_LIST_ITEMS]),
        "more": has_more,
        "tools": [],
    }

    blocks: list[dict[str, object]] = [first_nav, second_nav]
    if error_msg is not None:
        blocks.append(make_note(error_msg, error=True))
    elif repo_items:
        blocks.append(
            make_note(
                i18n(
                    "点选左侧仓库即可按提交版本与量化精度筛选下载权重或数据分片。",
                    "點選左側儲存庫即可按提交版本與量化精度篩選下載權重或資料分片。",
                    "Select a repository on the left to browse revisions, folders, and quantized weights.",
                )
            )
        )
    else:
        blocks.append(
            make_note(
                i18n(
                    "当前分类下暂无仓库，可点击左侧「输入指定仓库」直接浏览任意公开或已授权 Gated 仓库。",
                    "目前分類下暫無儲存庫，可點擊左側「輸入指定儲存庫」直接瀏覽任意公開或已授權 Gated 儲存庫。",
                    "No repositories found in this category. Click 'Enter repository' on the left to open any repo.",
                )
            )
        )

    title = i18n("我的模型与数据集", "我的模型與資料集", "My models & datasets")
    return {"view": {"rev": rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": []}}


@dataclass(frozen=True)
class HfFileRow:
    """仓库文件树中单个可下载文件的浏览行快照（`item_id` 恒为 `<= 16` 字节紧凑短编号）。"""

    item_id: str
    repo_type: RepoType
    owner: str
    repo: str
    pinned_sha: str
    rel_path: str
    size: int
    lfs_sha256: str | None

    @property
    def parent_folder(self) -> str:
        """返回文件所在的父级子目录相对路径；根目录文件返回空串。"""
        if "/" not in self.rel_path:
            return ""
        return self.rel_path.rsplit("/", 1)[0]

    @property
    def basename(self) -> str:
        """返回不含父目录的文件名。"""
        return self.rel_path.rsplit("/", 1)[-1]

    def canonical_entry_url(self) -> str:
        """返回锁定到 40 位提交 SHA 的官方规范 `/resolve/` 认领链接。"""
        return build_canonical_resolve_url(
            HfRepoCoord(repo_type=self.repo_type, owner=self.owner, repo=self.repo),
            self.pinned_sha,
            self.rel_path,
        )

    def to_ui_item(self, *, folder_prefix: str) -> dict[str, object]:
        """转换为符合 `UiListItem` 白名单的多选列表条目。"""
        shown_name = (
            self.rel_path[len(folder_prefix) + 1 :]
            if (folder_prefix and self.rel_path.startswith(f"{folder_prefix}/"))
            else self.rel_path
        )
        title = single_line(shown_name, MAX_LABEL_BYTES)
        badge = format_hf_file_badge(self.rel_path, is_lfs=self.lfs_sha256 is not None)
        size_str = format_bytes(self.size)
        sha_tag = "SHA-256" if self.lfs_sha256 else ""
        parts = [p for p in (badge, size_str, sha_tag) if p]
        detail = single_line(" · ".join(parts) if parts else size_str, MAX_LABEL_BYTES)

        item: dict[str, object] = {"id": self.item_id, "title": title, "detail": detail}
        caption_parts: list[str] = [f"rev:{self.pinned_sha[:SHORT_SHA_LEN]}"]
        if "/" in self.rel_path and folder_prefix:
            caption_parts.append(single_line(self.rel_path, MAX_LABEL_BYTES))
        if self.lfs_sha256:
            short_hex = self.lfs_sha256.removeprefix("sha256:")[:SHORT_DIGEST_LEN]
            caption_parts.append(f"sha256:{short_hex}…")
        item["caption"] = " · ".join(caption_parts)
        return item


@dataclass(frozen=True)
class RepoFilesViewSpec:
    """渲染仓库文件树筛选多选主视图的完整输入快照。"""

    req_id: int
    rev: int
    display_repo: str
    pinned_sha: str
    from_my_repos: bool
    revision_items: Sequence[dict[str, object]]
    selected_revision: str
    folder_items: Sequence[dict[str, object]]
    selected_folder: str
    folders_more: bool
    reuse_folders: bool
    quant_filter: str
    keyword: str
    active_folder_prefix: str
    candidate_rows: Sequence[HfFileRow]
    notice: Mapping[str, str] | None = None
    error_notice: bool = False
    emitted_ids: list[str] = field(default_factory=list)


def render_repo_files_view(spec: RepoFilesViewSpec) -> dict[str, object]:
    """构造带双栏导航（版本分支 + 目录树）、量化精度枚举筛选与 256 KiB 预算连续多选列表的主视图。"""
    rev_label = i18n("版本（Revision）", "版本（Revision）", "Revision")
    tools: list[dict[str, object]] = [
        make_action("change_repo", i18n("切换仓库", "切換儲存庫", "Switch repo"), []),
        make_action("refresh_repo", i18n("刷新", "重新整理", "Refresh"), []),
    ]
    if spec.from_my_repos:
        tools.insert(0, make_action("back_my_repos", i18n("我的仓库", "我的儲存庫", "My repos"), []))

    first_nav: dict[str, object] = {
        "type": "navigation",
        "key": "revision",
        "action": "select_revision",
        "label": rev_label["zh-Hans"],
        "label_i18n": rev_label,
        "items": list(spec.revision_items[:MAX_LIST_ITEMS]),
        "value": spec.selected_revision,
        "tools": tools[:3],
    }

    folder_label = i18n("目录范围", "目錄範圍", "Folder")
    second_nav: dict[str, object] = {
        "type": "navigation",
        "key": "folder",
        "action": "select_folder",
        "label": folder_label["zh-Hans"],
        "label_i18n": folder_label,
        "items": [] if spec.reuse_folders else list(spec.folder_items[:MAX_LIST_ITEMS]),
        "more": spec.folders_more,
        "tools": [],
    }
    if spec.selected_folder:
        second_nav["value"] = spec.selected_folder
    if spec.reuse_folders:
        second_nav["reuse"] = True

    blocks: list[dict[str, object]] = [first_nav, second_nav]
    if spec.notice is not None:
        blocks.append(make_note(spec.notice, error=spec.error_notice))
    blocks.append({"type": "form", "fields": _build_quant_filter_fields(spec.quant_filter, spec.keyword)})

    files_label = i18n(
        f"仓库文件（已锁定 {spec.pinned_sha[:SHORT_SHA_LEN]}）",
        f"儲存庫檔案（已鎖定 {spec.pinned_sha[:SHORT_SHA_LEN]}）",
        f"Repository files (pinned {spec.pinned_sha[:SHORT_SHA_LEN]})",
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

    actions = [
        make_action("apply_filter", i18n("筛选", "篩選", "Filter"), ["quant", "keyword"]),
        make_action("import_files", i18n("预览下载", "預覽下載", "Review"), ["files"]),
    ]
    result: dict[str, object] = {
        "view": {
            "rev": spec.rev,
            "title": single_line(spec.display_repo, MAX_LABEL_BYTES),
            "blocks": blocks,
            "actions": actions,
        }
    }
    _fill_initial_files_within_budget(spec.req_id, result, multi_block, spec)
    return result


def _build_quant_filter_fields(quant_filter: str, keyword: str) -> list[dict[str, object]]:
    q_label = i18n("量化精度与格式", "量化精度與格式", "Quantization & format")
    kw_label = i18n("路径或文件名筛选", "路徑或檔案名稱篩選", "Path / filename filter")
    kw_ph = i18n("输入关键词，按回车筛选", "輸入關鍵字，按 Enter 篩選", "Filter by path or name, press Enter")
    return [
        {
            "type": "enum",
            "key": "quant",
            "on_change": "apply_filter",
            "label": q_label["zh-Hans"],
            "label_i18n": q_label,
            "value": quant_filter,
            "options": [
                {"value": "all", "label": "全部文件", "label_i18n": i18n("全部文件", "全部檔案", "All files")},
                {
                    "value": "gguf",
                    "label": "全部 GGUF 权重 (.gguf)",
                    "label_i18n": i18n("全部 GGUF 权重 (.gguf)", "全部 GGUF 權重 (.gguf)", "All GGUF (.gguf)"),
                },
                {
                    "value": "q4_k_m",
                    "label": "Q4_K_M / Q4_K_L（推荐均衡 4-bit）",
                    "label_i18n": i18n(
                        "Q4_K_M / Q4_K_L（推荐均衡 4-bit）",
                        "Q4_K_M / Q4_K_L（推薦均衡 4-bit）",
                        "Q4_K_M / Q4_K_L (Balanced 4-bit)",
                    ),
                },
                {
                    "value": "q4_k_s",
                    "label": "Q4_K_S / IQ4_XS（轻量 4-bit）",
                    "label_i18n": i18n(
                        "Q4_K_S / IQ4_XS（轻量 4-bit）",
                        "Q4_K_S / IQ4_XS（輕量 4-bit）",
                        "Q4_K_S / IQ4_XS (Compact 4-bit)",
                    ),
                },
                {
                    "value": "q5_k_m",
                    "label": "Q5_K_M / Q5_K_S（高精 5-bit）",
                    "label_i18n": i18n(
                        "Q5_K_M / Q5_K_S（高精 5-bit）",
                        "Q5_K_M / Q5_K_S（高精 5-bit）",
                        "Q5_K_M / Q5_K_S (5-bit)",
                    ),
                },
                {
                    "value": "q6_k",
                    "label": "Q6_K（6-bit）",
                    "label_i18n": i18n("Q6_K（6-bit）", "Q6_K（6-bit）", "Q6_K (6-bit)"),
                },
                {
                    "value": "q8_0",
                    "label": "Q8_0（近无损 8-bit）",
                    "label_i18n": i18n("Q8_0（近无损 8-bit）", "Q8_0（近無損 8-bit）", "Q8_0 (8-bit)"),
                },
                {
                    "value": "fp16",
                    "label": "FP16 / BF16 / FP32（全精度）",
                    "label_i18n": i18n(
                        "FP16 / BF16 / FP32（全精度）",
                        "FP16 / BF16 / FP32（全精度）",
                        "FP16 / BF16 / FP32 (Full precision)",
                    ),
                },
                {
                    "value": "safetensors",
                    "label": "Safetensors (.safetensors)",
                    "label_i18n": i18n(
                        "Safetensors (.safetensors)",
                        "Safetensors (.safetensors)",
                        "Safetensors (.safetensors)",
                    ),
                },
                {
                    "value": "parquet",
                    "label": "数据集分片（Parquet / JSONL / Arrow / CSV）",
                    "label_i18n": i18n(
                        "数据集分片（Parquet / JSONL / Arrow / CSV）",
                        "資料集分片（Parquet / JSONL / Arrow / CSV）",
                        "Dataset shards (Parquet / JSONL / Arrow / CSV)",
                    ),
                },
                {
                    "value": "configs",
                    "label": "分词器与配置（config / tokenizer / jinja）",
                    "label_i18n": i18n(
                        "分词器与配置（config / tokenizer / jinja）",
                        "分詞器與設定（config / tokenizer / jinja）",
                        "Configs & tokenizer (JSON / Jinja / MD)",
                    ),
                },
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


def _fill_initial_files_within_budget(
    req_id: int,
    result: dict[str, object],
    multi_block: dict[str, object],
    spec: RepoFilesViewSpec,
) -> None:
    base_len = len(json.dumps({"id": req_id, "ok": result}, ensure_ascii=True, allow_nan=False)) + 1
    budget = MAX_BROWSE_REPLY_BYTES - base_len
    if budget < 0:
        solen_plugin.fail("other", "浏览响应超出单行 256 KiB 协议上限")

    items, consumed = slice_file_batch(
        spec.candidate_rows,
        budget=budget,
        folder_prefix=spec.active_folder_prefix,
    )
    spec.emitted_ids.extend(row.item_id for row in spec.candidate_rows[:consumed])
    multi_block["items"] = items
    multi_block["more"] = consumed < len(spec.candidate_rows)


def slice_file_batch(
    rows: Sequence[HfFileRow],
    *,
    budget: int = EXTEND_BUDGET_BYTES,
    folder_prefix: str = "",
) -> tuple[list[dict[str, object]], int]:
    """按单批最多 100 项与剩余 ASCII JSON 字节预算切出一批 `UiListItem`。"""
    out: list[dict[str, object]] = []
    remaining = budget
    consumed = 0
    for row in rows[:MAX_LIST_ITEMS]:
        ui_item = row.to_ui_item(folder_prefix=folder_prefix)
        cost = len(json.dumps(ui_item, ensure_ascii=True, allow_nan=False)) + 2
        if cost > remaining:
            break
        remaining -= cost
        out.append(ui_item)
        consumed += 1
    return out, consumed

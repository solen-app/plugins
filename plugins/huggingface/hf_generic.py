"""Hugging Face 插件协议第 3 版（`generic` + `claims`）页面与契约响应构造器。"""

from __future__ import annotations

import urllib.parse
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Protocol

import solen_plugin
from hf_quant import (
    HfFileFilter,
    HfRepoCoord,
    build_canonical_resolve_url,
    extract_lfs_sha256,
    format_hf_file_badge,
    matches_hf_filter,
    quote_rel_path,
    quote_seg,
)
from hf_views import single_line

if TYPE_CHECKING:
    from collections.abc import Mapping

PAGE_LIMIT = 30
MAX_BADGE_CHARS = 12
MAX_BADGES = 3
COMMIT_SHA_LEN = 40
TARGET_MIN_PARTS = 3
TARGET_REV_PARTS = 4


class GenericHfHooks(Protocol):
    """`hf_generic` 依赖的 HuggingFaceService 只读查询回调。"""

    def api_json(self, path_or_url: str) -> tuple[object, Mapping[str, str]]:
        """发送带可选认证的 Hugging Face Hub API GET 请求。"""
        ...

    def require_username(self) -> str:
        """获取当前已登录用户名（未登录时抛出 `AccountRequiredError`）。"""
        ...

    def endpoint(self) -> str:
        """当前生效的 Hub 服务端点（如 `https://huggingface.co` 或 `https://hf-mirror.com`）。"""
        ...


def _as_dict(value: object) -> dict[str, object]:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else {}


def _as_dict_list(value: object) -> list[dict[str, object]]:
    return [dict(m) for item in solen_plugin.as_list(value) if (m := solen_plugin.as_mapping(item)) is not None]


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return default


def _clean_badge(raw: str) -> str:
    text = single_line(raw, 48).strip()
    return text[:MAX_BADGE_CHARS] if text else ""


def _repo_type_literal(raw: str) -> Literal["model", "dataset", "space"]:
    if raw == "dataset":
        return "dataset"
    if raw == "space":
        return "space"
    return "model"


def _repo_attrs(item: Mapping[str, object]) -> dict[str, object]:
    attrs: dict[str, object] = {}
    downloads = _as_int(item.get("downloads"), -1)
    if downloads >= 0:
        attrs["downloads"] = downloads
    likes = _as_int(item.get("likes"), -1)
    if likes >= 0:
        attrs["likes"] = likes
    updated = _as_str(item.get("lastModified")).strip()
    if updated:
        attrs["updated_at"] = single_line(updated, 64)
    return attrs


def _hub_item_to_generic(
    item: Mapping[str, object],
    repo_type: Literal["model", "dataset", "space"],
) -> dict[str, object]:
    repo_id = _as_str(item.get("id")).strip()
    if not repo_id:
        repo_id = _as_str(item.get("modelId")).strip() or "unknown/repo"
    badges: list[str] = []
    pipeline = _clean_badge(_as_str(item.get("pipeline_tag")))
    if pipeline:
        badges.append(pipeline)
    if bool(item.get("gated", False)):
        badges.append("Gated")
    if bool(item.get("private", False)):
        badges.append("Private")
    out: dict[str, object] = {
        "id": single_line(f"{repo_type}:{repo_id}", 256),
        "title": single_line(repo_id, 256),
        "open": {"kind": "page", "target": f"repo:{repo_type}:{repo_id}"},
    }
    if badges:
        out["badges"] = badges[:MAX_BADGES]
    attrs = _repo_attrs(item)
    if attrs:
        out["attrs"] = attrs
    return out


def build_search_page(
    hooks: GenericHfHooks,
    query: str,
    filters: Mapping[str, object],
) -> dict[str, object]:
    """搜索 Hugging Face 模型或数据集并返回协议第 3 版 `Page`。"""
    q = query.strip()
    raw_type = _as_str(filters.get("type")).strip() or "model"
    repo_type: Literal["model", "dataset", "space"] = "dataset" if raw_type == "dataset" else "model"
    search_filters = [
        {
            "id": "type",
            "label": "类型",
            "label_i18n": {"zh-Hans": "类型", "zh-Hant": "類型", "en": "Type"},
            "type": "select",
            "options": [
                {"id": "model", "label": "模型", "label_i18n": {"zh-Hans": "模型", "zh-Hant": "模型", "en": "Models"}},
                {
                    "id": "dataset",
                    "label": "数据集",
                    "label_i18n": {"zh-Hans": "数据集", "zh-Hant": "資料集", "en": "Datasets"},
                },
            ],
            "value": repo_type,
        }
    ]
    if not q:
        return {
            "title": "Hugging Face 搜索",
            "filters": search_filters,
            "view": "rows",
            "columns": ["downloads", "likes", "updated_at"],
            "sections": [{"title": "搜索结果", "items": []}],
        }
    plural = "datasets" if repo_type == "dataset" else "models"
    params = urllib.parse.urlencode({"search": q, "limit": PAGE_LIMIT, "sort": "downloads", "direction": "-1"})
    raw_data, _ = hooks.api_json(f"/api/{plural}?{params}")
    rows = _as_dict_list(raw_data)
    return {
        "title": single_line(f"搜索：{q}", 256),
        "filters": search_filters,
        "view": "rows",
        "columns": ["downloads", "likes", "updated_at"],
        "sections": [
            {
                "title": "数据集" if repo_type == "dataset" else "模型",
                "items": [_hub_item_to_generic(row, repo_type) for row in rows],
            }
        ],
    }


def build_account_list_page(hooks: GenericHfHooks, list_id: str) -> dict[str, object]:
    """返回已登录用户的模型、数据集或收藏仓库列表 `Page`。"""
    username = hooks.require_username()
    q_user = urllib.parse.quote(username, safe="")
    if list_id == "my_models":
        raw_data, _ = hooks.api_json(f"/api/models?author={q_user}&limit={PAGE_LIMIT}&sort=lastModified&direction=-1")
        repo_type: Literal["model", "dataset", "space"] = "model"
        title = "我的模型"
    elif list_id == "my_datasets":
        raw_data, _ = hooks.api_json(f"/api/datasets?author={q_user}&limit={PAGE_LIMIT}&sort=lastModified&direction=-1")
        repo_type = "dataset"
        title = "我的数据集"
    elif list_id == "liked":
        raw_data, _ = hooks.api_json(f"/api/models?likedBy={q_user}&limit={PAGE_LIMIT}")
        repo_type = "model"
        title = "我的收藏"
    else:
        solen_plugin.fail("unavailable", f"未知的 Hugging Face 账户列表：{list_id}")
    rows = _as_dict_list(raw_data)
    return {
        "title": title,
        "view": "rows",
        "columns": ["downloads", "likes", "updated_at"],
        "sections": [{"title": title, "items": [_hub_item_to_generic(row, repo_type) for row in rows]}],
    }


@dataclass(frozen=True)
class _TreeContext:
    coord: HfRepoCoord
    pinned_rev: str
    subpath: str
    endpoint: str
    quant_filter: str


def _quant_filters(selected: str) -> list[dict[str, object]]:
    return [
        {
            "id": "quant",
            "label": "格式 / 量化",
            "label_i18n": {"zh-Hans": "格式 / 量化", "zh-Hant": "格式 / 量化", "en": "Format / Quant"},
            "type": "select",
            "options": [
                {"id": "all", "label": "全部"},
                {"id": "gguf", "label": "GGUF"},
                {"id": "q4_k_m", "label": "Q4_K_M"},
                {"id": "q8_0", "label": "Q8_0"},
                {"id": "fp16", "label": "FP16 / BF16"},
                {"id": "safetensors", "label": "Safetensors"},
            ],
            "value": selected,
        }
    ]


def _build_tree_breadcrumbs(coord: HfRepoCoord, pinned_rev: str, subpath: str) -> list[dict[str, str]]:
    base_target = f"repo:{coord.repo_type}:{coord.repo_id}:{pinned_rev}"
    crumbs = [{"label": single_line(coord.display_repo, 128), "target": base_target}]
    if not subpath:
        return crumbs
    acc: list[str] = []
    for seg in subpath.split("/"):
        acc.append(seg)
        crumbs.append({"label": single_line(seg, 128), "target": f"{base_target}:{'/'.join(acc)}"})
    return crumbs


def _node_to_generic_item(
    ctx: _TreeContext,
    node: Mapping[str, object],
    file_filter: HfFileFilter,
) -> dict[str, object] | None:
    rel_path = _as_str(node.get("path")).strip("/")
    node_type = _as_str(node.get("type")).strip().lower()
    if not rel_path:
        return None
    name = rel_path.rsplit("/", 1)[-1]
    if node_type == "directory":
        target = f"repo:{ctx.coord.repo_type}:{ctx.coord.repo_id}:{ctx.pinned_rev}:{rel_path}"
        return {
            "id": single_line(f"dir:{rel_path}", 256),
            "title": single_line(name, 256),
            "badges": ["DIR"],
            "open": {"kind": "page", "target": target},
        }
    if not matches_hf_filter(rel_path, file_filter):
        return None
    dl_url = build_canonical_resolve_url(ctx.coord, ctx.pinned_rev, rel_path, endpoint=ctx.endpoint)
    checksum = extract_lfs_sha256(node)
    open_obj: dict[str, object] = {"kind": "download", "url": dl_url}
    if checksum:
        open_obj["expected_checksum"] = checksum
    item: dict[str, object] = {
        "id": single_line(f"file:{rel_path}", 256),
        "title": single_line(name, 256),
        "subtitle": single_line(rel_path, 256),
        "open": open_obj,
    }
    lfs_obj = _as_dict(node.get("lfs"))
    badge = _clean_badge(format_hf_file_badge(name, is_lfs=bool(lfs_obj or checksum)))
    if badge:
        item["badges"] = [badge]
    size = _as_int(node.get("size"), 0)
    if size <= 0 and lfs_obj:
        size = _as_int(lfs_obj.get("size"), 0)
    if size > 0:
        item["attrs"] = {"size": size}
    if checksum and checksum.startswith("sha256:"):
        item["identities"] = {"sha256": checksum.removeprefix("sha256:")}
    return item


def _map_quant_to_file_filter(quant: str) -> HfFileFilter:
    valid = {"all", "gguf", "q4_k_m", "q8_0", "fp16", "safetensors"}
    return HfFileFilter(quant_filter=quant if quant in valid else "all")


def build_repo_page(
    hooks: GenericHfHooks,
    target: str,
    *,
    filters: Mapping[str, object],
) -> dict[str, object]:
    """渲染固定 40 位 commit SHA 的 Hugging Face 仓库文件树 `Page`。"""
    parts = target.split(":", 4)
    if len(parts) < TARGET_MIN_PARTS or parts[0] != "repo" or "/" not in parts[2]:
        solen_plugin.fail("unsupported", f"无效的 Hugging Face 目标：{target}")
    repo_type = _repo_type_literal(parts[1])
    owner, repo = parts[2].split("/", 1)
    coord = HfRepoCoord(repo_type=repo_type, owner=owner, repo=repo)
    requested_rev = parts[3] if len(parts) >= TARGET_REV_PARTS and parts[3] else "main"
    subpath = parts[4].strip("/") if len(parts) > TARGET_REV_PARTS else ""

    q_owner, q_repo = quote_seg(owner), quote_seg(repo)
    meta_path = f"/api/{coord.api_type_plural}/{q_owner}/{q_repo}"
    if requested_rev and requested_rev != "main":
        meta_path += f"/revision/{quote_rel_path(requested_rev)}"
    raw_meta, _ = hooks.api_json(meta_path)
    meta = _as_dict(raw_meta)
    sha = _as_str(meta.get("sha")).strip()
    pinned_rev = sha if len(sha) == COMMIT_SHA_LEN else requested_rev

    tree_path = f"/api/{coord.api_type_plural}/{q_owner}/{q_repo}/tree/{quote_rel_path(pinned_rev)}"
    if subpath:
        tree_path += "/" + quote_rel_path(subpath)
    raw_tree, _ = hooks.api_json(tree_path)
    nodes = _as_dict_list(raw_tree)
    nodes.sort(key=lambda n: (_as_str(n.get("type")).lower() != "directory", _as_str(n.get("path")).lower()))

    quant_val = _as_str(filters.get("quant")).strip() or "all"
    if quant_val not in {"all", "gguf", "q4_k_m", "q8_0", "fp16", "safetensors"}:
        quant_val = "all"
    file_filter = _map_quant_to_file_filter(quant_val)
    ctx = _TreeContext(
        coord=coord,
        pinned_rev=pinned_rev,
        subpath=subpath,
        endpoint=hooks.endpoint(),
        quant_filter=quant_val,
    )
    items = [item for node in nodes if (item := _node_to_generic_item(ctx, node, file_filter)) is not None]

    header: dict[str, object] = {
        "title": single_line(coord.display_repo, 256),
        "subtitle": single_line(f"锁定提交：{pinned_rev[:12]}", 256),
    }
    attrs = _repo_attrs(meta)
    if attrs:
        header["attrs"] = attrs

    return {
        "title": single_line(f"{coord.display_repo}/{subpath}" if subpath else coord.display_repo, 256),
        "header": header,
        "path": _build_tree_breadcrumbs(coord, pinned_rev, subpath),
        "filters": _quant_filters(quant_val),
        "view": "rows",
        "columns": ["size"],
        "select": "multi",
        "sections": [{"title": single_line(subpath or pinned_rev[:12], 256), "items": items}],
    }

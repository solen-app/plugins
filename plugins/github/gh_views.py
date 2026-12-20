"""GitHub 插件协议第 2 版（`ui.version = 2`）三语界面视图构造器。"""

from __future__ import annotations

import json
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

import solen_plugin
from gh_checksum import extract_asset_digest, format_platform_badge, safe_ref_filename

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

MAX_LABEL_BYTES = 256
MAX_NOTE_BYTES = 4096
MAX_LIST_ITEMS = 100
MAX_BROWSE_REPLY_BYTES = 256 * 1024
EXTEND_BUDGET_BYTES = MAX_BROWSE_REPLY_BYTES - 2048
MIN_QR_EXPIRES = 5
MAX_QR_EXPIRES = 600
ELLIPSIS_BYTES = 3
BYTES_PER_KIB = 1024
BYTES_PER_MIB = 1024 * 1024
BYTES_PER_GIB = 1024 * 1024 * 1024

ALL_RELEASES_ID = "__all__"
type BrowseTab = Literal["releases", "branches", "tags"]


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


def _quote_ref_segments(ref: str) -> str:
    return "/".join(urllib.parse.quote(seg, safe="") for seg in ref.split("/") if seg)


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


def render_pat_login_view(rev: int, *, error_msg: Mapping[str, str] | None = None) -> dict[str, object]:
    """渲染 Personal Access Token 登录表单视图（`password` 控件绝不携带初值）。"""
    blocks: list[dict[str, object]] = []
    if error_msg is not None:
        blocks.append(make_note(error_msg, error=True))
    blocks.append(
        make_note(
            i18n(
                "填入 GitHub Personal Access Token（Fine-grained PAT 仅需目标仓库 Contents 只读权限，"
                "或 Classic PAT public_repo / repo 权限）。",
                "填入 GitHub Personal Access Token（Fine-grained PAT 僅需目標儲存庫 Contents 唯讀權限，"
                "或 Classic PAT public_repo / repo 權限）。",
                "Enter a GitHub Personal Access Token (Fine-grained PAT with read-only Contents access, "
                "or Classic PAT with public_repo / repo scope).",
            )
        )
    )
    label = i18n("个人访问令牌（PAT）", "個人存取權杖（PAT）", "Personal Access Token")
    placeholder = i18n("ghp_... 或 github_pat_...", "ghp_... 或 github_pat_...", "ghp_... or github_pat_...")
    blocks.append(
        {
            "type": "form",
            "fields": [
                {
                    "type": "password",
                    "key": "pat",
                    "label": label["zh-Hans"],
                    "label_i18n": label,
                    "placeholder": placeholder["zh-Hans"],
                    "placeholder_i18n": placeholder,
                    "required": True,
                }
            ],
        }
    )
    title = i18n("登录 GitHub", "登入 GitHub", "Sign in to GitHub")
    actions = [
        make_action("auth_pat", i18n("验证并登录", "驗證並登入", "Verify & sign in"), ["pat"]),
        make_action("use_device", i18n("使用设备码扫码登录", "使用裝置碼掃碼登入", "Sign in with Device Flow"), []),
    ]
    return {"view": {"rev": rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": actions}}


def render_device_client_id_view(
    rev: int,
    current_client_id: str,
    *,
    error_msg: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """当未预置 OAuth Client ID 时，渲染输入 GitHub OAuth App Client ID 的引导视图。"""
    blocks: list[dict[str, object]] = []
    if error_msg is not None:
        blocks.append(make_note(error_msg, error=True))
    blocks.append(
        make_note(
            i18n(
                "GitHub OAuth 设备码授权需要一个开启了 Device Flow 的 GitHub OAuth App Client ID"
                "（也可在插件设置中保存）。",
                "GitHub OAuth 裝置碼授權需要一個已開啟 Device Flow 的 GitHub OAuth App Client ID"
                "（也可在插件設定中儲存）。",
                "GitHub Device Flow requires a GitHub OAuth App Client ID with Device Flow enabled "
                "(you can also save it in plugin settings).",
            )
        )
    )
    label = i18n("OAuth App Client ID", "OAuth App Client ID", "OAuth App Client ID")
    blocks.append(
        {
            "type": "form",
            "fields": [
                {
                    "type": "text",
                    "key": "client_id",
                    "label": label["zh-Hans"],
                    "label_i18n": label,
                    "placeholder": "Iv1.1234567890abcdef",
                    "value": single_line(current_client_id, 128, fallback="") if current_client_id.strip() else "",
                    "required": True,
                }
            ],
        }
    )
    title = i18n("GitHub 设备码登录", "GitHub 裝置碼登入", "GitHub Device Flow")
    actions = [
        make_action("start_device", i18n("获取设备授权码", "取得裝置授權碼", "Get device code"), ["client_id"]),
        make_action("use_pat", i18n("改用令牌（PAT）登录", "改用權杖（PAT）登入", "Use Personal Access Token"), []),
    ]
    return {"view": {"rev": rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": actions}}


@dataclass(frozen=True)
class DeviceQrViewSpec:
    """GitHub OAuth Device Flow 二维码步骤参数。"""

    rev: int
    qr_payload: str
    user_code: str
    verification_uri: str
    expires_in: int
    poll_ms: int


def render_device_qr_view(spec: DeviceQrViewSpec) -> dict[str, object]:
    """渲染 GitHub OAuth Device Flow 二维码与设备码轮询视图。"""
    clamped_exp = max(MIN_QR_EXPIRES, min(MAX_QR_EXPIRES, spec.expires_in))
    clamped_poll = max(1000, spec.poll_ms)
    code_safe = single_line(spec.user_code, 64)
    uri_safe = single_line(spec.verification_uri, 128)
    note_msg = i18n(
        f"扫描二维码或在浏览器打开 {uri_safe} 并输入设备授权码：{code_safe}",
        f"掃描 QR 碼或在瀏覽器開啟 {uri_safe} 並輸入裝置授權碼：{code_safe}",
        f"Scan the QR code or open {uri_safe} and enter code: {code_safe}",
    )
    caption = i18n(f"设备授权码：{code_safe}", f"裝置授權碼：{code_safe}", f"Device code: {code_safe}")
    blocks: list[dict[str, object]] = [
        make_note(note_msg),
        {
            "type": "qr",
            "payload": spec.qr_payload,
            "expires_in": clamped_exp,
            "poll_ms": clamped_poll,
            "caption": caption["zh-Hans"],
            "caption_i18n": caption,
        },
    ]
    title = i18n("GitHub 设备码授权", "GitHub 裝置碼授權", "GitHub Device Authorization")
    actions = [
        make_action("use_pat", i18n("改用令牌（PAT）登录", "改用權杖（PAT）登入", "Use Personal Access Token"), [])
    ]
    return {
        "view": {"rev": spec.rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": actions}
    }


def render_repo_input_view(
    rev: int,
    *,
    repo_value: str,
    include_prereleases: bool,
    from_starred: bool = False,
    error_msg: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """渲染输入目标仓库 `owner/repo` 或粘贴 GitHub 链接的首屏视图。"""
    blocks: list[dict[str, object]] = []
    if error_msg is not None:
        blocks.append(make_note(error_msg, error=True))
    repo_label = i18n("仓库标识或链接", "儲存庫標識或連結", "Repository or URL")
    repo_ph = i18n(
        "例如 solen-app/solen 或粘贴 GitHub 仓库/发行版/分支链接",
        "例如 solen-app/solen 或貼上 GitHub 儲存庫/發行版/分支連結",
        "e.g. solen-app/solen or paste a GitHub repo / release / branch URL",
    )
    pre_label = i18n("包含预发布版本（Pre-release）", "包含預發佈版本（Pre-release）", "Include pre-releases")
    blocks.append(
        {
            "type": "form",
            "fields": [
                {
                    "type": "text",
                    "key": "repo",
                    "label": repo_label["zh-Hans"],
                    "label_i18n": repo_label,
                    "placeholder": repo_ph["zh-Hans"],
                    "placeholder_i18n": repo_ph,
                    "value": single_line(repo_value, 256, fallback="") if repo_value.strip() else "",
                    "required": True,
                },
                {
                    "type": "bool",
                    "key": "include_prereleases",
                    "label": pre_label["zh-Hans"],
                    "label_i18n": pre_label,
                    "value": include_prereleases,
                },
            ],
        }
    )
    actions = [
        make_action("open_repo", i18n("打开仓库", "開啟儲存庫", "Open repository"), ["repo", "include_prereleases"])
    ]
    if from_starred:
        actions.append(make_action("back_starred", i18n("返回星标仓库", "返回星號儲存庫", "Back to starred"), []))
    title = i18n("浏览 GitHub 仓库", "瀏覽 GitHub 儲存庫", "Browse GitHub repository")
    return {"view": {"rev": rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": actions}}


def render_starred_repos_view(
    rev: int,
    starred_items: Sequence[dict[str, object]],
    *,
    has_more: bool,
    error_msg: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """渲染已星标仓库导航视图（首栏不带 `more`/`reuse`，次栏支持 `more` 连续分页加载）。"""
    mode_label = i18n("来源", "來源", "Source")
    starred_title = i18n("已星标仓库", "已加星號儲存庫", "Starred repositories")
    manual_title = i18n("输入指定仓库", "輸入指定儲存庫", "Enter repository")
    first_nav: dict[str, object] = {
        "type": "navigation",
        "key": "source_mode",
        "action": "switch_source_mode",
        "label": mode_label["zh-Hans"],
        "label_i18n": mode_label,
        "items": [
            {"id": "starred", "title": starred_title["zh-Hans"], "title_i18n": starred_title},
            {"id": "manual", "title": manual_title["zh-Hans"], "title_i18n": manual_title},
        ],
        "value": "starred",
        "tools": [make_action("refresh_starred", i18n("刷新", "重新整理", "Refresh"), [])],
    }
    repos_label = i18n("星标仓库", "星號儲存庫", "Starred")
    second_nav: dict[str, object] = {
        "type": "navigation",
        "key": "starred_repo",
        "action": "pick_starred_repo",
        "label": repos_label["zh-Hans"],
        "label_i18n": repos_label,
        "items": list(starred_items[:MAX_LIST_ITEMS]),
        "more": has_more,
        "tools": [],
    }
    blocks: list[dict[str, object]] = [first_nav, second_nav]
    if error_msg is not None:
        blocks.append(make_note(error_msg, error=True))
    elif starred_items:
        blocks.append(
            make_note(
                i18n(
                    "点选左侧已星标仓库查看其发行版、分支与标签源码。",
                    "點選左側已加星號儲存庫查看其發行版、分支與標籤原始碼。",
                    "Select a starred repository on the left to browse its releases, branches, and tags.",
                )
            )
        )
    else:
        blocks.append(
            make_note(
                i18n(
                    "当前账号暂无已星标仓库，可点击左侧「输入指定仓库」直接浏览任意仓库。",
                    "目前帳號暫無已加星號儲存庫，可點擊左側「輸入指定儲存庫」直接瀏覽任意儲存庫。",
                    "No starred repositories found. Click 'Enter repository' on the left to browse any repository.",
                )
            )
        )
    return {
        "view": {
            "rev": rev,
            "title": starred_title["zh-Hans"],
            "title_i18n": starred_title,
            "blocks": blocks,
            "actions": [],
        }
    }


def build_tab_navigation(current_tab: BrowseTab, *, from_starred: bool) -> dict[str, object]:
    """构造仓库首栏三类内容源切换导航（`releases` / `branches` / `tags`，首栏严格不带 `more`/`reuse`）。"""
    tab_label = i18n("内容源", "內容源", "Content")
    rel_t = i18n("发行版", "發行版", "Releases")
    br_t = i18n("分支源码", "分支原始碼", "Branches")
    tag_t = i18n("标签源码", "標籤原始碼", "Tags")
    tools: list[dict[str, object]] = [
        make_action("change_repo", i18n("切换仓库", "切換儲存庫", "Switch repo"), []),
        make_action("refresh_repo", i18n("刷新", "重新整理", "Refresh"), []),
    ]
    if from_starred:
        tools.insert(0, make_action("back_starred", i18n("星标列表", "星號清單", "Starred"), []))
    return {
        "type": "navigation",
        "key": "tab",
        "action": "switch_tab",
        "label": tab_label["zh-Hans"],
        "label_i18n": tab_label,
        "items": [
            {"id": "releases", "title": rel_t["zh-Hans"], "title_i18n": rel_t},
            {"id": "branches", "title": br_t["zh-Hans"], "title_i18n": br_t},
            {"id": "tags", "title": tag_t["zh-Hans"], "title_i18n": tag_t},
        ],
        "value": current_tab,
        "tools": tools[:3],
    }


@dataclass(frozen=True)
class AssetRow:
    """浏览列表中单条经过平台与校验元信息提取的 Release 资产或虚拟源码归档记录。"""

    item_id: str
    repo: str
    release_id: int
    tag_name: str
    prerelease: bool
    published_date: str
    asset_id: int
    name: str
    size: int
    browser_download_url: str
    api_asset_url: str
    native_digest: str | None
    is_source_archive: bool = False
    display_label: str = ""

    def to_ui_item(self, *, show_tag: bool) -> dict[str, object]:
        """转换为符合 `UiListItem` 严格白名单的多选列表条目对象。"""
        base_label = self.display_label or self.name
        raw_title = f"[{self.tag_name}] {base_label}" if show_tag else base_label
        title = single_line(raw_title, MAX_LABEL_BYTES)
        if self.is_source_archive:
            detail_str = single_line(f"Source archive · {self.name}", MAX_LABEL_BYTES)
        else:
            badge = format_platform_badge(self.name)
            size_str = format_bytes(self.size)
            sha_flag = "SHA-256" if self.native_digest else ""
            parts = [p for p in (badge, size_str, sha_flag) if p]
            detail_str = single_line(" · ".join(parts) if parts else size_str, MAX_LABEL_BYTES)

        item: dict[str, object] = {"id": self.item_id, "title": title, "detail": detail_str}
        caption_parts: list[str] = []
        if self.published_date:
            caption_parts.append(f"{self.tag_name} ({self.published_date})")
        if self.native_digest:
            short_hex = self.native_digest.removeprefix("sha256:")[:16]
            caption_parts.append(f"sha256:{short_hex}…")
        if caption_parts:
            item["caption"] = " · ".join(caption_parts)
        return item


@dataclass(frozen=True)
class RefArchiveRow:
    """分支或标签源码归档浏览行记录（`item_id` 限制在 1..=128 字节内）。"""

    item_id: str
    repo: str
    ref_kind: Literal["branch", "tag"]
    ref_name: str
    archive_ext: Literal["zip", "tar.gz"]
    short_sha: str
    is_default: bool = False
    is_protected: bool = False

    @property
    def archive_filename(self) -> str:
        """返回清晰的归档文件名 `<repo>-<safe_ref>.<zip|tar.gz>`。"""
        repo_short = self.repo.split("/", 1)[-1]
        return f"{repo_short}-{safe_ref_filename(self.ref_name)}.{self.archive_ext}"

    @property
    def download_url(self) -> str:
        """返回由 `github` 插件认领的规范源码归档链接。"""
        ns = "heads" if self.ref_kind == "branch" else "tags"
        return (
            f"https://github.com/{self.repo}/archive/refs/{ns}/{_quote_ref_segments(self.ref_name)}.{self.archive_ext}"
        )

    def to_ui_item(self) -> dict[str, object]:
        """转换为 `UiListItem`。"""
        fmt_upper = self.archive_ext.upper()
        title = single_line(f"{self.ref_name} ({fmt_upper})", MAX_LABEL_BYTES)
        badges: list[str] = []
        if self.is_default:
            badges.append("default")
        if self.is_protected:
            badges.append("protected")
        if self.short_sha:
            badges.append(self.short_sha)
        badges.append(self.archive_filename)
        return {
            "id": self.item_id,
            "title": title,
            "detail": single_line(" · ".join(badges), MAX_LABEL_BYTES),
        }


def build_release_nav_items(
    releases: Sequence[Mapping[str, object]],
    *,
    include_prereleases: bool,
) -> list[dict[str, object]]:
    """生成第二栏版本导航条目（首项为跨版本汇总，后续为各具体 Release）。"""
    filtered = [r for r in releases if include_prereleases or not bool(r.get("prerelease", False))]
    count = len(filtered)
    all_title = i18n("跨版本全部资产", "跨版本全部資產", "All loaded versions")
    all_detail = i18n(f"已加载 {count} 个版本", f"已載入 {count} 個版本", f"{count} versions loaded")
    items: list[dict[str, object]] = [
        {
            "id": ALL_RELEASES_ID,
            "title": all_title["zh-Hans"],
            "title_i18n": all_title,
            "detail": all_detail["zh-Hans"],
            "detail_i18n": all_detail,
        }
    ]
    first_stable_marked = False
    for rel in filtered:
        rel_id = rel.get("id")
        if not isinstance(rel_id, int) or isinstance(rel_id, bool):
            continue
        items.append(_single_release_nav_item(rel, rel_id, mark_latest=not first_stable_marked))
        if not bool(rel.get("prerelease", False)):
            first_stable_marked = True
    return items


def _single_release_nav_item(
    rel: Mapping[str, object],
    rel_id: int,
    *,
    mark_latest: bool,
) -> dict[str, object]:
    tag = str(rel.get("tag_name") or "").strip()
    name = str(rel.get("name") or "").strip()
    is_pre = bool(rel.get("prerelease", False))
    published = str(rel.get("published_at") or rel.get("created_at") or "")[:10]
    asset_count = len(solen_plugin.as_list(rel.get("assets")))

    title = single_line(f"{tag} · {name}" if (name and name != tag) else (tag or f"Release {rel_id}"), MAX_LABEL_BYTES)
    if is_pre:
        badge = i18n("预发布", "預發佈", "Pre-release")
    elif mark_latest:
        badge = i18n("最新", "最新", "Latest")
    else:
        badge = i18n("", "", "")

    detail_map: dict[str, str] = {}
    count_map = i18n(f"{asset_count} 个资产", f"{asset_count} 個資產", f"{asset_count} assets")
    for lang in ("zh-Hans", "zh-Hant", "en"):
        segs = [s for s in (badge[lang], published, count_map[lang]) if s]
        detail_map[lang] = single_line(" · ".join(segs), MAX_LABEL_BYTES)

    return {
        "id": str(rel_id),
        "title": title,
        "detail": detail_map["zh-Hans"],
        "detail_i18n": detail_map,
    }


def extract_asset_rows_from_release(repo: str, rel: Mapping[str, object]) -> list[AssetRow]:
    """从单个 GitHub Release JSON 对象提取所有上传资产及对应的 `Source code (.zip/.tar.gz)` 虚拟条目。"""
    rel_id = rel.get("id")
    if not isinstance(rel_id, int) or isinstance(rel_id, bool):
        return []
    raw_tag = str(rel.get("tag_name") or "").strip()
    tag = raw_tag or f"release-{rel_id}"
    is_pre = bool(rel.get("prerelease", False))
    is_draft = bool(rel.get("draft", False))
    pub_date = str(rel.get("published_at") or rel.get("created_at") or "")[:10]

    rows: list[AssetRow] = []
    for raw_item in solen_plugin.as_list(rel.get("assets")):
        raw = solen_plugin.as_mapping(raw_item)
        if raw is None:
            continue
        aid = raw.get("id")
        name = str(raw.get("name") or "").strip()
        if not isinstance(aid, int) or isinstance(aid, bool) or not name:
            continue
        raw_size = raw.get("size")
        size = raw_size if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size >= 0 else 0
        dl_url = str(raw.get("browser_download_url") or "").strip()
        api_url = str(raw.get("url") or f"https://api.github.com/repos/{repo}/releases/assets/{aid}").strip()
        rows.append(
            AssetRow(
                item_id=str(aid),
                repo=repo,
                release_id=rel_id,
                tag_name=tag,
                prerelease=is_pre,
                published_date=pub_date,
                asset_id=aid,
                name=name,
                size=size,
                browser_download_url=dl_url,
                api_asset_url=api_url,
                native_digest=extract_asset_digest(raw),
            )
        )

    if raw_tag and not is_draft:
        repo_short = repo.split("/", 1)[-1]
        safe_tag = safe_ref_filename(raw_tag)
        quoted_tag = _quote_ref_segments(raw_tag)
        rows.extend(
            [
                AssetRow(
                    item_id=f"srczip:{rel_id}",
                    repo=repo,
                    release_id=rel_id,
                    tag_name=raw_tag,
                    prerelease=is_pre,
                    published_date=pub_date,
                    asset_id=0,
                    name=f"{repo_short}-{safe_tag}.zip",
                    size=0,
                    browser_download_url=f"https://github.com/{repo}/archive/refs/tags/{quoted_tag}.zip",
                    api_asset_url=f"https://api.github.com/repos/{repo}/zipball/{quoted_tag}",
                    native_digest=None,
                    is_source_archive=True,
                    display_label="Source code (.zip)",
                ),
                AssetRow(
                    item_id=f"srctar:{rel_id}",
                    repo=repo,
                    release_id=rel_id,
                    tag_name=raw_tag,
                    prerelease=is_pre,
                    published_date=pub_date,
                    asset_id=0,
                    name=f"{repo_short}-{safe_tag}.tar.gz",
                    size=0,
                    browser_download_url=f"https://github.com/{repo}/archive/refs/tags/{quoted_tag}.tar.gz",
                    api_asset_url=f"https://api.github.com/repos/{repo}/tarball/{quoted_tag}",
                    native_digest=None,
                    is_source_archive=True,
                    display_label="Source code (.tar.gz)",
                ),
            ]
        )
    return rows


@dataclass(frozen=True)
class ReleaseBrowseViewSpec:
    """渲染仓库 Release 资产筛选多选主视图的完整输入快照。"""

    req_id: int
    rev: int
    current_repo: str
    from_starred: bool
    release_items: Sequence[dict[str, object]]
    selected_release: str
    releases_more: bool
    reuse_releases: bool
    os_filter: str
    arch_filter: str
    kind_filter: str
    keyword: str
    candidate_rows: Sequence[AssetRow]
    notice: Mapping[str, str] | None = None
    error_notice: bool = False
    emitted_ids: list[str] = field(default_factory=list)


def render_release_assets_view(spec: ReleaseBrowseViewSpec) -> dict[str, object]:
    """构造带双栏导航（内容源 + 版本）、即时枚举筛选与 256 KiB 预算连续多选列表的发行版视图。"""
    tab_nav = build_tab_navigation("releases", from_starred=spec.from_starred)
    rel_label = i18n("发行版本", "發行版本", "Releases")
    rel_nav: dict[str, object] = {
        "type": "navigation",
        "key": "release",
        "action": "select_release",
        "label": rel_label["zh-Hans"],
        "label_i18n": rel_label,
        "items": [] if spec.reuse_releases else list(spec.release_items[:MAX_LIST_ITEMS]),
        "more": spec.releases_more,
        "tools": [],
    }
    if spec.selected_release:
        rel_nav["value"] = spec.selected_release
    if spec.reuse_releases:
        rel_nav["reuse"] = True

    blocks: list[dict[str, object]] = [tab_nav, rel_nav]
    if spec.notice is not None:
        blocks.append(make_note(spec.notice, error=spec.error_notice))
    blocks.append({"type": "form", "fields": _build_release_filter_fields(spec)})

    assets_label = i18n("发行版资产", "發行版資產", "Release assets")
    multi_block: dict[str, object] = {
        "type": "multi_list",
        "key": "assets",
        "label": assets_label["zh-Hans"],
        "label_i18n": assets_label,
        "items": [],
        "value": [],
        "more": False,
    }
    blocks.append(multi_block)

    actions = [
        make_action("apply_filter", i18n("筛选", "篩選", "Filter"), ["os", "arch", "kind", "keyword"]),
        make_action("import_assets", i18n("预览下载", "預覽下載", "Review"), ["assets"]),
    ]
    result: dict[str, object] = {
        "view": {
            "rev": spec.rev,
            "title": single_line(spec.current_repo, MAX_LABEL_BYTES),
            "blocks": blocks,
            "actions": actions,
        }
    }
    _fill_initial_assets_within_budget(spec.req_id, result, multi_block, spec)
    return result


def _build_release_filter_fields(spec: ReleaseBrowseViewSpec) -> list[dict[str, object]]:
    os_label = i18n("操作系统", "作業系統", "Operating system")
    arch_label = i18n("芯片架构", "晶片架構", "Architecture")
    kind_label = i18n("资产范围", "資產範圍", "Asset scope")
    kw_label = i18n("文件名筛选", "檔案名稱篩選", "Filename filter")
    kw_ph = i18n("输入关键词，按回车筛选", "輸入關鍵字，按 Enter 篩選", "Filter by filename, press Enter")
    return [
        {
            "type": "enum",
            "key": "os",
            "on_change": "apply_filter",
            "label": os_label["zh-Hans"],
            "label_i18n": os_label,
            "value": spec.os_filter,
            "options": [
                {"value": "all", "label": "全部系统", "label_i18n": i18n("全部系统", "全部系統", "All OS")},
                {"value": "macos", "label": "macOS", "label_i18n": i18n("macOS", "macOS", "macOS")},
                {"value": "windows", "label": "Windows", "label_i18n": i18n("Windows", "Windows", "Windows")},
                {"value": "linux", "label": "Linux", "label_i18n": i18n("Linux", "Linux", "Linux")},
            ],
        },
        {
            "type": "enum",
            "key": "arch",
            "on_change": "apply_filter",
            "label": arch_label["zh-Hans"],
            "label_i18n": arch_label,
            "value": spec.arch_filter,
            "options": [
                {"value": "all", "label": "全部架构", "label_i18n": i18n("全部架构", "全部架構", "All Arch")},
                {
                    "value": "arm64",
                    "label": "arm64 / aarch64",
                    "label_i18n": i18n("arm64 / aarch64", "arm64 / aarch64", "arm64 / aarch64"),
                },
                {
                    "value": "x64",
                    "label": "x64 / x86_64",
                    "label_i18n": i18n("x64 / x86_64", "x64 / x86_64", "x64 / x86_64"),
                },
            ],
        },
        {
            "type": "enum",
            "key": "kind",
            "on_change": "apply_filter",
            "label": kind_label["zh-Hans"],
            "label_i18n": kind_label,
            "value": spec.kind_filter,
            "options": [
                {
                    "value": "with_source",
                    "label": "含源码归档 Source code (.zip/.tar.gz)",
                    "label_i18n": i18n(
                        "含源码归档 Source code (.zip/.tar.gz)",
                        "含原始碼歸檔 Source code (.zip/.tar.gz)",
                        "Packages + Source code (.zip/.tar.gz)",
                    ),
                },
                {
                    "value": "packages",
                    "label": "主安装包（隐藏源码与校验签名）",
                    "label_i18n": i18n(
                        "主安装包（隐藏源码与校验签名）",
                        "主安裝套件（隱藏原始碼與校驗簽章）",
                        "Primary packages only",
                    ),
                },
                {
                    "value": "all",
                    "label": "全部含校验签名",
                    "label_i18n": i18n(
                        "全部含校验签名",
                        "全部含校驗簽章",
                        "All (incl. checksums & signatures)",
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
            "value": spec.keyword,
        },
    ]


def _fill_initial_assets_within_budget(
    req_id: int,
    result: dict[str, object],
    multi_block: dict[str, object],
    spec: ReleaseBrowseViewSpec,
) -> None:
    base_len = len(json.dumps({"id": req_id, "ok": result}, ensure_ascii=True, allow_nan=False)) + 1
    budget = MAX_BROWSE_REPLY_BYTES - base_len
    if budget < 0:
        solen_plugin.fail("other", "浏览响应超出单行 256 KiB 协议上限")

    show_tag = spec.selected_release == ALL_RELEASES_ID
    items, consumed = slice_asset_batch(spec.candidate_rows, budget=budget, show_tag=show_tag)
    spec.emitted_ids.extend(row.item_id for row in spec.candidate_rows[:consumed])
    multi_block["items"] = items
    multi_block["more"] = consumed < len(spec.candidate_rows) or (show_tag and spec.releases_more)


def slice_asset_batch(
    rows: Sequence[AssetRow],
    *,
    budget: int = EXTEND_BUDGET_BYTES,
    show_tag: bool,
) -> tuple[list[dict[str, object]], int]:
    """按单批最多 100 项与剩余 ASCII JSON 字节预算切出一批发行版 `UiListItem`。"""
    out: list[dict[str, object]] = []
    remaining = budget
    consumed = 0
    for row in rows[:MAX_LIST_ITEMS]:
        ui_item = row.to_ui_item(show_tag=show_tag)
        cost = len(json.dumps(ui_item, ensure_ascii=True, allow_nan=False)) + 2
        if cost > remaining:
            break
        remaining -= cost
        out.append(ui_item)
        consumed += 1
    return out, consumed


@dataclass(frozen=True)
class RefBrowseViewSpec:
    """渲染分支源码（`branches`）或标签源码（`tags`）分页多选视图的输入快照。"""

    req_id: int
    rev: int
    current_repo: str
    tab: Literal["branches", "tags"]
    from_starred: bool
    archive_fmt: str
    keyword: str
    candidate_rows: Sequence[RefArchiveRow]
    api_more: bool
    notice: Mapping[str, str] | None = None
    emitted_ids: list[str] = field(default_factory=list)


def render_ref_archives_view(spec: RefBrowseViewSpec) -> dict[str, object]:
    """构造单栏内容源导航 + 归档格式/名称筛选表单 + 末尾连续 `multi_list` 的分支或标签源码视图。"""
    tab_nav = build_tab_navigation(spec.tab, from_starred=spec.from_starred)
    blocks: list[dict[str, object]] = [tab_nav]
    if spec.notice is not None:
        blocks.append(make_note(spec.notice))

    fmt_label = i18n("归档格式", "歸檔格式", "Archive format")
    kw_label = (
        i18n("分支名筛选", "分支名篩選", "Branch filter")
        if spec.tab == "branches"
        else i18n("标签名筛选", "標籤名篩選", "Tag filter")
    )
    kw_ph = i18n("输入关键词，按回车筛选", "輸入關鍵字，按 Enter 篩選", "Filter by name, press Enter")
    blocks.append(
        {
            "type": "form",
            "fields": [
                {
                    "type": "enum",
                    "key": "archive_fmt",
                    "on_change": "apply_ref_filter",
                    "label": fmt_label["zh-Hans"],
                    "label_i18n": fmt_label,
                    "value": spec.archive_fmt,
                    "options": [
                        {
                            "value": "zip",
                            "label": "ZIP (.zip)",
                            "label_i18n": i18n("ZIP (.zip)", "ZIP (.zip)", "ZIP (.zip)"),
                        },
                        {
                            "value": "tar.gz",
                            "label": "TAR.GZ (.tar.gz)",
                            "label_i18n": i18n("TAR.GZ (.tar.gz)", "TAR.GZ (.tar.gz)", "TAR.GZ (.tar.gz)"),
                        },
                        {
                            "value": "all",
                            "label": "全部格式（ZIP + TAR.GZ）",
                            "label_i18n": i18n(
                                "全部格式（ZIP + TAR.GZ）", "全部格式（ZIP + TAR.GZ）", "All formats (ZIP + TAR.GZ)"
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
                    "value": spec.keyword,
                },
            ],
        }
    )

    list_label = (
        i18n("分支源码归档", "分支原始碼歸檔", "Branch source archives")
        if spec.tab == "branches"
        else i18n("标签源码归档", "標籤原始碼歸檔", "Tag source archives")
    )
    multi_block: dict[str, object] = {
        "type": "multi_list",
        "key": "ref_archives",
        "label": list_label["zh-Hans"],
        "label_i18n": list_label,
        "items": [],
        "value": [],
        "more": False,
    }
    blocks.append(multi_block)

    actions = [
        make_action("apply_ref_filter", i18n("筛选", "篩選", "Filter"), ["archive_fmt", "keyword"]),
        make_action("import_refs", i18n("预览下载", "預覽下載", "Review"), ["ref_archives"]),
    ]
    result: dict[str, object] = {
        "view": {
            "rev": spec.rev,
            "title": single_line(spec.current_repo, MAX_LABEL_BYTES),
            "blocks": blocks,
            "actions": actions,
        }
    }
    base_len = len(json.dumps({"id": spec.req_id, "ok": result}, ensure_ascii=True, allow_nan=False)) + 1
    budget = MAX_BROWSE_REPLY_BYTES - base_len
    if budget < 0:
        solen_plugin.fail("other", "浏览响应超出单行 256 KiB 协议上限")

    items, consumed = slice_ref_batch(spec.candidate_rows, budget=budget)
    spec.emitted_ids.extend(row.item_id for row in spec.candidate_rows[:consumed])
    multi_block["items"] = items
    multi_block["more"] = consumed < len(spec.candidate_rows) or spec.api_more
    return result


def slice_ref_batch(
    rows: Sequence[RefArchiveRow],
    *,
    budget: int = EXTEND_BUDGET_BYTES,
) -> tuple[list[dict[str, object]], int]:
    """按单批最多 100 项与剩余 ASCII JSON 字节预算切出一批分支或标签源码 `UiListItem`。"""
    out: list[dict[str, object]] = []
    remaining = budget
    consumed = 0
    for row in rows[:MAX_LIST_ITEMS]:
        ui_item = row.to_ui_item()
        cost = len(json.dumps(ui_item, ensure_ascii=True, allow_nan=False)) + 2
        if cost > remaining:
            break
        remaining -= cost
        out.append(ui_item)
        consumed += 1
    return out, consumed

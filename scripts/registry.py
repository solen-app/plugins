"""Solen 插件仓库校验（verify）、发布与索引生成（publish）、定时跟进上游发版（follow）命令行入口。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from registry_minisign import (
    PermissionDelta,
    diff_plugin_permissions,
    index_trusted_comment,
    sign_and_verify_index_files,
    verify_minisign_file,
)
from registry_pack import (
    SHA256_HEX_LEN,
    BuiltChannel,
    RegistryError,
    RuntimeEnv,
    RuntimeOverrides,
    as_dict,
    as_list,
    channels_of,
    default_channel_of,
    diff_zip_packages,
    expand_provides_claims,
    fetch_optional_url_bytes,
    load_manifest,
    locked_follow_version,
    resolve_runtime_env,
    validate_manifest_compat,
    validate_plugin_source_tree,
    verify_and_pack_channel,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

MAX_HISTORY_ITEMS = 50
MIN_PLUGIN_REL_PARTS = 2
CHANGELOG_HEADING_RE = re.compile(r"^##\s+\[?([^\]\s]+)\]?(?:\s*[-–—]\s*\d{4}-\d{2}-\d{2})?\s*(.*)$")


@dataclass(frozen=True)
class PrChangeNotice:
    """PR 相对基线分支的单个插件变更检查结论。"""

    plugin_id: str
    follow_warning: str | None


@dataclass(frozen=True)
class VerifyOptions:
    """`verify` 子命令选项。"""

    repo_dir: Path
    runtime: RuntimeEnv
    out_dir: Path
    base_ref: str | None = None
    only_changed: bool = False
    plugin_filter: Sequence[str] | None = None
    prev_index: Mapping[str, object] | None = None
    prev_index_v2: Mapping[str, object] | None = None
    summary_out: Path | None = None


@dataclass(frozen=True)
class PublishOptions:
    """`publish` 子命令选项。"""

    repo_dir: Path
    repository: str
    commit: str
    artifacts_dir: Path
    out_index: Path
    prev_index: Mapping[str, object] | None
    upload: bool
    now_ts: int
    out_index_v2: Path | None = None
    prev_index_v2: Mapping[str, object] | None = None
    minisign_key_file: Path | None = None
    minisign_pub_file: Path | None = None


def discover_plugin_dirs(repo_dir: Path) -> list[Path]:
    """按插件编号字母序枚举 `plugins/*/` 目录，拒绝 `plugins/` 下的散落文件。"""
    plugins_root = repo_dir / "plugins"
    if not plugins_root.is_dir():
        msg = f"找不到 plugins/ 目录：{plugins_root}"
        raise RegistryError(msg)
    dirs: list[Path] = []
    for entry in sorted(plugins_root.iterdir()):
        if entry.name.startswith("."):
            continue
        if not entry.is_dir():
            msg = f"plugins/ 根部不允许直接放置文件：{entry.name}"
            raise RegistryError(msg)
        dirs.append(entry)
    if not dirs:
        msg = "plugins/ 下没有任何插件目录"
        raise RegistryError(msg)
    return dirs


def _git_output(repo_dir: Path, args: Sequence[str]) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        msg = f"git {' '.join(args)} 失败：{completed.stderr.strip()}"
        raise RegistryError(msg)
    return completed.stdout


def _git_show_json_at_ref(repo_dir: Path, ref: str, rel_path: str) -> dict[str, object] | None:
    completed = subprocess.run(
        ["git", "-C", str(repo_dir), "show", f"{ref}:{rel_path}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        return None
    return as_dict(json.loads(completed.stdout))


def check_pr_changes(repo_dir: Path, base_ref: str) -> tuple[set[str], dict[str, PrChangeNotice]]:
    """对比 `base_ref...HEAD` 的改动：强制代码变更递增版本号，并识别新增或修改的 `follow` 声明。"""
    diff_out = _git_output(repo_dir, ["diff", "--name-only", f"{base_ref}...HEAD", "--", "plugins/"])
    changed_files = [line.strip() for line in diff_out.splitlines() if line.strip()]
    by_plugin: dict[str, list[str]] = {}
    for rel in changed_files:
        parts = Path(rel).parts
        if len(parts) >= MIN_PLUGIN_REL_PARTS and parts[0] == "plugins":
            by_plugin.setdefault(parts[1], []).append("/".join(parts[2:]))

    notices: dict[str, PrChangeNotice] = {}
    for plugin_id, rel_files in sorted(by_plugin.items()):
        pdir = repo_dir / "plugins" / plugin_id
        if not pdir.exists():
            continue
        head_manifest = load_manifest(pdir)
        base_manifest = _git_show_json_at_ref(repo_dir, base_ref, f"plugins/{plugin_id}/plugin.json")

        follow_warning = _detect_follow_change(plugin_id, base_manifest, head_manifest)
        if base_manifest is not None:
            _enforce_version_bump(repo_dir, base_ref, plugin_id, rel_files, (base_manifest, head_manifest))
        notices[plugin_id] = PrChangeNotice(plugin_id=plugin_id, follow_warning=follow_warning)

    return set(by_plugin), notices


def _detect_follow_change(
    plugin_id: str,
    base_manifest: Mapping[str, object] | None,
    head_manifest: Mapping[str, object],
) -> str | None:
    head_follow = head_manifest.get("follow")
    base_follow = base_manifest.get("follow") if base_manifest is not None else None
    if not isinstance(head_follow, str) or not head_follow.strip():
        return None
    if base_manifest is None or base_follow != head_follow:
        prev_desc = f"（原为 `{base_follow}`）" if base_follow else "（新增声明）"
        return (
            f'插件 `{plugin_id}` 声明了自动跟随上游发版 `follow: "{head_follow}"`{prev_desc}。'
            f"合并后 PyPI 上 `{head_follow}` 的后续新版本将不经人工审阅自动构建并上架。"
        )
    return None


def _enforce_version_bump(
    repo_dir: Path,
    base_ref: str,
    plugin_id: str,
    rel_files: Sequence[str],
    manifests: tuple[Mapping[str, object], Mapping[str, object]],
) -> None:
    base_manifest, head_manifest = manifests
    base_ver = str(base_manifest.get("version") or "")
    head_ver = str(head_manifest.get("version") or "")
    non_lock_changed = [f for f in rel_files if not (f.startswith("locks/") and f.endswith(".json"))]
    if non_lock_changed and head_ver == base_ver:
        msg = (
            f"插件 {plugin_id} 修改了非锁定文件（{', '.join(non_lock_changed)}），"
            f"但 plugin.json 的 version 仍为 {head_ver!r}，请递增版本号"
        )
        raise RegistryError(msg)

    if head_ver != base_ver:
        return

    follow_pkg = head_manifest.get("follow")
    if not isinstance(follow_pkg, str) or not follow_pkg.strip():
        msg = f"插件 {plugin_id} 修改了锁定文件且未声明 follow，请递增 plugin.json 的 version（当前 {head_ver!r}）"
        raise RegistryError(msg)

    for rel in rel_files:
        if not (rel.startswith("locks/") and rel.endswith(".json")):
            continue
        base_lock = _git_show_json_at_ref(repo_dir, base_ref, f"plugins/{plugin_id}/{rel}")
        head_lock_path = repo_dir / "plugins" / plugin_id / rel
        if base_lock is None or not head_lock_path.is_file():
            continue
        head_lock = as_dict(json.loads(head_lock_path.read_text(encoding="utf-8"))) or {}
        old_pkg_ver = locked_follow_version(base_lock, follow_pkg)
        new_pkg_ver = locked_follow_version(head_lock, follow_pkg)
        if old_pkg_ver == new_pkg_ver:
            msg = (
                f"插件 {plugin_id} 修改了 {rel}，但 follow 包 {follow_pkg!r} 版本仍为 {new_pkg_ver!r} "
                f"且清单 version 未变（{head_ver!r}），会产生同版本号不同包内容冲突"
            )
            raise RegistryError(msg)


def load_previous_index(
    *,
    prev_index_file: Path | None = None,
    prev_index_url: str | None = None,
) -> dict[str, object] | None:
    """加载已发布的 `index.json`（文件或远程 URL，404 返回 `None`）。"""
    if prev_index_file is not None:
        if not prev_index_file.is_file():
            return None
        return as_dict(json.loads(prev_index_file.read_text(encoding="utf-8")))
    if prev_index_url:
        raw = fetch_optional_url_bytes(prev_index_url)
        if raw is None:
            return None
        parsed = as_dict(json.loads(raw.decode("utf-8")))
        if parsed is None:
            msg = f"远程索引 {prev_index_url} 顶层不是 JSON 对象"
            raise RegistryError(msg)
        return parsed
    return None


def _prev_channel_entry(
    prev_index: Mapping[str, object] | None,
    plugin_id: str,
    channel: str,
) -> dict[str, object] | None:
    if prev_index is None:
        return None
    for item in as_list(prev_index.get("plugins")):
        plugin_obj = as_dict(item)
        if plugin_obj is not None and plugin_obj.get("id") == plugin_id:
            channels = as_dict(plugin_obj.get("channels")) or {}
            return as_dict(channels.get(channel))
    return None


def _prev_v2_channel_releases(
    prev_index_v2: Mapping[str, object] | None,
    plugin_id: str,
    channel: str,
) -> list[dict[str, object]]:
    if prev_index_v2 is None:
        return []
    for item in as_list(prev_index_v2.get("plugins")):
        plugin_obj = as_dict(item)
        if plugin_obj is not None and plugin_obj.get("id") == plugin_id:
            channels = as_dict(plugin_obj.get("channels")) or {}
            return [rel for rel in (as_dict(x) for x in as_list(channels.get(channel))) if rel is not None]
    return []


def _all_prev_channel_releases(
    prev_index: Mapping[str, object] | None,
    prev_index_v2: Mapping[str, object] | None,
    plugin_id: str,
    channel: str,
) -> list[dict[str, object]]:
    releases = _prev_v2_channel_releases(prev_index_v2, plugin_id, channel)
    seen = {str(r.get("version") or "") for r in releases}
    prev_v1 = _prev_channel_entry(prev_index, plugin_id, channel)
    if prev_v1 is not None:
        v1_ver = str(prev_v1.get("version") or "")
        if v1_ver not in seen:
            releases.append(prev_v1)
    return releases


def _prev_plugin_entry(prev_index: Mapping[str, object] | None, plugin_id: str) -> dict[str, object] | None:
    if prev_index is None:
        return None
    for item in as_list(prev_index.get("plugins")):
        plugin_obj = as_dict(item)
        if plugin_obj is not None and plugin_obj.get("id") == plugin_id:
            return plugin_obj
    return None


def _download_verified_prev_zip(prev_ch: Mapping[str, object] | None) -> bytes | None:
    if prev_ch is None:
        return None
    url = str(prev_ch.get("url") or "")
    expected_sha = str(prev_ch.get("sha256") or "")
    if not url:
        return None
    raw = fetch_optional_url_bytes(url)
    if raw is None:
        return None
    if len(expected_sha) == SHA256_HEX_LEN and hashlib.sha256(raw).hexdigest() != expected_sha:
        msg = f"已发布包 {url} 的实际 SHA-256 与索引记录（{expected_sha}）不一致"
        raise RegistryError(msg)
    return raw


def _format_permission_delta(plugin_id: str, channel: str, delta: PermissionDelta) -> str:
    parts: list[str] = []
    if delta.added_permissions:
        perms = ", ".join(f"`{p}`" for p in delta.added_permissions)
        parts.append(f"新增权限：{perms}")
    if delta.escalated_any_host:
        parts.append("放宽认领范围至全网（`any_host: true`）")
    if delta.added_hosts:
        hosts = ", ".join(f"`{h}`" for h in delta.added_hosts)
        parts.append(f"新增认领域名：{hosts}")
    return f"插件 `{plugin_id}`（`{channel}`）升级存在权限增量（{'；'.join(parts)}），宿主升级时须二次确认。"


def _effective_claims(
    claims: Sequence[object],
    provides: Mapping[str, object] | None,
) -> list[object]:
    if not provides:
        return list(claims)
    return [*claims, *expand_provides_claims({"provides": provides})]


def _prev_permissions_and_claims(
    prev_index: Mapping[str, object] | None,
    prev_index_v2: Mapping[str, object] | None,
    plugin_id: str,
    channel: str,
) -> tuple[list[str], list[object]] | None:
    prev_v2 = _prev_v2_channel_releases(prev_index_v2, plugin_id, channel)
    if prev_v2:
        latest = prev_v2[0]
        perms = [str(p) for p in as_list(latest.get("permissions")) if isinstance(p, str)]
        claims = _effective_claims(as_list(latest.get("claims")), as_dict(latest.get("provides")))
        return perms, claims
    prev_v1_plugin = _prev_plugin_entry(prev_index, plugin_id)
    if prev_v1_plugin is None:
        return None
    perms = [str(p) for p in as_list(prev_v1_plugin.get("permissions")) if isinstance(p, str)]
    claims = as_list(prev_v1_plugin.get("claims"))
    return perms, claims


def format_verify_summary(
    built_items: Sequence[BuiltChannel],
    notices: Mapping[str, PrChangeNotice],
    prev_index: Mapping[str, object] | None,
    prev_index_v2: Mapping[str, object] | None = None,
) -> str:
    """生成用于 GitHub Step Summary 或 PR 评论的校验与包差异报告。"""
    lines: list[str] = ["## 插件构建与一致性检查报告", ""]
    warnings = [n.follow_warning for n in notices.values() if n.follow_warning]
    perm_deltas: dict[tuple[str, str], PermissionDelta] = {}
    for item in built_items:
        prev_scope = _prev_permissions_and_claims(prev_index, prev_index_v2, item.plugin_id, item.channel)
        if prev_scope is None:
            continue
        item_effective_claims = _effective_claims(item.claims, item.provides)
        delta = diff_plugin_permissions(prev_scope[0], item.permissions, prev_scope[1], item_effective_claims)
        if delta.requires_confirmation:
            perm_deltas[(item.plugin_id, item.channel)] = delta
            warnings.append(_format_permission_delta(item.plugin_id, item.channel, delta))
    if warnings:
        lines.append("> [!WARNING]")
        lines.extend(f"> - {w}" for w in warnings)
        lines.append("")

    lines.extend(
        [
            "| 插件 | 渠道 | 发布版本 | 最低 Solen 版本 | 隔离状态 | 认领规则（`ask` / 测试数） | 包大小 | SHA-256 |",
            "|---|---|---|---|---|---|---:|---|",
        ]
    )
    for item in built_items:
        rules_desc = f"{item.total_rules}（`ask` {item.ask_rules} / 测试 {item.tested_urls}）"
        compat_desc = f"`{item.min_solen_version}`" if item.min_solen_version else "0.6.x+"
        lines.append(
            f"| `{item.plugin_id}` | `{item.channel}` | `{item.published_version}` | {compat_desc} | "
            f"{item.isolation} | {rules_desc} | {item.size:,} B | `{item.sha256[:16]}…` |"
        )
    lines.append("")

    for item in built_items:
        prev_releases = _all_prev_channel_releases(prev_index, prev_index_v2, item.plugin_id, item.channel)
        prev_ch = prev_releases[0] if prev_releases else None
        prev_ver = str(prev_ch.get("version")) if prev_ch else None
        title_suffix = f"（对比上一版 `{prev_ver}`）" if prev_ver else "（首次上架）"
        lines.append(f"### `{item.plugin_id}` · `{item.channel}` → `{item.published_version}`{title_suffix}")
        item_delta = perm_deltas.get((item.plugin_id, item.channel))
        if item_delta is not None:
            lines.append(f"- **权限增量提示**：{_format_permission_delta(item.plugin_id, item.channel, item_delta)}")
        prev_zip = _download_verified_prev_zip(prev_ch)
        lines.extend(diff_zip_packages(prev_zip, item.zip_path.read_bytes()))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _assert_not_mutating_published(
    built: BuiltChannel,
    prev_releases: Sequence[Mapping[str, object]],
) -> None:
    for prev_ch in prev_releases:
        if (
            str(prev_ch.get("version") or "") == built.published_version
            and str(prev_ch.get("sha256") or "") != built.sha256
        ):
            msg = (
                f"插件 {built.plugin_id} ({built.channel}) 的版本 {built.published_version} 已在索引中发布，"
                f"但当前构建产物 SHA-256 ({built.sha256}) 与已发布包 ({prev_ch.get('sha256')}) 不同；"
                "请递增版本号"
            )
            raise RegistryError(msg)


def discover_example_dirs(repo_dir: Path) -> list[Path]:
    """按编号字母序枚举可选的 `examples/*/` 示例插件目录（仅供本地与 CI 校验，不上架公开索引）。"""
    examples_root = repo_dir / "examples"
    if not examples_root.is_dir():
        return []
    dirs: list[Path] = []
    for entry in sorted(examples_root.iterdir()):
        if entry.name.startswith("."):
            continue
        if not entry.is_dir():
            msg = f"examples/ 根部不允许直接放置文件：{entry.name}"
            raise RegistryError(msg)
        dirs.append(entry)
    return dirs


def _verify_example_dirs(repo_dir: Path, runtime: RuntimeEnv) -> None:
    example_dirs = discover_example_dirs(repo_dir)
    if not example_dirs:
        return
    with tempfile.TemporaryDirectory(prefix="solen-examples-verify-") as tmp_out:
        out_path = Path(tmp_out)
        for pdir in example_dirs:
            manifest = validate_plugin_source_tree(pdir)
            for ch_name, is_pre in channels_of(manifest).items():
                verify_and_pack_channel(pdir, ch_name, prerelease=is_pre, runtime=runtime, out_dir=out_path)


def run_verify_command(opts: VerifyOptions) -> list[BuiltChannel]:
    """执行仓库与插件清单校验、渠道构建、沙盒测试及确定性打包。"""
    all_dirs = discover_plugin_dirs(opts.repo_dir)
    for pdir in all_dirs:
        validate_plugin_source_tree(pdir)
    if not opts.plugin_filter and not opts.only_changed:
        _verify_example_dirs(opts.repo_dir, opts.runtime)

    notices: dict[str, PrChangeNotice] = {}
    changed_ids: set[str] = set()
    if opts.base_ref:
        changed_ids, notices = check_pr_changes(opts.repo_dir, opts.base_ref)

    selected_dirs = list(all_dirs)
    if opts.plugin_filter:
        wanted = set(opts.plugin_filter)
        selected_dirs = [d for d in all_dirs if d.name in wanted]
        missing = wanted - {d.name for d in selected_dirs}
        if missing:
            msg = f"指定的插件不存在：{sorted(missing)}"
            raise RegistryError(msg)
    elif opts.only_changed and opts.base_ref:
        selected_dirs = [d for d in all_dirs if d.name in changed_ids]

    built_all: list[BuiltChannel] = []
    for pdir in selected_dirs:
        manifest = load_manifest(pdir)
        for ch_name, is_pre in channels_of(manifest).items():
            built = verify_and_pack_channel(
                pdir,
                ch_name,
                prerelease=is_pre,
                runtime=opts.runtime,
                out_dir=opts.out_dir,
            )
            prev_list = _all_prev_channel_releases(opts.prev_index, opts.prev_index_v2, built.plugin_id, ch_name)
            _assert_not_mutating_published(built, prev_list)
            built_all.append(built)

    if opts.summary_out is not None:
        summary_md = (
            format_verify_summary(built_all, notices, opts.prev_index, opts.prev_index_v2)
            if built_all
            else "## 插件构建与一致性检查报告\n\n本次变更未涉及 `plugins/` 目录，全部插件源码结构核对通过。\n"
        )
        opts.summary_out.parent.mkdir(parents=True, exist_ok=True)
        opts.summary_out.write_text(summary_md, encoding="utf-8")
    return built_all


def extract_changelog_summary(plugin_dir: Path, published_version: str, manifest_version: str) -> str | None:
    """从插件可选的 `CHANGELOG.md` 提取对应版本的一句话说明。"""
    changelog = plugin_dir / "CHANGELOG.md"
    if not changelog.is_file():
        return None
    lines = changelog.read_text(encoding="utf-8").splitlines()
    for idx, raw_line in enumerate(lines):
        matched = CHANGELOG_HEADING_RE.match(raw_line.strip())
        if matched is None:
            continue
        ver_token, inline_summary = matched.group(1), matched.group(2).strip()
        if ver_token not in (published_version, manifest_version):
            continue
        if inline_summary:
            return inline_summary
        for next_line in lines[idx + 1 :]:
            stripped = next_line.strip()
            if stripped.startswith("## "):
                break
            cleaned = stripped.lstrip("-* ").strip()
            if cleaned:
                return cleaned
    return None


def _default_release_summary(
    plugin_dir: Path,
    manifest: Mapping[str, object],
    built: BuiltChannel,
) -> str:
    from_log = extract_changelog_summary(plugin_dir, built.published_version, built.manifest_version)
    if from_log:
        return from_log
    follow_pkg = manifest.get("follow")
    if isinstance(follow_pkg, str) and follow_pkg and built.package_version:
        return f"跟随 {follow_pkg} {built.package_version} 发布"
    return f"发布 {built.published_version}"


def _ensure_release_uploaded(repository: str, commit: str, built: BuiltChannel) -> None:
    view = subprocess.run(
        ["gh", "release", "view", built.tag, "-R", repository, "--json", "assets"],
        capture_output=True,
        text=True,
        check=False,
    )
    if view.returncode == 0:
        payload = as_dict(json.loads(view.stdout)) or {}
        for raw_asset in as_list(payload.get("assets")):
            asset = as_dict(raw_asset)
            if asset is not None and asset.get("name") == built.asset_name:
                digest = str(asset.get("digest") or "")
                if digest.startswith("sha256:") and digest.removeprefix("sha256:") != built.sha256:
                    msg = f"GitHub Release {built.tag} 已存在但资产摘要不符：{digest} != sha256:{built.sha256}"
                    raise RegistryError(msg)
                return
        _run_gh(["release", "upload", built.tag, str(built.zip_path), "-R", repository])
        return

    title = f"{built.plugin_id} ({built.channel}) {built.published_version}"
    notes = (
        f"插件 `{built.plugin_id}` 渠道 `{built.channel}` 版本 `{built.published_version}`\n\nSHA-256: `{built.sha256}`"
    )
    _run_gh(
        [
            "release",
            "create",
            built.tag,
            str(built.zip_path),
            "-R",
            repository,
            "--target",
            commit,
            "--title",
            title,
            "--notes",
            notes,
        ]
    )


def _upload_index_release(repository: str, commit: str, index_paths: Sequence[Path]) -> None:
    paths = [str(p) for p in index_paths]
    view = subprocess.run(
        ["gh", "release", "view", "index", "-R", repository, "--json", "tagName"],
        capture_output=True,
        text=True,
        check=False,
    )
    if view.returncode == 0:
        _run_gh(["release", "upload", "index", *paths, "--clobber", "-R", repository])
        return
    _run_gh(
        [
            "release",
            "create",
            "index",
            *paths,
            "-R",
            repository,
            "--target",
            commit,
            "--title",
            "Plugin Registry Index",
            "--notes",
            "Solen 插件仓库最新索引（`index.json` 与 `index-v2.json`）。",
        ]
    )


def _run_gh(args: Sequence[str]) -> str:
    completed = subprocess.run(["gh", *args], capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        msg = f"gh {' '.join(args)} 失败（退出码 {completed.returncode}）：\n{completed.stderr.strip()}"
        raise RegistryError(msg)
    return completed.stdout


def load_built_channels(artifacts_dir: Path) -> dict[tuple[str, str], BuiltChannel]:
    """加载目录中全部 `*.meta.json` 构建产物元数据。"""
    found: dict[tuple[str, str], BuiltChannel] = {}
    for meta_file in sorted(artifacts_dir.glob("*.meta.json")):
        raw = as_dict(json.loads(meta_file.read_text(encoding="utf-8")))
        if raw is None:
            msg = f"构建元数据损坏：{meta_file}"
            raise RegistryError(msg)
        built = BuiltChannel.from_json_dict(raw, artifacts_dir)
        if not built.zip_path.is_file():
            msg = f"找不到构建出的插件包文件：{built.zip_path}"
            raise RegistryError(msg)
        actual_sha = hashlib.sha256(built.zip_path.read_bytes()).hexdigest()
        if actual_sha != built.sha256 or built.zip_path.stat().st_size != built.size:
            msg = f"插件包 {built.zip_path} 的大小或 SHA-256 与元数据不符"
            raise RegistryError(msg)
        found[(built.plugin_id, built.channel)] = built
    return found


def _compat_key_of(release: Mapping[str, object]) -> tuple[int, str | None, int | None]:
    raw_proto = release.get("protocol", 1)
    proto = raw_proto if isinstance(raw_proto, int) and not isinstance(raw_proto, bool) else 1
    raw_min = release.get("min_solen_version")
    min_ver = raw_min if isinstance(raw_min, str) and raw_min else None
    raw_ui = release.get("ui_version")
    ui_ver = raw_ui if isinstance(raw_ui, int) and not isinstance(raw_ui, bool) else None
    return (proto, min_ver, ui_ver)


def _prune_channel_releases(releases: Sequence[dict[str, object]]) -> list[dict[str, object]]:
    """按发布先后从新到旧保留每组兼容要求 `(protocol, min_solen_version, ui_version)` 的最新可安装版本。"""
    kept: list[dict[str, object]] = []
    seen_compat: set[tuple[int, str | None, int | None]] = set()
    seen_versions: set[str] = set()
    for rel in releases:
        ver = str(rel.get("version") or "")
        key = _compat_key_of(rel)
        if ver in seen_versions or key in seen_compat:
            continue
        seen_versions.add(ver)
        seen_compat.add(key)
        kept.append(rel)
    return kept


def _bootstrap_v2_from_v1(
    prev_plugin: Mapping[str, object] | None,
    channel: str,
) -> list[dict[str, object]]:
    if prev_plugin is None:
        return []
    prev_channels = as_dict(prev_plugin.get("channels")) or {}
    prev_ch = as_dict(prev_channels.get(channel))
    if prev_ch is None:
        return []
    raw_runtimes = [str(r) for r in as_list(prev_plugin.get("runtimes")) if isinstance(r, str)]
    return [
        {
            "version": prev_ch.get("version"),
            "package_version": prev_ch.get("package_version"),
            "prerelease": bool(prev_ch.get("prerelease", False)),
            "commit": prev_ch.get("commit"),
            "url": prev_ch.get("url"),
            "size": prev_ch.get("size"),
            "sha256": prev_ch.get("sha256"),
            "wheels": prev_ch.get("wheels") or {},
            "updated_at": prev_ch.get("updated_at") or 0,
            "protocol": 1,
            "min_solen_version": None,
            "ui_version": None,
            "ops": [str(op) for op in as_list(prev_plugin.get("ops")) if isinstance(op, str)],
            "runtimes": raw_runtimes or ["python"],
            "permissions": [str(p) for p in as_list(prev_plugin.get("permissions")) if isinstance(p, str)],
            "follow": prev_plugin.get("follow"),
            "has_settings": bool(prev_plugin.get("has_settings", False)),
            "claims": [c for c in (as_dict(x) for x in as_list(prev_plugin.get("claims"))) if c is not None],
            "readme_url": prev_plugin.get("readme_url"),
            "name": prev_plugin.get("name"),
            "description": prev_plugin.get("description"),
            "author": prev_plugin.get("author"),
        }
    ]


def _build_v2_release_record(
    opts: PublishOptions,
    manifest: Mapping[str, object],
    built: BuiltChannel,
) -> dict[str, object]:
    plugin_id = built.plugin_id
    asset_url = f"https://github.com/{opts.repository}/releases/download/{built.tag}/{built.asset_name}"
    readme_url = f"https://raw.githubusercontent.com/{opts.repository}/{opts.commit}/plugins/{plugin_id}/README.md"
    raw_runtimes = built.runtimes or [str(r) for r in as_list(manifest.get("runtimes")) if isinstance(r, str)]
    ops = built.ops or [str(op) for op in as_list(manifest.get("ops")) if isinstance(op, str)]
    perms = built.permissions or [str(p) for p in as_list(manifest.get("permissions")) if isinstance(p, str)]
    record: dict[str, object] = {
        "version": built.published_version,
        "package_version": built.package_version,
        "prerelease": built.prerelease,
        "commit": opts.commit,
        "url": asset_url,
        "size": built.size,
        "sha256": built.sha256,
        "wheels": built.wheels,
        "updated_at": opts.now_ts,
        "protocol": built.protocol,
        "min_solen_version": built.min_solen_version,
        "ui_version": built.ui_version,
        "ops": ops,
        "runtimes": raw_runtimes or ["python"],
        "permissions": perms,
        "follow": built.follow if built.follow is not None else manifest.get("follow"),
        "has_settings": built.has_settings or bool(as_list(manifest.get("settings"))),
        "claims": built.claims,
        "readme_url": readme_url,
        "name": built.name or str(manifest["name"]),
        "author": built.author if built.author is not None else manifest.get("author"),
        "description": built.description if built.description is not None else manifest.get("description"),
    }
    name_i18n = built.name_i18n or (as_dict(manifest.get("name_i18n")) or {})
    if name_i18n:
        record["name_i18n"] = name_i18n
    desc_i18n = built.description_i18n or (as_dict(manifest.get("description_i18n")) or {})
    if desc_i18n:
        record["description_i18n"] = desc_i18n
    provides = built.provides or (as_dict(manifest.get("provides")) or {})
    if provides:
        record["provides"] = provides
    network = [str(h) for h in as_list(manifest.get("network")) if isinstance(h, str)]
    if network:
        record["network"] = network
    return record


def _to_v1_channel_record(entry: Mapping[str, object]) -> dict[str, object]:
    return {
        "version": entry.get("version"),
        "package_version": entry.get("package_version"),
        "prerelease": bool(entry.get("prerelease", False)),
        "commit": entry.get("commit"),
        "url": entry.get("url"),
        "size": entry.get("size"),
        "sha256": entry.get("sha256"),
        "wheels": entry.get("wheels") or {},
        "updated_at": entry.get("updated_at") or 0,
    }


def _find_existing_release(
    built: BuiltChannel,
    prev_v2_list: Sequence[dict[str, object]],
    prev_v1_ch: Mapping[str, object] | None,
) -> dict[str, object] | None:
    matched: dict[str, object] | None = None
    for existing in prev_v2_list:
        if str(existing.get("version") or "") != built.published_version:
            continue
        if str(existing.get("sha256") or "") != built.sha256:
            msg = (
                f"插件 {built.plugin_id} ({built.channel}) 版本 {built.published_version} "
                "已存在但 SHA-256 不一致，禁止覆盖"
            )
            raise RegistryError(msg)
        matched = existing
        break
    if (
        prev_v1_ch is not None
        and str(prev_v1_ch.get("version") or "") == built.published_version
        and str(prev_v1_ch.get("sha256") or "") != built.sha256
    ):
        msg = (
            f"插件 {built.plugin_id} ({built.channel}) 版本 {built.published_version} 已存在但 SHA-256 不一致，禁止覆盖"
        )
        raise RegistryError(msg)
    return matched


@dataclass(frozen=True)
class _ChannelPublishResult:
    v2_releases: list[dict[str, object]]
    v1_entry: dict[str, object] | None
    v1_from_new: bool
    history_item: dict[str, object] | None


def _refresh_existing_record(
    opts: PublishOptions,
    manifest: Mapping[str, object],
    built: BuiltChannel,
    existing: Mapping[str, object],
) -> dict[str, object]:
    """已发布版本 SHA-256 命中时，保留原发布坐标并用本次实测的渠道级声明元数据刷新。"""
    refreshed = _build_v2_release_record(opts, manifest, built)
    old_commit = existing.get("commit")
    if isinstance(old_commit, str) and old_commit:
        refreshed["commit"] = old_commit
        old_readme = existing.get("readme_url")
        if isinstance(old_readme, str) and old_commit in old_readme:
            refreshed["readme_url"] = old_readme
        else:
            refreshed["readme_url"] = (
                f"https://raw.githubusercontent.com/{opts.repository}/{old_commit}/plugins/{built.plugin_id}/README.md"
            )
    for field in ("url", "size", "sha256", "wheels", "updated_at", "package_version"):
        if field in existing and existing[field] is not None:
            refreshed[field] = existing[field]
    return refreshed


def _sanitize_v2_release_record(record: Mapping[str, object]) -> dict[str, object]:
    """幂等清洗历史 v2 发布记录中误附在 `claims` 末尾的 `provides.claims` 展开副本。"""
    cleaned = dict(record)
    expanded = expand_provides_claims(cleaned)
    if not expanded:
        return cleaned
    raw_claims = as_list(cleaned.get("claims"))
    claims = [c for c in (as_dict(x) for x in raw_claims) if c is not None]
    if len(claims) == len(raw_claims) and len(claims) >= len(expanded) and claims[-len(expanded) :] == expanded:
        cleaned["claims"] = claims[: len(claims) - len(expanded)]
    return cleaned


def _publish_single_channel(
    opts: PublishOptions,
    pdir: Path,
    manifest: Mapping[str, object],
    built: BuiltChannel,
    *,
    is_legacy_pkg: bool,
) -> _ChannelPublishResult:
    plugin_id = built.plugin_id
    ch_name = built.channel
    prev_v1_plugin = _prev_plugin_entry(opts.prev_index, plugin_id)
    prev_v1_ch = _prev_channel_entry(opts.prev_index, plugin_id, ch_name)
    prev_v2_raw = _prev_v2_channel_releases(opts.prev_index_v2, plugin_id, ch_name)
    prev_v2_list = prev_v2_raw or _bootstrap_v2_from_v1(prev_v1_plugin, ch_name)

    existing_match = _find_existing_release(built, prev_v2_list, prev_v1_ch)
    if existing_match is not None:
        refreshed = _refresh_existing_record(opts, manifest, built, existing_match)
        v2_source = [
            refreshed if item is existing_match else _sanitize_v2_release_record(item) for item in prev_v2_list
        ]
        v1_entry: dict[str, object] | None = prev_v1_ch
        if is_legacy_pkg:
            same_v1 = prev_v1_ch is not None and str(prev_v1_ch.get("version") or "") == built.published_version
            v1_entry = prev_v1_ch if same_v1 else _to_v1_channel_record(existing_match)
        return _ChannelPublishResult(
            v2_releases=_prune_channel_releases(v2_source),
            v1_entry=v1_entry,
            v1_from_new=is_legacy_pkg,
            history_item=None,
        )

    if opts.upload:
        _ensure_release_uploaded(opts.repository, opts.commit, built)

    v2_record = _build_v2_release_record(opts, manifest, built)
    sanitized_prev = [_sanitize_v2_release_record(item) for item in prev_v2_list]
    v1_out = _to_v1_channel_record(v2_record) if is_legacy_pkg else prev_v1_ch
    history_item: dict[str, object] = {
        "version": built.published_version,
        "channel": ch_name,
        "published_at": opts.now_ts,
        "summary": _default_release_summary(pdir, manifest, built),
    }
    return _ChannelPublishResult(
        v2_releases=_prune_channel_releases([v2_record, *sanitized_prev]),
        v1_entry=v1_out,
        v1_from_new=is_legacy_pkg,
        history_item=history_item,
    )


def _publish_single_plugin(
    opts: PublishOptions,
    pdir: Path,
    built_map: Mapping[tuple[str, str], BuiltChannel],
) -> tuple[dict[str, object] | None, dict[str, object]]:
    manifest = validate_plugin_source_tree(pdir)
    _, _, _, manifest_legacy = validate_manifest_compat(manifest)
    plugin_id = str(manifest["id"])
    prev_v1_plugin = _prev_plugin_entry(opts.prev_index, plugin_id)
    prev_v2_plugin = _prev_plugin_entry(opts.prev_index_v2, plugin_id)
    history_source = prev_v2_plugin if prev_v2_plugin is not None else prev_v1_plugin
    prev_v2_history = [h for h in (as_dict(x) for x in as_list((history_source or {}).get("history"))) if h is not None]
    prev_v1_history = [h for h in (as_dict(x) for x in as_list((prev_v1_plugin or {}).get("history"))) if h is not None]

    channels_v1_obj: dict[str, object] = {}
    channels_v1_updated: dict[str, object] = {}
    channels_v2_obj: dict[str, list[dict[str, object]]] = {}
    new_v2_history: list[dict[str, object]] = []
    new_v1_history: list[dict[str, object]] = []
    default_ch = default_channel_of(manifest)
    default_v1_claims: list[dict[str, object]] = []
    default_v1_from_new = False

    for ch_name in channels_of(manifest):
        built = built_map.get((plugin_id, ch_name))
        if built is None:
            msg = f"缺少插件 {plugin_id} 渠道 {ch_name} 的构建产物元数据"
            raise RegistryError(msg)
        is_legacy_pkg = built.legacy_compatible and manifest_legacy
        res = _publish_single_channel(opts, pdir, manifest, built, is_legacy_pkg=is_legacy_pkg)
        channels_v2_obj[ch_name] = res.v2_releases
        if res.v1_entry is not None:
            channels_v1_obj[ch_name] = res.v1_entry
            if res.v1_from_new:
                channels_v1_updated[ch_name] = res.v1_entry
        if ch_name == default_ch and res.v1_from_new:
            default_v1_claims = built.claims
            default_v1_from_new = True
        if res.history_item is not None:
            new_v2_history.append(res.history_item)
            if is_legacy_pkg:
                new_v1_history.append(res.history_item)

    merged_v2_history = [*new_v2_history, *prev_v2_history][:MAX_HISTORY_ITEMS]
    merged_v1_history = [*new_v1_history, *prev_v1_history][:MAX_HISTORY_ITEMS]
    v2_entry = _assemble_v2_plugin_entry(opts, manifest, default_ch, channels_v2_obj, merged_v2_history)
    v1_entry = _assemble_v1_plugin_entry(
        _V1AssembleInput(
            opts=opts,
            manifest=manifest,
            prev_v1_plugin=prev_v1_plugin,
            default_ch=default_ch,
            channels_v1_obj=channels_v1_obj,
            channels_v1_updated=channels_v1_updated,
            merged_history=merged_v1_history,
            default_v1_claims=default_v1_claims,
            default_v1_from_new=default_v1_from_new,
        )
    )
    return v1_entry, v2_entry


@dataclass(frozen=True)
class _V1AssembleInput:
    opts: PublishOptions
    manifest: Mapping[str, object]
    prev_v1_plugin: Mapping[str, object] | None
    default_ch: str
    channels_v1_obj: Mapping[str, object]
    channels_v1_updated: Mapping[str, object]
    merged_history: list[dict[str, object]]
    default_v1_claims: list[dict[str, object]]
    default_v1_from_new: bool


def _assemble_v2_plugin_entry(
    opts: PublishOptions,
    manifest: Mapping[str, object],
    default_ch: str,
    channels_v2_obj: Mapping[str, list[dict[str, object]]],
    merged_history: list[dict[str, object]],
) -> dict[str, object]:
    plugin_id = str(manifest["id"])
    default_v2_list = channels_v2_obj.get(default_ch) or []
    v2_readme_commit = str((default_v2_list[0].get("commit") if default_v2_list else None) or opts.commit)
    entry: dict[str, object] = {
        "id": plugin_id,
        "name": str(manifest["name"]),
        "author": manifest.get("author"),
        "description": manifest.get("description"),
        "default_channel": default_ch,
        "readme_url": f"https://raw.githubusercontent.com/{opts.repository}/{v2_readme_commit}/plugins/{plugin_id}/README.md",
        "channels": channels_v2_obj,
        "history": merged_history,
    }
    if isinstance(manifest.get("name_i18n"), dict) and manifest.get("name_i18n"):
        entry["name_i18n"] = manifest["name_i18n"]
    if isinstance(manifest.get("description_i18n"), dict) and manifest.get("description_i18n"):
        entry["description_i18n"] = manifest["description_i18n"]
    return entry


def _assemble_v1_plugin_entry(inp: _V1AssembleInput) -> dict[str, object] | None:
    if not inp.default_v1_from_new:
        if inp.prev_v1_plugin is None:
            return None
        kept_v1 = dict(inp.prev_v1_plugin)
        kept_channels = dict(as_dict(inp.prev_v1_plugin.get("channels")) or {})
        kept_channels.update(inp.channels_v1_updated)
        kept_v1["channels"] = kept_channels
        kept_v1["history"] = inp.merged_history
        return kept_v1
    if inp.default_ch not in inp.channels_v1_obj:
        return None
    manifest = inp.manifest
    plugin_id = str(manifest["id"])
    raw_runtimes = [str(r) for r in as_list(manifest.get("runtimes")) if isinstance(r, str)]
    default_v1_entry = as_dict(inp.channels_v1_obj.get(inp.default_ch)) or {}
    v1_readme_commit = str(default_v1_entry.get("commit") or inp.opts.commit)
    return {
        "id": plugin_id,
        "name": str(manifest["name"]),
        "author": manifest.get("author"),
        "description": manifest.get("description"),
        "ops": [str(op) for op in as_list(manifest.get("ops"))],
        "runtimes": raw_runtimes or ["python"],
        "permissions": [str(p) for p in as_list(manifest.get("permissions"))],
        "follow": manifest.get("follow"),
        "has_settings": bool(as_list(manifest.get("settings"))),
        "default_channel": inp.default_ch,
        "claims": inp.default_v1_claims,
        "readme_url": f"https://raw.githubusercontent.com/{inp.opts.repository}/{v1_readme_commit}/plugins/{plugin_id}/README.md",
        "channels": inp.channels_v1_obj,
        "history": inp.merged_history,
    }


def build_and_publish_index(opts: PublishOptions) -> dict[str, object]:
    """上传新增版本的渠道 `.zip` Release，并同步组装写出（及上传）旧版 `index.json` 与新版 `index-v2.json`。"""
    built_map = load_built_channels(opts.artifacts_dir)
    plugins_v1_out: list[dict[str, object]] = []
    plugins_v2_out: list[dict[str, object]] = []

    for pdir in discover_plugin_dirs(opts.repo_dir):
        v1_entry, v2_entry = _publish_single_plugin(opts, pdir, built_map)
        plugins_v2_out.append(v2_entry)
        if v1_entry is not None:
            plugins_v1_out.append(v1_entry)

    index_v1_doc: dict[str, object] = {
        "version": 1,
        "repository": opts.repository,
        "generated_at": opts.now_ts,
        "plugins": plugins_v1_out,
    }
    index_v2_doc: dict[str, object] = {
        "version": 2,
        "repository": opts.repository,
        "generated_at": opts.now_ts,
        "plugins": plugins_v2_out,
    }
    out_index_v2 = opts.out_index_v2 or opts.out_index.with_name("index-v2.json")
    opts.out_index.parent.mkdir(parents=True, exist_ok=True)
    opts.out_index.write_text(json.dumps(index_v1_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    out_index_v2.parent.mkdir(parents=True, exist_ok=True)
    out_index_v2.write_text(json.dumps(index_v2_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    upload_assets: list[Path] = [opts.out_index, out_index_v2]
    if opts.minisign_key_file is not None:
        sig_files = sign_and_verify_index_files(
            upload_assets,
            repository=opts.repository,
            secret_key_path=opts.minisign_key_file,
            pub_key_path=opts.minisign_pub_file,
        )
        upload_assets.extend(sig_files)
    if opts.upload:
        _upload_index_release(opts.repository, opts.commit, upload_assets)
    return index_v1_doc


def resolve_follow_updates(
    repo_dir: Path,
    runtime: RuntimeEnv,
    *,
    verify_each: bool = False,
    out_dir: Path | None = None,
) -> dict[str, list[dict[str, str]]]:
    """重解所有声明了 `follow` 的插件渠道依赖；若指定 `verify_each` 则当场校验并在失败时回退该渠道锁定文件。"""
    updated: list[dict[str, str]] = []
    failed: list[dict[str, str]] = []

    for pdir in discover_plugin_dirs(repo_dir):
        manifest = validate_plugin_source_tree(pdir)
        follow_pkg = manifest.get("follow")
        if not isinstance(follow_pkg, str) or not follow_pkg.strip():
            continue
        plugin_id = str(manifest["id"])

        for ch_name, is_pre in channels_of(manifest).items():
            lock_path = pdir / "locks" / f"{ch_name}.json"
            old_bytes = lock_path.read_bytes() if lock_path.is_file() else None
            old_doc = as_dict(json.loads(old_bytes.decode("utf-8"))) if old_bytes else None
            old_ver = locked_follow_version(old_doc, follow_pkg) if old_doc else ""

            try:
                new_bytes, new_ver = _lock_single_channel(pdir, ch_name, follow_pkg, runtime)
            except RegistryError as err:
                failed.append(
                    {
                        "plugin_id": plugin_id,
                        "channel": ch_name,
                        "follow": follow_pkg,
                        "old_version": old_ver,
                        "new_version": "unknown",
                        "error": str(err),
                    }
                )
                continue

            if new_ver == old_ver:
                continue

            lock_path.parent.mkdir(parents=True, exist_ok=True)
            lock_path.write_bytes(new_bytes)

            if verify_each:
                target_out = out_dir or (repo_dir / "dist" / "follow")
                try:
                    verify_and_pack_channel(pdir, ch_name, prerelease=is_pre, runtime=runtime, out_dir=target_out)
                except RegistryError as err:
                    if old_bytes is not None:
                        lock_path.write_bytes(old_bytes)
                    else:
                        lock_path.unlink(missing_ok=True)
                    failed.append(
                        {
                            "plugin_id": plugin_id,
                            "channel": ch_name,
                            "follow": follow_pkg,
                            "old_version": old_ver,
                            "new_version": new_ver,
                            "error": str(err),
                        }
                    )
                    continue

            updated.append(
                {
                    "plugin_id": plugin_id,
                    "channel": ch_name,
                    "follow": follow_pkg,
                    "old_version": old_ver,
                    "new_version": new_ver,
                    "lock_file": f"plugins/{plugin_id}/locks/{ch_name}.json",
                }
            )

    return {"updated": updated, "failed": failed}


def _lock_single_channel(
    plugin_dir: Path,
    channel: str,
    follow_pkg: str,
    runtime: RuntimeEnv,
) -> tuple[bytes, str]:
    with tempfile.TemporaryDirectory(prefix=f"solen-follow-{plugin_dir.name}-{channel}-") as tmp_str:
        tmp_plugin = Path(tmp_str) / plugin_dir.name
        shutil.copytree(plugin_dir, tmp_plugin)
        out_lock = Path(tmp_str) / f"{channel}.json"
        cmd = [
            str(runtime.python),
            "-I",
            "-X",
            "utf8",
            str(runtime.sdk_file),
            "lock",
            str(tmp_plugin),
            "--channel",
            channel,
            "--output",
            str(out_lock),
        ]
        if runtime.simple_url:
            cmd.extend(["--simple-url", runtime.simple_url])
        completed = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip()
            msg = f"重新解析 {plugin_dir.name} ({channel}) 依赖失败：\n{detail}"
            raise RegistryError(msg)
        raw_bytes = out_lock.read_bytes()
        doc = as_dict(json.loads(raw_bytes.decode("utf-8"))) or {}
        return raw_bytes, locked_follow_version(doc, follow_pkg)


def report_follow_issue(repository: str, title: str, body: str) -> None:
    """在 GitHub 仓库中查找同名未关闭告警 Issue；已存在则追加评论，不存在则新建。"""
    listed = _run_gh(
        [
            "issue",
            "list",
            "-R",
            repository,
            "--state",
            "open",
            "--search",
            f'"{title}" in:title',
            "--json",
            "number,title",
        ]
    )
    for raw in as_list(json.loads(listed)):
        item = as_dict(raw)
        if item is not None and item.get("title") == title:
            number = str(item["number"])
            _run_gh(["issue", "comment", number, "-R", repository, "--body", body])
            return
    _run_gh(["issue", "create", "-R", repository, "--title", title, "--body", body])


def _add_runtime_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repo-dir", default=".", help="插件仓库根目录")
    parser.add_argument("--solen-core", default=os.environ.get("SOLEN_CORE_DIR"), help="solen-app/solen 检出目录")
    parser.add_argument("--work-dir", default="build/work", help="解包运行时与中间缓存目录")
    parser.add_argument("--python", default=None, help="显式指定随带 Python 路径")
    parser.add_argument("--quickjs", default=None, help="显式指定随带 QuickJS-NG 路径")
    parser.add_argument("--sdk", default=None, help="显式指定 solen_plugin.py 路径")
    parser.add_argument("--plugin-check", default=None, help="显式指定 plugin-check 路径")
    parser.add_argument("--simple-url", default=None, help="覆盖 PyPI PEP 691 Simple API 地址（测试用）")
    parser.add_argument("--allowed-files-prefix", default=None, help="覆盖 wheel 下载地址白名单前缀（测试用）")


def _runtime_from_args(args: argparse.Namespace) -> RuntimeEnv:
    base = resolve_runtime_env(
        Path(args.solen_core).resolve() if args.solen_core else None,
        Path(args.work_dir).resolve(),
        RuntimeOverrides(
            python=Path(args.python) if args.python else None,
            quickjs=Path(args.quickjs) if args.quickjs else None,
            sdk=Path(args.sdk) if args.sdk else None,
            plugin_check=Path(args.plugin_check) if args.plugin_check else None,
        ),
    )
    return RuntimeEnv(
        python=base.python,
        quickjs=base.quickjs,
        sdk_file=base.sdk_file,
        plugin_check=base.plugin_check,
        simple_url=args.simple_url,
        allowed_files_prefix=args.allowed_files_prefix,
    )


def _cmd_verify(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo_dir).resolve()
    runtime = _runtime_from_args(args)
    prev_index = load_previous_index(
        prev_index_file=Path(args.prev_index_file) if args.prev_index_file else None,
        prev_index_url=args.prev_index_url,
    )
    prev_index_v2 = load_previous_index(
        prev_index_file=Path(args.prev_index_v2_file) if args.prev_index_v2_file else None,
        prev_index_url=args.prev_index_v2_url,
    )
    built = run_verify_command(
        VerifyOptions(
            repo_dir=repo_dir,
            runtime=runtime,
            out_dir=Path(args.out_dir).resolve(),
            base_ref=args.base_ref,
            only_changed=bool(args.only_changed),
            plugin_filter=args.plugin,
            prev_index=prev_index,
            prev_index_v2=prev_index_v2,
            summary_out=Path(args.summary_out).resolve() if args.summary_out else None,
        )
    )
    for item in built:
        sys.stdout.write(
            f"[通过] {item.plugin_id} ({item.channel}) -> {item.published_version} "
            f"[{item.isolation}, {item.size} B, sha256={item.sha256[:16]}...]\n"
        )
    return 0


def _cmd_publish(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo_dir).resolve()
    commit = args.commit or _git_output(repo_dir, ["rev-parse", "HEAD"]).strip()
    default_url = f"https://github.com/{args.repository}/releases/download/index/index.json" if args.upload else None
    default_v2_url = (
        f"https://github.com/{args.repository}/releases/download/index/index-v2.json" if args.upload else None
    )
    prev_index = load_previous_index(
        prev_index_file=Path(args.prev_index_file) if args.prev_index_file else None,
        prev_index_url=args.prev_index_url or default_url,
    )
    prev_index_v2 = load_previous_index(
        prev_index_file=Path(args.prev_index_v2_file) if args.prev_index_v2_file else None,
        prev_index_url=args.prev_index_v2_url or default_v2_url,
    )
    out_index = Path(args.out_index).resolve()
    out_index_v2 = Path(args.out_index_v2).resolve() if args.out_index_v2 else out_index.with_name("index-v2.json")
    index_doc = build_and_publish_index(
        PublishOptions(
            repo_dir=repo_dir,
            repository=args.repository,
            commit=commit,
            artifacts_dir=Path(args.artifacts_dir).resolve(),
            out_index=out_index,
            out_index_v2=out_index_v2,
            prev_index=prev_index,
            prev_index_v2=prev_index_v2,
            upload=bool(args.upload),
            now_ts=int(time.time()),
            minisign_key_file=Path(args.minisign_key_file).resolve() if args.minisign_key_file else None,
            minisign_pub_file=Path(args.minisign_pub_file).resolve() if args.minisign_pub_file else None,
        )
    )
    plugins_count = len(as_list(index_doc.get("plugins")))
    sig_note = "（已同步生成并自检 .minisig 签名）" if args.minisign_key_file else ""
    sys.stdout.write(
        f"已生成 index.json（{plugins_count} 个旧版兼容插件）与 index-v2.json{sig_note}：{out_index} / {out_index_v2}\n"
    )
    return 0


def _cmd_verify_index(args: argparse.Namespace) -> int:
    pub_path = Path(args.pub).resolve()
    targets: list[Path] = [Path(p).resolve() for p in args.files]
    for target in targets:
        sig_path = Path(f"{target}.minisig")
        expected = index_trusted_comment(args.repository, target.name) if args.repository else None
        sig = verify_minisign_file(target, sig_path, pub_path, expected_trusted_comment=expected)
        sys.stdout.write(f"[验签通过] {target.name} (trusted_comment={sig.trusted_comment!r})\n")
    return 0


def _cmd_follow(args: argparse.Namespace) -> int:
    if args.alert_from:
        report_doc = as_dict(json.loads(Path(args.alert_from).read_text(encoding="utf-8"))) or {}
        items = [as_dict(x) for x in as_list(report_doc.get("updated")) + as_list(report_doc.get("failed"))]
        valid_items = [x for x in items if x is not None]
        if not valid_items or not args.repository:
            return 0
        run_url = args.run_url or ""
        for entry in valid_items:
            pid = str(entry.get("plugin_id") or "")
            ch = str(entry.get("channel") or "")
            pkg = str(entry.get("follow") or "")
            ver = str(entry.get("new_version") or "")
            err_text = str(entry.get("error") or "跨平台构建或沙盒一致性检查未通过")
            title = f"[follow] {pid} ({ch}) 跟进 {pkg} {ver} 自动校验未通过"
            body = (
                f"定时自动跟进检测到 `{pid}`（渠道 `{ch}`）跟随的上游包 `{pkg}` 有新版本 `{ver}`，"
                f"但自动构建或一致性检查未通过，该渠道已保留上一发布版本。\n\n"
                f"- 原因摘要：`{err_text}`\n" + (f"- 工作流运行记录：{run_url}\n" if run_url else "")
            )
            report_follow_issue(args.repository, title, body)
        return 0

    repo_dir = Path(args.repo_dir).resolve()
    runtime = _runtime_from_args(args)
    report = resolve_follow_updates(
        repo_dir,
        runtime,
        verify_each=not args.resolve_only,
        out_dir=Path(args.out_dir).resolve() if args.out_dir else None,
    )
    if args.report_out:
        out_path = Path(args.report_out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.report_issues and args.repository:
        for fail_item in report["failed"]:
            title = (
                f"[follow] {fail_item['plugin_id']} ({fail_item['channel']}) "
                f"跟进 {fail_item['follow']} {fail_item['new_version']} 自动校验未通过"
            )
            body = (
                f"定时自动跟进 `{fail_item['plugin_id']}`（渠道 `{fail_item['channel']}`）至 "
                f"`{fail_item['follow']}=={fail_item['new_version']}` 时失败，"
                f"该渠道已保留 `{fail_item['old_version']}`。\n\n"
                f"```\n{fail_item['error']}\n```"
            )
            report_follow_issue(args.repository, title, body)
    sys.stdout.write(json.dumps(report, ensure_ascii=False) + "\n")
    return 1 if (report["failed"] and not args.allow_partial_failure) else 0


def main(argv: Sequence[str] | None = None) -> int:
    """命令行主入口。"""
    parser = argparse.ArgumentParser(prog="registry.py", description="Solen 插件仓库构建、校验与发布工具")
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="校验插件清单、锁定文件、沙盒一致性并打出确定性 .zip")
    _add_runtime_args(p_verify)
    p_verify.add_argument("--out-dir", default="dist/packages", help="输出 .zip 与元数据的目录")
    p_verify.add_argument("--base-ref", default=None, help="PR 基线 Git 引用（如 origin/main）")
    p_verify.add_argument("--only-changed", action="store_true", help="有 --base-ref 时只构建有改动的插件")
    p_verify.add_argument("--plugin", action="append", default=None, help="只构建指定插件编号（可多次指定）")
    p_verify.add_argument("--prev-index-file", default=None, help="本地上一版 index.json 路径")
    p_verify.add_argument("--prev-index-url", default=None, help="远程上一版 index.json 地址")
    p_verify.add_argument("--prev-index-v2-file", default=None, help="本地上一版 index-v2.json 路径")
    p_verify.add_argument("--prev-index-v2-url", default=None, help="远程上一版 index-v2.json 地址")
    p_verify.add_argument("--summary-out", default=None, help="输出 Markdown 检查与差异摘要文件路径")

    p_pub = sub.add_parser(
        "publish", help="上传新增版本 Release 并更新固定 index Release 的 index.json 与 index-v2.json"
    )
    p_pub.add_argument("--repo-dir", default=".", help="插件仓库根目录")
    p_pub.add_argument("--repository", required=True, help="GitHub 仓库标识（<owner>/<repo>）")
    p_pub.add_argument("--commit", default=None, help="发布对应的 40 位提交哈希（默认取 HEAD）")
    p_pub.add_argument("--artifacts-dir", default="dist/packages", help="verify 产出的 .zip 与 .meta.json 目录")
    p_pub.add_argument("--out-index", default="dist/index.json", help="生成的 index.json 路径")
    p_pub.add_argument("--out-index-v2", default=None, help="生成的 index-v2.json 路径（默认同目录 index-v2.json）")
    p_pub.add_argument("--prev-index-file", default=None, help="本地上一版 index.json 路径")
    p_pub.add_argument("--prev-index-url", default=None, help="远程上一版 index.json 地址")
    p_pub.add_argument("--prev-index-v2-file", default=None, help="本地上一版 index-v2.json 路径")
    p_pub.add_argument("--prev-index-v2-url", default=None, help="远程上一版 index-v2.json 地址")
    p_pub.add_argument("--upload", action="store_true", help="调用 gh 上传版本 Release 与 index Release")
    p_pub.add_argument("--minisign-key-file", default=None, help="minisign 无口令私钥路径（传入时自动签名并自检）")
    p_pub.add_argument("--minisign-pub-file", default=None, help="minisign 公钥 .pub 路径（与私钥配对自检）")

    p_verify_idx = sub.add_parser("verify-index", help="离线校验 index.json / index-v2.json 与对应的 .minisig 签名")
    p_verify_idx.add_argument("--pub", required=True, help="minisign 公钥 .pub 文件路径")
    p_verify_idx.add_argument("--repository", default=None, help="仓库标识（用于逐字核对可信注释）")
    p_verify_idx.add_argument("files", nargs="+", help="待验签的索引文件路径列表")

    p_follow = sub.add_parser("follow", help="定时跟进声明了 follow 的插件上游 PyPI 版本")
    _add_runtime_args(p_follow)
    p_follow.add_argument(
        "--resolve-only", action="store_true", help="只重解并更新变化的锁定文件，交后续跨平台作业核对"
    )
    p_follow.add_argument("--out-dir", default="dist/follow", help="本地校验打包产物输出目录")
    p_follow.add_argument("--report-out", default=None, help="输出跟进结果 JSON 文件路径")
    p_follow.add_argument("--repository", default=None, help="GitHub 仓库标识（开告警 Issue 时使用）")
    p_follow.add_argument("--report-issues", action="store_true", help="对失败渠道自动创建或更新告警 Issue")
    p_follow.add_argument("--allow-partial-failure", action="store_true", help="部分渠道失败已回退且记录后仍返回 0")
    p_follow.add_argument(
        "--alert-from", default=None, help="读取已有跟进报告 JSON 并为其中条目创建跨平台失败告警 Issue"
    )
    p_follow.add_argument("--run-url", default=None, help="附加在告警 Issue 中的工作流运行链接")

    parsed = parser.parse_args(list(argv) if argv is not None else None)
    match parsed.command:
        case "verify":
            return _cmd_verify(parsed)
        case "publish":
            return _cmd_publish(parsed)
        case "verify-index":
            return _cmd_verify_index(parsed)
        case "follow":
            return _cmd_follow(parsed)
        case _:
            parser.error(f"未知子命令：{parsed.command}")
            return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RegistryError as reg_err:
        sys.stderr.write(f"错误：{reg_err}\n")
        raise SystemExit(1) from None

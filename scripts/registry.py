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
    fetch_optional_url_bytes,
    load_manifest,
    locked_follow_version,
    resolve_runtime_env,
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


def format_verify_summary(
    built_items: Sequence[BuiltChannel],
    notices: Mapping[str, PrChangeNotice],
    prev_index: Mapping[str, object] | None,
) -> str:
    """生成用于 GitHub Step Summary 或 PR 评论的校验与包差异报告。"""
    lines: list[str] = ["## 插件构建与一致性检查报告", ""]
    warnings = [n.follow_warning for n in notices.values() if n.follow_warning]
    if warnings:
        lines.append("> [!WARNING]")
        lines.extend(f"> - {w}" for w in warnings)
        lines.append("")

    lines.extend(
        [
            "| 插件 | 渠道 | 发布版本 | 隔离状态 | 认领规则（`ask` / 测试数） | 包大小 | SHA-256 |",
            "|---|---|---|---|---|---:|---|",
        ]
    )
    for item in built_items:
        rules_desc = f"{item.total_rules}（`ask` {item.ask_rules} / 测试 {item.tested_urls}）"
        lines.append(
            f"| `{item.plugin_id}` | `{item.channel}` | `{item.published_version}` | "
            f"{item.isolation} | {rules_desc} | {item.size:,} B | `{item.sha256[:16]}…` |"
        )
    lines.append("")

    for item in built_items:
        prev_ch = _prev_channel_entry(prev_index, item.plugin_id, item.channel)
        prev_ver = str(prev_ch.get("version")) if prev_ch else None
        title_suffix = f"（对比上一版 `{prev_ver}`）" if prev_ver else "（首次上架）"
        lines.append(f"### `{item.plugin_id}` · `{item.channel}` → `{item.published_version}`{title_suffix}")
        prev_zip = _download_verified_prev_zip(prev_ch)
        lines.extend(diff_zip_packages(prev_zip, item.zip_path.read_bytes()))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def run_verify_command(opts: VerifyOptions) -> list[BuiltChannel]:
    """执行仓库与插件清单校验、渠道构建、沙盒测试及确定性打包。"""
    all_dirs = discover_plugin_dirs(opts.repo_dir)
    for pdir in all_dirs:
        validate_plugin_source_tree(pdir)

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
            prev_ch = _prev_channel_entry(opts.prev_index, built.plugin_id, ch_name)
            if (
                prev_ch is not None
                and str(prev_ch.get("version") or "") == built.published_version
                and str(prev_ch.get("sha256") or "") != built.sha256
            ):
                msg = (
                    f"插件 {built.plugin_id} ({ch_name}) 的版本 {built.published_version} 已在索引中发布，"
                    f"但当前构建产物 SHA-256 ({built.sha256}) 与已发布包 ({prev_ch.get('sha256')}) 不同；请递增版本号"
                )
                raise RegistryError(msg)
            built_all.append(built)

    if opts.summary_out is not None:
        summary_md = (
            format_verify_summary(built_all, notices, opts.prev_index)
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


def _upload_index_release(repository: str, commit: str, index_path: Path) -> None:
    view = subprocess.run(
        ["gh", "release", "view", "index", "-R", repository, "--json", "tagName"],
        capture_output=True,
        text=True,
        check=False,
    )
    if view.returncode == 0:
        _run_gh(["release", "upload", "index", str(index_path), "--clobber", "-R", repository])
        return
    _run_gh(
        [
            "release",
            "create",
            "index",
            str(index_path),
            "-R",
            repository,
            "--target",
            commit,
            "--title",
            "Plugin Registry Index",
            "--notes",
            "Solen 插件仓库最新索引（`index.json`）。",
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


def build_and_publish_index(opts: PublishOptions) -> dict[str, object]:
    """上传新增版本的渠道 `.zip` Release，并组装写出（及上传）最新 `index.json`。"""
    built_map = load_built_channels(opts.artifacts_dir)
    plugins_out: list[dict[str, object]] = []

    for pdir in discover_plugin_dirs(opts.repo_dir):
        manifest = validate_plugin_source_tree(pdir)
        plugin_id = str(manifest["id"])
        prev_plugin = _prev_plugin_entry(opts.prev_index, plugin_id)
        prev_history = [h for h in (as_dict(x) for x in as_list((prev_plugin or {}).get("history"))) if h is not None]

        channels_obj: dict[str, object] = {}
        new_history: list[dict[str, object]] = []
        default_ch = default_channel_of(manifest)
        default_claims: list[dict[str, object]] = []

        for ch_name in channels_of(manifest):
            built = built_map.get((plugin_id, ch_name))
            if built is None:
                msg = f"缺少插件 {plugin_id} 渠道 {ch_name} 的构建产物元数据"
                raise RegistryError(msg)
            if ch_name == default_ch:
                default_claims = built.claims

            prev_ch = _prev_channel_entry(opts.prev_index, plugin_id, ch_name)
            if prev_ch is not None and str(prev_ch.get("version") or "") == built.published_version:
                if str(prev_ch.get("sha256") or "") != built.sha256:
                    msg = (
                        f"插件 {plugin_id} ({ch_name}) 版本 {built.published_version} 已存在但 SHA-256 不一致，禁止覆盖"
                    )
                    raise RegistryError(msg)
                channels_obj[ch_name] = prev_ch
                continue

            if opts.upload:
                _ensure_release_uploaded(opts.repository, opts.commit, built)

            asset_url = f"https://github.com/{opts.repository}/releases/download/{built.tag}/{built.asset_name}"
            channels_obj[ch_name] = {
                "version": built.published_version,
                "package_version": built.package_version,
                "prerelease": built.prerelease,
                "commit": opts.commit,
                "url": asset_url,
                "size": built.size,
                "sha256": built.sha256,
                "wheels": built.wheels,
                "updated_at": opts.now_ts,
            }
            new_history.append(
                {
                    "version": built.published_version,
                    "channel": ch_name,
                    "published_at": opts.now_ts,
                    "summary": _default_release_summary(pdir, manifest, built),
                }
            )

        default_ch_entry = as_dict(channels_obj.get(default_ch)) or {}
        readme_commit = str(default_ch_entry.get("commit") or opts.commit)
        merged_history = [*new_history, *prev_history][:MAX_HISTORY_ITEMS]
        raw_runtimes = [str(r) for r in as_list(manifest.get("runtimes")) if isinstance(r, str)]

        plugins_out.append(
            {
                "id": plugin_id,
                "name": str(manifest["name"]),
                "author": manifest.get("author"),
                "description": manifest.get("description"),
                "ops": [str(op) for op in as_list(manifest.get("ops"))],
                "runtimes": raw_runtimes or ["python"],
                "permissions": [str(p) for p in as_list(manifest.get("permissions"))],
                "follow": manifest.get("follow"),
                "has_settings": bool(as_list(manifest.get("settings"))),
                "default_channel": default_ch,
                "claims": default_claims,
                "readme_url": f"https://raw.githubusercontent.com/{opts.repository}/{readme_commit}/plugins/{plugin_id}/README.md",
                "channels": channels_obj,
                "history": merged_history,
            }
        )

    index_doc: dict[str, object] = {
        "version": 1,
        "repository": opts.repository,
        "generated_at": opts.now_ts,
        "plugins": plugins_out,
    }
    opts.out_index.parent.mkdir(parents=True, exist_ok=True)
    opts.out_index.write_text(json.dumps(index_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if opts.upload:
        _upload_index_release(opts.repository, opts.commit, opts.out_index)
    return index_doc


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
    built = run_verify_command(
        VerifyOptions(
            repo_dir=repo_dir,
            runtime=runtime,
            out_dir=Path(args.out_dir).resolve(),
            base_ref=args.base_ref,
            only_changed=bool(args.only_changed),
            plugin_filter=args.plugin,
            prev_index=prev_index,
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
    prev_index = load_previous_index(
        prev_index_file=Path(args.prev_index_file) if args.prev_index_file else None,
        prev_index_url=args.prev_index_url or default_url,
    )
    index_doc = build_and_publish_index(
        PublishOptions(
            repo_dir=repo_dir,
            repository=args.repository,
            commit=commit,
            artifacts_dir=Path(args.artifacts_dir).resolve(),
            out_index=Path(args.out_index).resolve(),
            prev_index=prev_index,
            upload=bool(args.upload),
            now_ts=int(time.time()),
        )
    )
    plugins_count = len(as_list(index_doc.get("plugins")))
    sys.stdout.write(f"已生成 index.json（共 {plugins_count} 个插件）：{args.out_index}\n")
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
    p_verify.add_argument("--summary-out", default=None, help="输出 Markdown 检查与差异摘要文件路径")

    p_pub = sub.add_parser("publish", help="上传新增版本 Release 并更新固定 index Release 的 index.json")
    p_pub.add_argument("--repo-dir", default=".", help="插件仓库根目录")
    p_pub.add_argument("--repository", required=True, help="GitHub 仓库标识（<owner>/<repo>）")
    p_pub.add_argument("--commit", default=None, help="发布对应的 40 位提交哈希（默认取 HEAD）")
    p_pub.add_argument("--artifacts-dir", default="dist/packages", help="verify 产出的 .zip 与 .meta.json 目录")
    p_pub.add_argument("--out-index", default="dist/index.json", help="生成的 index.json 路径")
    p_pub.add_argument("--prev-index-file", default=None, help="本地上一版 index.json 路径")
    p_pub.add_argument("--prev-index-url", default=None, help="远程上一版 index.json 地址")
    p_pub.add_argument("--upload", action="store_true", help="调用 gh 上传版本 Release 与 index Release")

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

"""插件仓库打包确定性、源码树安全约束、PR 变更校验与索引生成单元测试。"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from registry import (
    PublishOptions,
    build_and_publish_index,
    check_pr_changes,
    extract_changelog_summary,
    format_verify_summary,
)
from registry_pack import (
    BuiltChannel,
    RegistryError,
    RuntimeEnv,
    as_dict,
    as_list,
    build_deterministic_zip_bytes,
    compute_wheels_summary,
    diff_zip_packages,
    expand_provides_claims,
    locked_follow_version,
    read_resolved_claims,
    validate_manifest_compat,
    validate_plugin_source_tree,
    verify_and_pack_channel,
    verify_claims_rule_count,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

BASE_TS = 1796600000
NEXT_TS = 1796700000
THIRD_TS = 1796800000

SAMPLE_LOCK: dict[str, object] = {
    "any": [
        {
            "name": "demo-pkg",
            "version": "2.4.0",
            "filename": "demo_pkg-2.4.0-py3-none-any.whl",
            "url": "https://files.pythonhosted.org/packages/demo_pkg-2.4.0-py3-none-any.whl",
            "size": 1000,
            "sha256": "a" * 64,
        }
    ],
    "aarch64-apple-darwin": [{"name": "plat", "version": "1.0.0", "size": 500}],
    "x86_64-unknown-linux-gnu": [{"name": "plat", "version": "1.0.0", "size": 700}],
    "x86_64-pc-windows-msvc": [],
}


def _make_sample_plugin(repo: Path, plugin_id: str = "demo", *, version: str = "1.0.0") -> Path:
    pdir = repo / "plugins" / plugin_id
    pdir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "protocol": 1,
        "id": plugin_id,
        "name": "演示插件",
        "version": version,
        "description": "演示说明",
        "author": "solen",
        "entry": "main.py",
        "ops": ["resolve"],
        "runtimes": ["python"],
        "claims": [{"hosts": ["demo.test"]}],
    }
    (pdir / "plugin.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (pdir / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (pdir / "README.md").write_text("# 演示插件\n", encoding="utf-8")
    return pdir


def test_deterministic_zip_excludes_dev_files_and_embeds_channel_lock(tmp_path: Path) -> None:
    pdir = _make_sample_plugin(tmp_path)
    (pdir / ".DS_Store").write_bytes(b"junk")
    (pdir / "__pycache__").mkdir()
    (pdir / "__pycache__" / "main.cpython-313.pyc").write_bytes(b"pyc")
    (pdir / "tests").mkdir()
    (pdir / "tests" / "test_x.py").write_text("assert True\n", encoding="utf-8")
    (pdir / "claims.tests.json").write_text("[]\n", encoding="utf-8")
    (pdir / "locks").mkdir()
    (pdir / "locks" / "stable.json").write_text(json.dumps(SAMPLE_LOCK), encoding="utf-8")

    first = build_deterministic_zip_bytes(pdir, "stable")
    second = build_deterministic_zip_bytes(pdir, "stable")
    assert first == second

    with zipfile.ZipFile(io.BytesIO(first), "r") as zf:
        assert zf.namelist() == ["README.md", "main.py", "plugin.json", "requirements.lock.json"]
        for info in zf.infolist():
            assert info.date_time == (2026, 1, 1, 0, 0, 0)

    diff_first = diff_zip_packages(None, first)
    assert any("首次上架" in line for line in diff_first)

    (pdir / "main.py").write_text("print('v2')\n", encoding="utf-8")
    (pdir / "helper.py").write_text("X = 1\n", encoding="utf-8")
    updated_zip = build_deterministic_zip_bytes(pdir, "stable")
    diff_lines = "\n".join(diff_zip_packages(first, updated_zip))
    assert "新增 `helper.py`" in diff_lines
    assert "修改 `main.py`" in diff_lines


def test_source_tree_validation_rejects_binaries_symlinks_and_committed_build_outputs(tmp_path: Path) -> None:
    pdir = _make_sample_plugin(tmp_path)
    validate_plugin_source_tree(pdir)

    elf_file = pdir / "helper.dat"
    elf_file.write_bytes(b"\x7fELF\x02\x01\x01\x00")
    with pytest.raises(RegistryError, match="原生二进制"):
        validate_plugin_source_tree(pdir)
    elf_file.unlink()

    exe_file = pdir / "tool.exe"
    exe_file.write_bytes(b"MZ\x90\x00")
    with pytest.raises(RegistryError, match="可执行文件"):
        validate_plugin_source_tree(pdir)
    exe_file.unlink()

    link_path = pdir / "link.py"
    link_path.symlink_to(pdir / "main.py")
    with pytest.raises(RegistryError, match="符号链接"):
        validate_plugin_source_tree(pdir)
    link_path.unlink()

    manifest = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
    manifest["build"] = "build.py"
    manifest["claims"] = "claims.json"
    (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    (pdir / "build.py").write_text("# build\n", encoding="utf-8")
    (pdir / "claims.json").write_text("[]\n", encoding="utf-8")
    with pytest.raises(RegistryError, match="不应提交进版本库"):
        validate_plugin_source_tree(pdir)


def _git(repo: Path, *args: str) -> str:
    git_bin = shutil.which("git")
    assert git_bin is not None
    completed = subprocess.run([git_bin, "-C", str(repo), *args], check=True, capture_output=True, text=True)
    return completed.stdout.strip()


def test_pr_change_rules_enforce_version_bump_and_flag_follow(tmp_path: Path) -> None:
    git_bin = shutil.which("git")
    assert git_bin is not None
    subprocess.run([git_bin, "init", "-b", "main", str(tmp_path)], check=True, capture_output=True)
    _git(tmp_path, "config", "user.name", "Test")
    _git(tmp_path, "config", "user.email", "test@example.test")

    pdir = _make_sample_plugin(tmp_path, "alpha", version="1.0.0")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "chore: 初始版本")
    base_sha = _git(tmp_path, "rev-parse", "HEAD")

    # 改了代码但未改 version：必须拒绝
    (pdir / "main.py").write_text("print('changed')\n", encoding="utf-8")
    _git(tmp_path, "commit", "-am", "fix: 修改代码")
    with pytest.raises(RegistryError, match="递增版本号"):
        check_pr_changes(tmp_path, base_sha)

    # 升版并新增 follow：通过且返回显著警告
    manifest = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
    manifest["version"] = "1.1.0"
    manifest["requires"] = ["demo-pkg"]
    manifest["follow"] = "demo-pkg"
    (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    _git(tmp_path, "commit", "-am", "feat: 升级并开启跟进")
    changed_ids, notices = check_pr_changes(tmp_path, base_sha)
    assert changed_ids == {"alpha"}
    assert notices["alpha"].follow_warning is not None
    assert "demo-pkg" in notices["alpha"].follow_warning


def test_index_generation_preserves_unchanged_channels_and_rejects_mutation(tmp_path: Path) -> None:
    assert locked_follow_version(SAMPLE_LOCK, "demo_pkg") == "2.4.0"
    wheels = compute_wheels_summary(SAMPLE_LOCK)
    assert wheels["aarch64-apple-darwin"] == {"count": 2, "size": 1500}
    assert wheels["x86_64-pc-windows-msvc"] == {"count": 1, "size": 1000}

    pdir = _make_sample_plugin(tmp_path, "demo", version="1.0.0")
    (pdir / "CHANGELOG.md").write_text("## [1.0.0] - 2026-12-07\n- 首个正式版上架\n", encoding="utf-8")
    assert extract_changelog_summary(pdir, "1.0.0", "1.0.0") == "首个正式版上架"

    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    zip_bytes = build_deterministic_zip_bytes(pdir, "stable")
    digest = hashlib.sha256(zip_bytes).hexdigest()
    zip_path = artifacts / "demo-stable-1.0.0.zip"
    zip_path.write_bytes(zip_bytes)
    built = BuiltChannel(
        plugin_id="demo",
        channel="stable",
        prerelease=False,
        manifest_version="1.0.0",
        published_version="1.0.0",
        package_version=None,
        tag="demo-stable-1.0.0",
        asset_name="demo-stable-1.0.0.zip",
        zip_path=zip_path,
        size=len(zip_bytes),
        sha256=digest,
        wheels=compute_wheels_summary(None),
        claims=[{"hosts": ["demo.test"]}],
        isolated=True,
        isolation="隔离 · 只能联网",
        total_rules=1,
        ask_rules=0,
        tested_urls=4,
    )
    (artifacts / "demo-stable.meta.json").write_text(json.dumps(built.to_json_dict()), encoding="utf-8")

    summary_md = format_verify_summary([built], {}, None)
    assert "`demo`" in summary_md
    assert "首次上架" in summary_md

    commit_a = "1" * 40
    out_index = tmp_path / "index.json"
    first_index = build_and_publish_index(
        PublishOptions(
            repo_dir=tmp_path,
            repository="solen-app/plugins",
            commit=commit_a,
            artifacts_dir=artifacts,
            out_index=out_index,
            prev_index=None,
            upload=False,
            now_ts=BASE_TS,
        )
    )
    [plugin_entry] = [as_dict(p) or {} for p in as_list(first_index["plugins"])]
    assert plugin_entry["id"] == "demo"
    assert plugin_entry["default_channel"] == "stable"
    assert plugin_entry["claims"] == [{"hosts": ["demo.test"]}]
    assert commit_a in str(plugin_entry["readme_url"])
    ch_entry = as_dict((as_dict(plugin_entry["channels"]) or {})["stable"]) or {}
    assert ch_entry["sha256"] == digest
    assert ch_entry["updated_at"] == BASE_TS

    # 下一提交未改动该插件：保留原 commit 与 updated_at
    second_index = build_and_publish_index(
        PublishOptions(
            repo_dir=tmp_path,
            repository="solen-app/plugins",
            commit="2" * 40,
            artifacts_dir=artifacts,
            out_index=out_index,
            prev_index=first_index,
            upload=False,
            now_ts=NEXT_TS,
        )
    )
    [plugin_entry_2] = [as_dict(p) or {} for p in as_list(second_index["plugins"])]
    ch_entry_2 = as_dict((as_dict(plugin_entry_2["channels"]) or {})["stable"]) or {}
    assert ch_entry_2["commit"] == commit_a
    assert ch_entry_2["updated_at"] == BASE_TS

    # 同一版本号但构建出不同字节：拒绝覆盖
    tampered_zip = zip_bytes + b"extra"
    zip_path.write_bytes(tampered_zip)
    tampered = dataclasses.replace(
        built,
        size=len(tampered_zip),
        sha256=hashlib.sha256(tampered_zip).hexdigest(),
    )
    (artifacts / "demo-stable.meta.json").write_text(json.dumps(tampered.to_json_dict()), encoding="utf-8")
    with pytest.raises(RegistryError, match="禁止覆盖"):
        build_and_publish_index(
            PublishOptions(
                repo_dir=tmp_path,
                repository="solen-app/plugins",
                commit="3" * 40,
                artifacts_dir=artifacts,
                out_index=out_index,
                prev_index=first_index,
                upload=False,
                now_ts=THIRD_TS,
            )
        )


def test_manifest_compat_validation_rejects_missing_or_too_low_min_solen_version(tmp_path: Path) -> None:
    pdir = _make_sample_plugin(tmp_path, "compat", version="1.0.0")
    manifest = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
    assert validate_manifest_compat(manifest) == (1, None, None, True)

    # 三语清单省略 min_solen_version：拒绝
    manifest["name_i18n"] = {"en": "Compat"}
    (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(RegistryError, match="min_solen_version"):
        validate_plugin_source_tree(pdir)

    # 声明低于 0.7.0：拒绝
    manifest["min_solen_version"] = "0.6.1"
    (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(RegistryError, match=r"不能低于 0\.7\.0"):
        validate_plugin_source_tree(pdir)

    # 非法格式（前导零 / 两段）：拒绝
    for bad_ver in ("0.7", "01.7.0", "0.7.0-rc1"):
        manifest["min_solen_version"] = bad_ver
        (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
        with pytest.raises(RegistryError, match=r"主\.次\.修订"):
            validate_plugin_source_tree(pdir)

    # 声明 0.7.0：通过且不再标为旧版兼容
    manifest["min_solen_version"] = "0.7.0"
    (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    validate_plugin_source_tree(pdir)
    assert validate_manifest_compat(manifest) == (1, "0.7.0", None, False)

    # 协议 2 缺少 min_solen_version：拒绝
    proto2 = {**manifest, "protocol": 2}
    proto2.pop("min_solen_version")
    proto2.pop("name_i18n")
    with pytest.raises(RegistryError, match="协议第 2 版"):
        validate_manifest_compat(proto2)

    # protocol < 2 禁止携带 ui 或 session
    with pytest.raises(RegistryError, match=r"protocol < 2.*ui 或 session"):
        validate_manifest_compat({**manifest, "ui": {"version": 1, "entries": []}})
    with pytest.raises(RegistryError, match=r"protocol < 2.*ui 或 session"):
        validate_manifest_compat({**manifest, "session": {"mode": "stateless"}})


def test_manifest_v2_capability_matrix_and_strict_ui_session_fields() -> None:
    login_stateless: dict[str, object] = {
        "protocol": 2,
        "id": "v2demo",
        "min_solen_version": "0.7.0",
        "name": "V2",
        "version": "1.0.0",
        "entry": "main.py",
        "ops": ["resolve", "login"],
        "ui": {"version": 1, "entries": []},
    }
    with pytest.raises(RegistryError, match="logout"):
        validate_manifest_compat(login_stateless)

    login_plugin_scope = {**login_stateless, "session": {"mode": "multiplex", "scope": "plugin"}}
    with pytest.raises(RegistryError, match="logout"):
        validate_manifest_compat(login_plugin_scope)

    assert validate_manifest_compat({**login_plugin_scope, "ops": ["resolve", "login", "logout"]}) == (
        2,
        "0.7.0",
        1,
        False,
    )

    login_account_scope = {**login_stateless, "session": {"mode": "multiplex", "scope": "account"}}
    assert validate_manifest_compat(login_account_scope) == (2, "0.7.0", 1, False)

    with pytest.raises(RegistryError, match=r"ui\.entries"):
        validate_manifest_compat({**login_account_scope, "ops": ["resolve", "login", "browse"]})
    with pytest.raises(RegistryError, match="download"):
        validate_manifest_compat({**login_account_scope, "ops": ["resolve", "login", "cleanup"]})
    with pytest.raises(RegistryError, match="传输层协议原语"):
        validate_manifest_compat({**login_account_scope, "ops": ["resolve", "login", "shutdown"]})
    with pytest.raises(RegistryError, match="未知字段"):
        validate_manifest_compat({**login_account_scope, "ui": {"version": 1, "entry": []}})
    with pytest.raises(RegistryError, match="未知字段"):
        validate_manifest_compat({**login_account_scope, "session": {"mode": "stateless", "extra": 1}})
    with pytest.raises(RegistryError, match=r"ui\.entries\[\]\.key"):
        validate_manifest_compat(
            {
                **login_account_scope,
                "ops": ["resolve", "login", "browse"],
                "ui": {"version": 1, "entries": [{"key": "BAD KEY!", "op": "browse", "label": "浏览"}]},
            }
        )
    with pytest.raises(RegistryError, match="op 须为 browse"):
        validate_manifest_compat(
            {
                **login_account_scope,
                "ops": ["resolve", "login", "browse"],
                "ui": {"version": 1, "entries": [{"key": "ch", "op": "other", "label": "浏览"}]},
            }
        )
    with pytest.raises(RegistryError, match="重复项"):
        validate_manifest_compat({**login_account_scope, "ops": ["resolve", "resolve", "login"]})
    with pytest.raises(RegistryError, match="至少要声明一项"):
        validate_manifest_compat({**login_account_scope, "ops": []})


def _pack_test_meta(
    plugin_dir: Path,
    artifacts: Path,
    ver: str,
    *,
    min_solen_version: str | None,
    legacy_compatible: bool,
) -> BuiltChannel:
    manifest = json.loads((plugin_dir / "plugin.json").read_text(encoding="utf-8"))
    plugin_id = str(manifest["id"])
    zip_bytes = build_deterministic_zip_bytes(plugin_dir, "stable")
    digest = hashlib.sha256(zip_bytes).hexdigest()
    tag = f"{plugin_id}-stable-{ver}"
    asset_name = f"{tag}.zip"
    zip_path = artifacts / asset_name
    zip_path.write_bytes(zip_bytes)
    claims = [c for c in (as_dict(x) for x in as_list(manifest.get("claims"))) if c is not None]
    built = BuiltChannel(
        plugin_id=plugin_id,
        channel="stable",
        prerelease=False,
        manifest_version=ver,
        published_version=ver,
        package_version=None,
        tag=tag,
        asset_name=asset_name,
        zip_path=zip_path,
        size=len(zip_bytes),
        sha256=digest,
        wheels=compute_wheels_summary(None),
        claims=claims,
        isolated=True,
        isolation="隔离 · 只能联网",
        total_rules=len(claims),
        ask_rules=0,
        tested_urls=2,
        protocol=1,
        min_solen_version=min_solen_version,
        ui_version=None,
        legacy_compatible=legacy_compatible,
        ops=[str(op) for op in as_list(manifest.get("ops")) if isinstance(op, str)],
        runtimes=["python"],
        permissions=[str(p) for p in as_list(manifest.get("permissions")) if isinstance(p, str)],
        name=str(manifest["name"]),
    )
    (artifacts / f"{plugin_id}-stable.meta.json").write_text(json.dumps(built.to_json_dict()), encoding="utf-8")
    return built


def _v2_stable_releases(doc: dict[str, object]) -> list[dict[str, object]]:
    plugins = [as_dict(p) or {} for p in as_list(doc.get("plugins"))]
    channels = as_dict(plugins[0].get("channels")) or {}
    return [as_dict(r) or {} for r in as_list(channels.get("stable"))]


def test_dual_index_keeps_legacy_index_clean_and_preserves_multi_version_v2(tmp_path: Path) -> None:
    pdir = _make_sample_plugin(tmp_path, "demo", version="1.0.0")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    out_v1 = tmp_path / "dist" / "index.json"
    out_v2 = tmp_path / "dist" / "index-v2.json"

    def publish_step(
        commit: str,
        now_ts: int,
        prev_v1: dict[str, object] | None,
        prev_v2: dict[str, object] | None,
    ) -> tuple[dict[str, object], dict[str, object]]:
        v1 = build_and_publish_index(
            PublishOptions(
                repo_dir=tmp_path,
                repository="solen-app/plugins",
                commit=commit,
                artifacts_dir=artifacts,
                out_index=out_v1,
                out_index_v2=out_v2,
                prev_index=prev_v1,
                prev_index_v2=prev_v2,
                upload=False,
                now_ts=now_ts,
            )
        )
        v2 = json.loads(out_v2.read_text(encoding="utf-8"))
        return v1, v2

    # 1. 首次发布 1.0.0（0.6.x 兼容）：同时进入 index.json 与 index-v2.json
    _pack_test_meta(pdir, artifacts, "1.0.0", min_solen_version=None, legacy_compatible=True)
    v1_first, v2_first = publish_step("1" * 40, BASE_TS, None, None)
    expected_v2_version = 2
    assert v2_first["version"] == expected_v2_version
    assert [r["version"] for r in _v2_stable_releases(v2_first)] == ["1.0.0"]

    # 2. 升级到 1.1.0（三语清单 + min_solen_version=0.7.0 + 新增权限）：
    #    index.json 保留 1.0.0 且不被新版权限/认领污染；index-v2.json 保留 [1.1.0, 1.0.0]
    manifest = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
    manifest.update(
        {
            "version": "1.1.0",
            "min_solen_version": "0.7.0",
            "name_i18n": {"en": "Demo i18n"},
            "permissions": ["any-host"],
            "claims": [{"any_host": True, "pattern": r"^https://new\.test/"}],
        }
    )
    (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    _pack_test_meta(pdir, artifacts, "1.1.0", min_solen_version="0.7.0", legacy_compatible=False)
    v1_second, v2_second = publish_step("2" * 40, NEXT_TS, v1_first, v2_first)
    [v1_plugin] = [as_dict(p) or {} for p in as_list(v1_second["plugins"])]
    v1_stable = as_dict((as_dict(v1_plugin["channels"]) or {})["stable"]) or {}
    assert v1_stable["version"] == "1.0.0"
    assert v1_plugin["permissions"] == []
    assert v1_plugin["claims"] == [{"hosts": ["demo.test"]}]
    assert [(as_dict(h) or {}).get("version") for h in as_list(v1_plugin.get("history"))] == ["1.0.0"]
    v2_releases = _v2_stable_releases(v2_second)
    assert [r["version"] for r in v2_releases] == ["1.1.0", "1.0.0"]
    assert v2_releases[0]["min_solen_version"] == "0.7.0"
    assert v2_releases[1]["min_solen_version"] is None
    v2_demo = as_dict(as_list(v2_second.get("plugins"))[0]) or {}
    assert [(as_dict(h) or {}).get("version") for h in as_list(v2_demo.get("history"))] == ["1.1.0", "1.0.0"]

    # 3. 同基线 0.7.0 发 1.1.1 替换 1.1.0；更高基线 0.7.1 发 2.0.0 与 1.1.1、1.0.0 共存
    manifest["version"] = "1.1.1"
    (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    _pack_test_meta(pdir, artifacts, "1.1.1", min_solen_version="0.7.0", legacy_compatible=False)
    v1_third, v2_third = publish_step("3" * 40, THIRD_TS, v1_second, v2_second)
    assert [r["version"] for r in _v2_stable_releases(v2_third)] == ["1.1.1", "1.0.0"]

    manifest.update({"version": "2.0.0", "min_solen_version": "0.7.1"})
    (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    _pack_test_meta(pdir, artifacts, "2.0.0", min_solen_version="0.7.1", legacy_compatible=False)
    v1_fourth, v2_fourth = publish_step("4" * 40, THIRD_TS + 100, v1_third, v2_third)
    assert [r["version"] for r in _v2_stable_releases(v2_fourth)] == ["2.0.0", "1.1.1", "1.0.0"]

    # 4. 全新 0.7.0+ 插件只进 index-v2.json，绝不进入 index.json
    pdir_new = _make_sample_plugin(tmp_path, "modern", version="1.0.0")
    modern_m = json.loads((pdir_new / "plugin.json").read_text(encoding="utf-8"))
    modern_m.update({"min_solen_version": "0.7.0", "name_i18n": {"en": "Modern"}})
    (pdir_new / "plugin.json").write_text(json.dumps(modern_m), encoding="utf-8")
    _pack_test_meta(pdir_new, artifacts, "1.0.0", min_solen_version="0.7.0", legacy_compatible=False)
    v1_final, v2_final = publish_step("5" * 40, THIRD_TS + 200, v1_fourth, v2_fourth)
    assert [(as_dict(p) or {})["id"] for p in as_list(v1_final["plugins"])] == ["demo"]
    assert [(as_dict(p) or {})["id"] for p in as_list(v2_final["plugins"])] == ["demo", "modern"]


def test_protocol_v2_plugin_enters_index_v2_without_polluting_legacy_v1(tmp_path: Path) -> None:
    legacy_dir = _make_sample_plugin(tmp_path, "legacy", version="1.0.0")
    v2_dir = _make_sample_plugin(tmp_path, "proto2", version="0.1.0")
    v2_manifest: dict[str, object] = {
        "protocol": 2,
        "id": "proto2",
        "min_solen_version": "0.7.0",
        "name": "协议二插件",
        "name_i18n": {"en": "Protocol 2 Plugin", "zh-Hant": "協議二外掛"},
        "version": "0.1.0",
        "description": "支持原生登录与浏览",
        "author": "solen",
        "entry": "main.py",
        "ops": ["resolve", "download", "login", "logout", "browse", "cleanup"],
        "runtimes": ["python"],
        "session": {"mode": "multiplex", "scope": "account"},
        "ui": {
            "version": 1,
            "entries": [
                {
                    "key": "channels",
                    "op": "browse",
                    "label": "浏览频道",
                    "label_i18n": {"en": "Browse channels"},
                }
            ],
        },
        "claims": [{"hosts": ["p2.test"]}],
    }
    (v2_dir / "plugin.json").write_text(json.dumps(v2_manifest, indent=2) + "\n", encoding="utf-8")

    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    _pack_test_meta(legacy_dir, artifacts, "1.0.0", min_solen_version=None, legacy_compatible=True)
    v2_built = _pack_test_meta(v2_dir, artifacts, "0.1.0", min_solen_version="0.7.0", legacy_compatible=False)
    v2_built = dataclasses.replace(v2_built, protocol=2, ui_version=1)
    (artifacts / "proto2-stable.meta.json").write_text(json.dumps(v2_built.to_json_dict()), encoding="utf-8")

    out_v1 = tmp_path / "dist" / "index.json"
    out_v2 = tmp_path / "dist" / "index-v2.json"
    v1_doc = build_and_publish_index(
        PublishOptions(
            repo_dir=tmp_path,
            repository="solen-app/plugins",
            commit="9" * 40,
            artifacts_dir=artifacts,
            out_index=out_v1,
            out_index_v2=out_v2,
            prev_index=None,
            prev_index_v2=None,
            upload=False,
            now_ts=BASE_TS,
        )
    )
    v2_doc = json.loads(out_v2.read_text(encoding="utf-8"))

    assert [(as_dict(p) or {})["id"] for p in as_list(v1_doc["plugins"])] == ["legacy"]
    v2_plugins = {str((as_dict(p) or {})["id"]): as_dict(p) or {} for p in as_list(v2_doc["plugins"])}
    assert set(v2_plugins) == {"legacy", "proto2"}
    p2_channels = as_dict(v2_plugins["proto2"]["channels"]) or {}
    [p2_rel] = [as_dict(r) or {} for r in as_list(p2_channels["stable"])]
    expected_protocol_v2 = 2
    expected_ui_v1 = 1
    assert p2_rel["protocol"] == expected_protocol_v2
    assert p2_rel["min_solen_version"] == "0.7.0"
    assert p2_rel["ui_version"] == expected_ui_v1
    assert "login" in as_list(p2_rel["ops"])
    assert "browse" in as_list(p2_rel["ops"])


def test_bootstrap_v2_refreshes_non_default_channel_claims_from_built(tmp_path: Path) -> None:
    pdir = _make_sample_plugin(tmp_path, "multi", version="1.0.0")
    manifest = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
    manifest["channels"] = {"stable": {}, "nightly": {"prerelease": True}}
    (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")

    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    stable_claims: list[dict[str, object]] = [{"hosts": ["stable.test"]}]
    nightly_claims: list[dict[str, object]] = [{"hosts": ["nightly.test"]}]

    def write_meta(channel: str, claims: list[dict[str, object]]) -> BuiltChannel:
        zip_path = artifacts / f"multi-{channel}-1.0.0.zip"
        data = f"zip-{channel}".encode()
        zip_path.write_bytes(data)
        built = BuiltChannel(
            plugin_id="multi",
            channel=channel,
            manifest_version="1.0.0",
            published_version="1.0.0",
            package_version=None,
            prerelease=channel == "nightly",
            tag=f"multi-{channel}-v1.0.0",
            asset_name=zip_path.name,
            zip_path=zip_path,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            wheels={},
            claims=claims,
            isolated=True,
            isolation="隔离",
            total_rules=1,
            ask_rules=0,
            tested_urls=1,
            protocol=1,
            min_solen_version=None,
            ui_version=None,
            legacy_compatible=True,
            ops=["resolve"],
            runtimes=["python"],
            permissions=[],
            name="Multi",
        )
        (artifacts / f"multi-{channel}.meta.json").write_text(json.dumps(built.to_json_dict()), encoding="utf-8")
        return built

    built_stable = write_meta("stable", stable_claims)
    built_nightly = write_meta("nightly", nightly_claims)
    prev_v1: dict[str, object] = {
        "version": 1,
        "repository": "solen-app/plugins",
        "generated_at": BASE_TS,
        "plugins": [
            {
                "id": "multi",
                "name": "Multi",
                "ops": ["resolve"],
                "runtimes": ["python"],
                "permissions": [],
                "default_channel": "stable",
                "claims": stable_claims,
                "channels": {
                    "stable": {
                        "version": "1.0.0",
                        "prerelease": False,
                        "commit": "1" * 40,
                        "url": "https://github.com/solen-app/plugins/releases/download/multi-stable-v1.0.0/multi-stable-1.0.0.zip",
                        "size": built_stable.size,
                        "sha256": built_stable.sha256,
                        "wheels": {},
                        "updated_at": BASE_TS,
                    },
                    "nightly": {
                        "version": "1.0.0",
                        "prerelease": True,
                        "commit": "2" * 40,
                        "url": "https://github.com/solen-app/plugins/releases/download/multi-nightly-v1.0.0/multi-nightly-1.0.0.zip",
                        "size": built_nightly.size,
                        "sha256": built_nightly.sha256,
                        "wheels": {},
                        "updated_at": BASE_TS,
                    },
                },
                "history": [],
            }
        ],
    }

    out_v1 = tmp_path / "dist" / "index.json"
    out_v2 = tmp_path / "dist" / "index-v2.json"
    build_and_publish_index(
        PublishOptions(
            repo_dir=tmp_path,
            repository="solen-app/plugins",
            commit="3" * 40,
            artifacts_dir=artifacts,
            out_index=out_v1,
            out_index_v2=out_v2,
            prev_index=prev_v1,
            prev_index_v2=None,
            upload=False,
            now_ts=NEXT_TS,
        )
    )
    v2_doc = json.loads(out_v2.read_text(encoding="utf-8"))
    [plugin_v2] = [as_dict(p) or {} for p in as_list(v2_doc["plugins"])]
    channels_v2 = as_dict(plugin_v2["channels"]) or {}
    nightly_rel = as_dict(as_list(channels_v2["nightly"])[0]) or {}
    assert nightly_rel["claims"] == nightly_claims
    assert nightly_rel["commit"] == "2" * 40


def test_legacy_v1_preserved_when_070_upgrade_changes_channels(tmp_path: Path) -> None:
    pdir = _make_sample_plugin(tmp_path, "chswap", version="2.0.0")
    manifest = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
    manifest.update(
        {
            "min_solen_version": "0.7.0",
            "name_i18n": {"en": "Channel Swap"},
            "channels": {"beta": {}},
        }
    )
    (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")

    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    zip_path = artifacts / "chswap-beta-2.0.0.zip"
    data = b"zip-beta-200"
    zip_path.write_bytes(data)
    built = BuiltChannel(
        plugin_id="chswap",
        channel="beta",
        manifest_version="2.0.0",
        published_version="2.0.0",
        package_version=None,
        prerelease=False,
        tag="chswap-beta-v2.0.0",
        asset_name=zip_path.name,
        zip_path=zip_path,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        wheels={},
        claims=[{"hosts": ["chswap.test"]}],
        isolated=True,
        isolation="隔离",
        total_rules=1,
        ask_rules=0,
        tested_urls=1,
        protocol=1,
        min_solen_version="0.7.0",
        ui_version=None,
        legacy_compatible=False,
        ops=["resolve"],
        runtimes=["python"],
        permissions=[],
        name="Channel Swap",
    )
    (artifacts / "chswap-beta.meta.json").write_text(json.dumps(built.to_json_dict()), encoding="utf-8")

    prev_v1: dict[str, object] = {
        "version": 1,
        "repository": "solen-app/plugins",
        "generated_at": BASE_TS,
        "plugins": [
            {
                "id": "chswap",
                "name": "Channel Swap",
                "ops": ["resolve"],
                "runtimes": ["python"],
                "permissions": [],
                "default_channel": "alpha",
                "claims": [{"hosts": ["chswap.test"]}],
                "channels": {
                    "alpha": {
                        "version": "1.0.0",
                        "prerelease": False,
                        "commit": "1" * 40,
                        "url": "https://github.com/solen-app/plugins/releases/download/chswap-alpha-v1.0.0/chswap-alpha-1.0.0.zip",
                        "size": 10,
                        "sha256": "a" * 64,
                        "wheels": {},
                        "updated_at": BASE_TS,
                    },
                    "beta": {
                        "version": "1.0.0",
                        "prerelease": False,
                        "commit": "1" * 40,
                        "url": "https://github.com/solen-app/plugins/releases/download/chswap-beta-v1.0.0/chswap-beta-1.0.0.zip",
                        "size": 10,
                        "sha256": "b" * 64,
                        "wheels": {},
                        "updated_at": BASE_TS,
                    },
                },
                "history": [{"version": "1.0.0", "channel": "alpha", "published_at": BASE_TS, "summary": "init"}],
            }
        ],
    }

    out_v1 = tmp_path / "dist" / "index.json"
    out_v2 = tmp_path / "dist" / "index-v2.json"
    v1_out = build_and_publish_index(
        PublishOptions(
            repo_dir=tmp_path,
            repository="solen-app/plugins",
            commit="2" * 40,
            artifacts_dir=artifacts,
            out_index=out_v1,
            out_index_v2=out_v2,
            prev_index=prev_v1,
            prev_index_v2=None,
            upload=False,
            now_ts=NEXT_TS,
        )
    )
    [v1_plugin] = [as_dict(p) or {} for p in as_list(v1_out["plugins"])]
    assert v1_plugin["default_channel"] == "alpha"
    v1_channels = as_dict(v1_plugin["channels"]) or {}
    assert set(v1_channels) == {"alpha", "beta"}


def test_ui_entry_requires_account_validation() -> None:
    base_v2: dict[str, object] = {
        "protocol": 2,
        "id": "demo-v2",
        "min_solen_version": "0.7.0",
        "name": "Demo V2",
        "version": "1.0.0",
        "entry": "main.py",
        "ops": ["resolve", "login", "logout", "browse"],
        "runtimes": ["python"],
        "ui": {
            "version": 1,
            "entries": [
                {"key": "channels", "op": "browse", "label": "浏览频道", "requires_account": True},
            ],
        },
    }
    assert validate_manifest_compat(base_v2) == (2, "0.7.0", 1, False)

    no_login = {**base_v2, "ops": ["resolve", "browse"]}
    with pytest.raises(RegistryError, match="requires_account"):
        validate_manifest_compat(no_login)

    bad_type = {
        **base_v2,
        "ui": {
            "version": 1,
            "entries": [
                {"key": "channels", "op": "browse", "label": "浏览频道", "requires_account": "yes"},
            ],
        },
    }
    with pytest.raises(RegistryError, match="布尔值"):
        validate_manifest_compat(bad_type)


def test_manifest_v3_provides_validation_and_version_floor() -> None:
    storage_v3: dict[str, object] = {
        "protocol": 3,
        "id": "dav-v3",
        "min_solen_version": "0.7.12",
        "name": "WebDAV V3",
        "version": "0.2.0",
        "entry": "main.py",
        "ops": [
            "resolve",
            "download",
            "login",
            "logout",
            "cleanup",
            "claims.resolve_url",
            "storage.roots",
            "storage.list",
            "storage.resolve",
        ],
        "runtimes": ["python"],
        "session": {"mode": "multiplex", "scope": "account"},
        "ui": {"version": 2, "entries": []},
        "provides": {
            "claims": {"hosts": ["dav.example.test"]},
            "storage": {"version": 1, "accounts": True},
        },
    }
    assert validate_manifest_compat(storage_v3) == (3, "0.7.12", 2, False)

    # protocol: 3 的 min_solen_version 低于 0.7.12：拒绝
    with pytest.raises(RegistryError, match=r"不低于 0\.7\.12"):
        validate_manifest_compat({**storage_v3, "min_solen_version": "0.7.11"})

    # protocol < 3 携带 provides：拒绝
    with pytest.raises(RegistryError, match=r"protocol < 3.*provides"):
        validate_manifest_compat({**storage_v3, "protocol": 2, "ops": ["resolve", "login", "logout"]})

    # protocol: 3 缺少 provides：拒绝
    no_provides = {k: v for k, v in storage_v3.items() if k != "provides"}
    with pytest.raises(RegistryError, match="必须声明非空 provides"):
        validate_manifest_compat(no_provides)

    # 未知契约键：拒绝
    with pytest.raises(RegistryError, match="未知契约"):
        validate_manifest_compat({**storage_v3, "provides": {"unknown_cap": {"version": 1}}})

    # storage 缺少必需 ops：拒绝
    with pytest.raises(RegistryError, match=r"storage\.resolve"):
        validate_manifest_compat(
            {
                **storage_v3,
                "ops": ["login", "logout", "claims.resolve_url", "storage.roots", "storage.list"],
            }
        )

    # generic + lists + video + torrent 合法结构
    generic_v3: dict[str, object] = {
        "protocol": 3,
        "id": "gen-v3",
        "min_solen_version": "0.7.12",
        "name": "Generic V3",
        "version": "0.2.0",
        "entry": "main.py",
        "ops": ["login", "logout", "claims.resolve_url", "generic.search", "generic.list"],
        "runtimes": ["python"],
        "ui": {"version": 2, "entries": []},
        "provides": {
            "claims": {"hosts": ["gen.example.test"]},
            "generic": {
                "version": 1,
                "search": {"filters": []},
                "lists": [
                    {
                        "id": "starred",
                        "title": "我的星标",
                        "title_i18n": {"zh-Hans": "我的星标", "zh-Hant": "我的星標", "en": "Starred"},
                        "requires_account": True,
                    }
                ],
            },
        },
    }
    assert validate_manifest_compat(generic_v3) == (3, "0.7.12", 2, False)

    # generic.lists requires_account=True 但缺少 login：拒绝
    with pytest.raises(RegistryError, match="login"):
        validate_manifest_compat(
            {
                **generic_v3,
                "ops": ["claims.resolve_url", "generic.search", "generic.list"],
                "ui": {"version": 2, "entries": []},
            }
        )

    # video & torrent 声明校验
    vt_v3: dict[str, object] = {
        "protocol": 3,
        "id": "vt-v3",
        "min_solen_version": "0.7.12",
        "name": "VT V3",
        "version": "0.2.0",
        "entry": "main.py",
        "ops": [
            "video.categories",
            "video.search",
            "video.browse",
            "video.detail",
            "video.resolve",
            "video.validate_instance",
            "torrent.search",
            "torrent.files",
        ],
        "runtimes": ["python"],
        "provides": {
            "video": {
                "version": 1,
                "search": True,
                "browse": True,
                "instances": {
                    "import": "lines",
                    "fields": [{"type": "text", "key": "api", "label": "接口地址"}],
                },
            },
            "torrent": {"version": 1, "files": True},
        },
    }
    assert validate_manifest_compat(vt_v3) == (3, "0.7.12", None, False)


def _select_compatible_release(
    releases: list[dict[str, object]],
    *,
    host_version: tuple[int, int, int],
    max_protocol: int,
) -> dict[str, object] | None:
    """模拟宿主从 index-v2.json 渠道发布列表按兼容条件挑选最新版本。"""
    for rel in releases:
        raw_proto = rel.get("protocol", 1)
        proto = raw_proto if isinstance(raw_proto, int) and not isinstance(raw_proto, bool) else 1
        if proto > max_protocol:
            continue
        raw_min = rel.get("min_solen_version")
        if isinstance(raw_min, str) and raw_min:
            parts = tuple(int(p) for p in raw_min.split("."))
            if parts > host_version:
                continue
        return rel
    return None


def test_index_v2_preserves_v2_release_when_upgrading_to_protocol_v3(tmp_path: Path) -> None:
    # 1. 先发布 0.1.1（protocol: 2, min_solen_version: "0.7.2"）
    pdir = _make_sample_plugin(tmp_path, "webdav", version="0.1.1")
    v2_manifest: dict[str, object] = {
        "protocol": 2,
        "id": "webdav",
        "min_solen_version": "0.7.2",
        "name": "WebDAV / OpenList",
        "version": "0.1.1",
        "description": "v2",
        "author": "solen",
        "entry": "main.py",
        "ops": ["resolve", "download", "login", "logout", "browse", "cleanup"],
        "runtimes": ["python"],
        "session": {"mode": "multiplex", "scope": "account"},
        "ui": {
            "version": 2,
            "entries": [{"key": "files", "op": "browse", "label": "浏览文件", "requires_account": True}],
        },
        "claims": [{"hosts": ["webdav.solen.invalid"]}],
    }
    (pdir / "plugin.json").write_text(json.dumps(v2_manifest, indent=2) + "\n", encoding="utf-8")

    # 同仓库保留一个 0.6.x 兼容的 legacy 插件以核验 index.json 不被破坏
    legacy_dir = _make_sample_plugin(tmp_path, "legacy-p1", version="1.0.0")

    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    _pack_test_meta(legacy_dir, artifacts, "1.0.0", min_solen_version=None, legacy_compatible=True)
    b_v2 = _pack_test_meta(pdir, artifacts, "0.1.1", min_solen_version="0.7.2", legacy_compatible=False)
    b_v2 = dataclasses.replace(b_v2, protocol=2, ui_version=2)
    (artifacts / "webdav-stable.meta.json").write_text(json.dumps(b_v2.to_json_dict()), encoding="utf-8")

    out_v1 = tmp_path / "dist" / "index.json"
    out_v2 = tmp_path / "dist" / "index-v2.json"
    v1_first = build_and_publish_index(
        PublishOptions(
            repo_dir=tmp_path,
            repository="solen-app/plugins",
            commit="a" * 40,
            artifacts_dir=artifacts,
            out_index=out_v1,
            out_index_v2=out_v2,
            prev_index=None,
            prev_index_v2=None,
            upload=False,
            now_ts=BASE_TS,
        )
    )
    v2_first = json.loads(out_v2.read_text(encoding="utf-8"))

    # 2. 升级到 0.2.0（protocol: 3, min_solen_version: "0.7.12", provides.storage + provides.claims）
    v3_provides: dict[str, object] = {
        "claims": {"hosts": ["webdav.solen.invalid"]},
        "storage": {"version": 1, "accounts": True},
    }
    v3_manifest: dict[str, object] = {
        "protocol": 3,
        "id": "webdav",
        "min_solen_version": "0.7.12",
        "name": "WebDAV / OpenList",
        "version": "0.2.0",
        "description": "v3",
        "author": "solen",
        "entry": "main.py",
        "ops": [
            "resolve",
            "download",
            "login",
            "logout",
            "cleanup",
            "claims.resolve_url",
            "storage.roots",
            "storage.list",
            "storage.resolve",
        ],
        "runtimes": ["python"],
        "session": {"mode": "multiplex", "scope": "account"},
        "ui": {"version": 2, "entries": []},
        "provides": v3_provides,
        "claims": [{"hosts": ["webdav.solen.invalid"]}],
    }
    (pdir / "plugin.json").write_text(json.dumps(v3_manifest, indent=2) + "\n", encoding="utf-8")
    b_v3 = _pack_test_meta(pdir, artifacts, "0.2.0", min_solen_version="0.7.12", legacy_compatible=False)
    b_v3 = dataclasses.replace(b_v3, protocol=3, ui_version=2, provides=v3_provides)
    (artifacts / "webdav-stable.meta.json").write_text(json.dumps(b_v3.to_json_dict()), encoding="utf-8")

    v1_second = build_and_publish_index(
        PublishOptions(
            repo_dir=tmp_path,
            repository="solen-app/plugins",
            commit="b" * 40,
            artifacts_dir=artifacts,
            out_index=out_v1,
            out_index_v2=out_v2,
            prev_index=v1_first,
            prev_index_v2=v2_first,
            upload=False,
            now_ts=NEXT_TS,
        )
    )
    v2_second = json.loads(out_v2.read_text(encoding="utf-8"))

    # index.json 保持纯净，仅含 0.6.x 兼容的 legacy-p1
    assert [(as_dict(p) or {})["id"] for p in as_list(v1_second["plugins"])] == ["legacy-p1"]

    # index-v2.json 中 webdav.stable 同时保留 0.2.0（protocol 3）与 0.1.1（protocol 2）
    v2_plugins = {str((as_dict(p) or {})["id"]): as_dict(p) or {} for p in as_list(v2_second["plugins"])}
    webdav_channels = as_dict(v2_plugins["webdav"]["channels"]) or {}
    releases = [as_dict(r) or {} for r in as_list(webdav_channels["stable"])]
    expected_proto_v3 = 3
    expected_proto_v2 = 2
    assert [r["version"] for r in releases] == ["0.2.0", "0.1.1"]
    assert releases[0]["protocol"] == expected_proto_v3
    assert releases[0]["min_solen_version"] == "0.7.12"
    assert releases[0]["provides"] == v3_provides
    assert releases[1]["protocol"] == expected_proto_v2
    assert releases[1]["min_solen_version"] == "0.7.2"
    assert "provides" not in releases[1]

    # 模拟旧宿主 Solen 0.7.11（最高支持 protocol 2）精准选中 0.1.1
    picked_old = _select_compatible_release(releases, host_version=(0, 7, 11), max_protocol=2)
    assert picked_old is not None
    assert picked_old["version"] == "0.1.1"

    # 模拟新宿主 Solen 0.7.12（支持 protocol 3）自动选中 0.2.0
    picked_new = _select_compatible_release(releases, host_version=(0, 7, 12), max_protocol=3)
    assert picked_new is not None
    assert picked_new["version"] == "0.2.0"


def test_read_resolved_claims_does_not_expand_provides_claims_and_rule_count_guard(tmp_path: Path) -> None:
    pdir = _make_sample_plugin(tmp_path, "v3only", version="0.2.0")
    provides: dict[str, object] = {
        "claims": {
            "version": 1,
            "hosts": ["a.example.test", "b.example.test"],
            "patterns": [r"^https://a\.example\.test/", r"^https://b\.example\.test/"],
        }
    }
    manifest: dict[str, object] = {
        "protocol": 3,
        "id": "v3only",
        "min_solen_version": "0.7.12",
        "name": "V3 Only",
        "version": "0.2.0",
        "entry": "main.py",
        "ops": ["resolve", "claims.resolve_url"],
        "runtimes": ["python"],
        "provides": provides,
    }
    (pdir / "plugin.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # 顶层未声明 claims 时返回空数组，绝不混入 provides.claims
    resolved = read_resolved_claims(pdir)
    assert resolved == []
    expanded = expand_provides_claims(manifest)
    claims_spec = as_dict(provides["claims"])
    assert claims_spec is not None
    assert len(expanded) == len(as_list(claims_spec.get("patterns")))
    verify_claims_rule_count(manifest, resolved, {"total_rules": len(expanded)}, channel="stable")

    # 若误将 provides.claims 混入顶层 claims，构建期一致性校验必须拦截
    with pytest.raises(RegistryError, match="认领规则总数不一致"):
        verify_claims_rule_count(manifest, expanded, {"total_rules": len(expanded)}, channel="stable")

    # plugin-check 报告缺失或非整型 total_rules 时，硬失败而非兜底为 0
    with pytest.raises(RegistryError, match="缺少合法的 total_rules"):
        verify_claims_rule_count(manifest, [], {}, channel="stable")

    # 覆盖空 patterns、any_host、ask、refuse 边界展开
    assert expand_provides_claims({"provides": {"claims": {"hosts": ["single.test"], "ask": True}}}) == [
        {"hosts": ["single.test"], "ask": True}
    ]
    assert expand_provides_claims(
        {"provides": {"claims": {"any_host": True, "patterns": ["^https://"], "refuse": "drm"}}}
    ) == [{"any_host": True, "refuse": "drm", "pattern": "^https://"}]

    # 同时声明外部 claims 文件与 provides.claims 时，仅读取顶层 claims 且总数相加核对通过
    extra_rule: list[dict[str, object]] = [{"hosts": ["legacy.example.test"]}]
    (pdir / "claims.json").write_text(json.dumps(extra_rule), encoding="utf-8")
    manifest["claims"] = "claims.json"
    (pdir / "plugin.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    top_claims = read_resolved_claims(pdir)
    assert top_claims == extra_rule
    verify_claims_rule_count(
        manifest,
        top_claims,
        {"total_rules": len(extra_rule) + len(expanded)},
        channel="stable",
    )


def _copy_real_v3_plugin(repo_root: Path, dst_repo: Path, plugin_id: str) -> tuple[Path, dict[str, object]]:
    src_manifest = json.loads((repo_root / "plugins" / plugin_id / "plugin.json").read_text(encoding="utf-8"))
    # 测试环境不依赖 requires 锁包，聚焦协议 3 清单与 provides.claims
    manifest: dict[str, object] = {k: v for k, v in src_manifest.items() if k not in {"requires", "icon"}}
    pdir = dst_repo / "plugins" / plugin_id
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "plugin.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (pdir / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (pdir / "README.md").write_text(f"# {plugin_id}\n", encoding="utf-8")
    return pdir, manifest


def _build_v3_meta_for_test(pdir: Path, manifest: Mapping[str, object], artifacts: Path) -> BuiltChannel:
    plugin_id = str(manifest["id"])
    version = str(manifest["version"])
    zip_bytes = build_deterministic_zip_bytes(pdir, "stable")
    digest = hashlib.sha256(zip_bytes).hexdigest()
    tag = f"{plugin_id}-stable-{version}"
    asset_name = f"{tag}.zip"
    zip_path = artifacts / asset_name
    zip_path.write_bytes(zip_bytes)
    claims = read_resolved_claims(pdir)
    provides = as_dict(manifest.get("provides")) or {}
    expanded = expand_provides_claims(manifest)
    ui_obj = as_dict(manifest.get("ui"))
    raw_ui_ver = ui_obj.get("version") if ui_obj is not None else None
    ui_version = raw_ui_ver if isinstance(raw_ui_ver, int) and not isinstance(raw_ui_ver, bool) else None
    built = BuiltChannel(
        plugin_id=plugin_id,
        channel="stable",
        prerelease=False,
        manifest_version=version,
        published_version=version,
        package_version=None,
        tag=tag,
        asset_name=asset_name,
        zip_path=zip_path,
        size=len(zip_bytes),
        sha256=digest,
        wheels=compute_wheels_summary(None),
        claims=claims,
        isolated=True,
        isolation="隔离 · 只能联网",
        total_rules=len(claims) + len(expanded),
        ask_rules=0,
        tested_urls=2,
        protocol=3,
        min_solen_version=str(manifest.get("min_solen_version") or "0.7.12"),
        ui_version=ui_version,
        legacy_compatible=False,
        ops=[str(op) for op in as_list(manifest.get("ops")) if isinstance(op, str)],
        runtimes=["python"],
        permissions=[str(p) for p in as_list(manifest.get("permissions")) if isinstance(p, str)],
        follow=None,
        has_settings=bool(as_list(manifest.get("settings"))),
        name=str(manifest["name"]),
        name_i18n={str(k): str(v) for k, v in (as_dict(manifest.get("name_i18n")) or {}).items() if isinstance(v, str)},
        description=str(manifest.get("description")) if isinstance(manifest.get("description"), str) else None,
        description_i18n={
            str(k): str(v) for k, v in (as_dict(manifest.get("description_i18n")) or {}).items() if isinstance(v, str)
        },
        author=str(manifest.get("author")) if isinstance(manifest.get("author"), str) else None,
        provides=provides,
    )
    (artifacts / f"{plugin_id}-stable.meta.json").write_text(json.dumps(built.to_json_dict()), encoding="utf-8")
    return built


def _make_dirty_prev_indexes(
    v3_ids: tuple[str, ...],
    v3_built: Mapping[str, BuiltChannel],
    v3_manifests: Mapping[str, dict[str, object]],
    yt_built: BuiltChannel,
    orig_commit: str,
) -> tuple[dict[str, object], dict[str, object]]:
    prev_v2_plugins: list[dict[str, object]] = []
    for pid in v3_ids:
        built = v3_built[pid]
        expanded = expand_provides_claims(v3_manifests[pid])
        assert built.claims == []
        assert expanded
        v3_rel: dict[str, object] = {
            "version": built.published_version,
            "package_version": None,
            "prerelease": False,
            "commit": orig_commit,
            "url": f"https://github.com/solen-app/plugins/releases/download/{built.tag}/{built.asset_name}",
            "size": built.size,
            "sha256": built.sha256,
            "wheels": {"aarch64-apple-darwin": {"count": 1, "size": 123}},
            "updated_at": BASE_TS,
            "protocol": 3,
            "min_solen_version": "0.7.12",
            "ui_version": built.ui_version,
            "ops": built.ops,
            "runtimes": ["python"],
            "permissions": [],
            "follow": None,
            "has_settings": built.has_settings,
            # 线上故障现场：rel.claims 误写入了展开后的 provides.claims
            "claims": expanded,
            "provides": built.provides,
            "readme_url": f"https://raw.githubusercontent.com/solen-app/plugins/{orig_commit}/plugins/{pid}/README.md",
            "name": "旧名称待刷新",
            "author": "solen",
            "description": "旧描述待刷新",
        }
        v2_legacy_rel: dict[str, object] = {
            "version": "0.1.1",
            "package_version": None,
            "prerelease": False,
            "commit": "b" * 40,
            "url": f"https://github.com/solen-app/plugins/releases/download/{pid}-stable-0.1.1/{pid}-stable-0.1.1.zip",
            "size": 100,
            "sha256": "c" * 64,
            "wheels": {},
            "updated_at": BASE_TS - 100,
            "protocol": 2,
            "min_solen_version": "0.7.2",
            "ui_version": 2,
            "ops": ["resolve"],
            "runtimes": ["python"],
            "permissions": [],
            "follow": None,
            "has_settings": False,
            "claims": [{"hosts": [f"{pid}.legacy.test"]}],
            "readme_url": f"https://raw.githubusercontent.com/solen-app/plugins/{'b' * 40}/plugins/{pid}/README.md",
            "name": built.name,
            "author": "solen",
            "description": "legacy",
        }
        releases_for_pid = [v3_rel, v2_legacy_rel]
        if pid == "webdav":
            # 额外构造一条未命中的历史协议 3 脏记录（带 1 条顶层 claims + 末尾误附的 provides.claims）
            releases_for_pid.append(
                {
                    **v3_rel,
                    "version": "0.1.9",
                    "min_solen_version": "0.7.11",
                    "sha256": "d" * 64,
                    "claims": [{"hosts": ["top.legacy.test"]}, *expanded],
                }
            )
        prev_v2_plugins.append(
            {
                "id": pid,
                "name": built.name,
                "author": "solen",
                "description": built.description,
                "default_channel": "stable",
                "readme_url": v3_rel["readme_url"],
                "channels": {"stable": releases_for_pid},
                "history": [],
            }
        )

    yt_claims = [{"hosts": ["demo.test"]}]
    yt_readme = f"https://raw.githubusercontent.com/solen-app/plugins/{orig_commit}/plugins/yt-dlp/README.md"
    yt_url = f"https://github.com/solen-app/plugins/releases/download/{yt_built.tag}/{yt_built.asset_name}"
    prev_v1: dict[str, object] = {
        "version": 1,
        "repository": "solen-app/plugins",
        "generated_at": BASE_TS,
        "plugins": [
            {
                "id": "yt-dlp",
                "name": yt_built.name,
                "author": "solen",
                "description": "演示说明",
                "ops": ["resolve"],
                "runtimes": ["python"],
                "permissions": [],
                "follow": None,
                "has_settings": False,
                "default_channel": "stable",
                "claims": yt_claims,
                "readme_url": yt_readme,
                "channels": {
                    "stable": {
                        "version": yt_built.published_version,
                        "package_version": "2026.12.12",
                        "prerelease": False,
                        "commit": orig_commit,
                        "url": yt_url,
                        "size": yt_built.size,
                        "sha256": yt_built.sha256,
                        "wheels": {},
                        "updated_at": BASE_TS,
                    }
                },
                "history": [],
            }
        ],
    }
    prev_v2_plugins.append(
        {
            "id": "yt-dlp",
            "name": yt_built.name,
            "author": "solen",
            "description": "演示说明",
            "default_channel": "stable",
            "readme_url": yt_readme,
            "channels": {
                "stable": [
                    {
                        "version": yt_built.published_version,
                        "package_version": "2026.12.12",
                        "prerelease": False,
                        "commit": orig_commit,
                        "url": yt_url,
                        "size": yt_built.size,
                        "sha256": yt_built.sha256,
                        "wheels": {},
                        "updated_at": BASE_TS,
                        "protocol": 1,
                        "min_solen_version": None,
                        "ui_version": None,
                        "ops": ["resolve"],
                        "runtimes": ["python"],
                        "permissions": [],
                        "follow": None,
                        "has_settings": False,
                        "claims": yt_claims,
                        "readme_url": yt_readme,
                        "name": yt_built.name,
                        "author": "solen",
                        "description": "演示说明",
                    }
                ]
            },
            "history": [],
        }
    )
    prev_v2: dict[str, object] = {
        "version": 2,
        "repository": "solen-app/plugins",
        "generated_at": BASE_TS,
        "plugins": prev_v2_plugins,
    }
    return prev_v1, prev_v2


def test_index_v2_inplace_repairs_existing_v3_claims_and_sanitizes_history_idempotently(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    v3_ids = ("gallery", "github", "huggingface", "telegram", "webdav")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()

    # 1. 准备 5 款真实协议 3 插件与 1 款协议 1 插件（模拟 yt-dlp）
    v3_built: dict[str, BuiltChannel] = {}
    v3_manifests: dict[str, dict[str, object]] = {}
    for pid in v3_ids:
        pdir, manifest = _copy_real_v3_plugin(repo_root, tmp_path, pid)
        v3_manifests[pid] = manifest
        v3_built[pid] = _build_v3_meta_for_test(pdir, manifest, artifacts)

    yt_dir = _make_sample_plugin(tmp_path, "yt-dlp", version="1.0.4")
    yt_built = _pack_test_meta(yt_dir, artifacts, "1.0.4", min_solen_version=None, legacy_compatible=True)
    orig_commit = "a" * 40
    prev_v1, prev_v2 = _make_dirty_prev_indexes(v3_ids, v3_built, v3_manifests, yt_built, orig_commit)

    out_v1 = tmp_path / "dist" / "index.json"
    out_v2 = tmp_path / "dist" / "index-v2.json"
    v1_repaired = build_and_publish_index(
        PublishOptions(
            repo_dir=tmp_path,
            repository="solen-app/plugins",
            commit="f" * 40,
            artifacts_dir=artifacts,
            out_index=out_v1,
            out_index_v2=out_v2,
            prev_index=prev_v1,
            prev_index_v2=prev_v2,
            upload=False,
            now_ts=NEXT_TS,
        )
    )
    v2_repaired = json.loads(out_v2.read_text(encoding="utf-8"))
    by_id = {str((as_dict(p) or {})["id"]): as_dict(p) or {} for p in as_list(v2_repaired["plugins"])}

    # 2. 逐项核验 5 款协议 3 插件原地修复结果与宿主侧规则展开一致性
    for pid in v3_ids:
        rels = [as_dict(r) or {} for r in as_list((as_dict(by_id[pid]["channels"]) or {})["stable"])]
        rel_020 = rels[0]
        assert rel_020["version"] == v3_manifests[pid]["version"]
        assert rel_020["claims"] == []
        assert rel_020["provides"] == v3_manifests[pid]["provides"]
        host_rules = [*as_list(rel_020["claims"]), *expand_provides_claims(rel_020)]
        pkg_rules = [*read_resolved_claims(tmp_path / "plugins" / pid), *expand_provides_claims(v3_manifests[pid])]
        assert host_rules == pkg_rules
        assert rel_020["name"] == v3_manifests[pid]["name"]
        assert rel_020["name_i18n"] == v3_manifests[pid]["name_i18n"]
        assert rel_020["commit"] == orig_commit
        assert rel_020["readme_url"] == (
            f"https://raw.githubusercontent.com/solen-app/plugins/{orig_commit}/plugins/{pid}/README.md"
        )
        assert rel_020["updated_at"] == BASE_TS
        assert rel_020["sha256"] == v3_built[pid].sha256
        assert rel_020["wheels"] == {"aarch64-apple-darwin": {"count": 1, "size": 123}}
        assert rels[1]["version"] == "0.1.1"
        assert rels[1]["claims"] == [{"hosts": [f"{pid}.legacy.test"]}]

    # 未命中的历史协议 3 脏记录（webdav 0.1.9）被安全清洗，保留其顶层 claims
    webdav_rels = [as_dict(r) or {} for r in as_list((as_dict(by_id["webdav"]["channels"]) or {})["stable"])]
    assert webdav_rels[2]["version"] == "0.1.9"
    assert webdav_rels[2]["claims"] == [{"hosts": ["top.legacy.test"]}]

    # yt-dlp（协议 1）与 index.json（v1）分毫不受影响，package_version 保持原值
    yt_v2_rel = as_dict(as_list((as_dict(by_id["yt-dlp"]["channels"]) or {})["stable"])[0]) or {}
    assert yt_v2_rel["claims"] == [{"hosts": ["demo.test"]}]
    assert yt_v2_rel["package_version"] == "2026.12.12"
    assert [(as_dict(p) or {})["id"] for p in as_list(v1_repaired["plugins"])] == ["yt-dlp"]

    # 3. 二次运行验证完全幂等
    build_and_publish_index(
        PublishOptions(
            repo_dir=tmp_path,
            repository="solen-app/plugins",
            commit="e" * 40,
            artifacts_dir=artifacts,
            out_index=out_v1,
            out_index_v2=out_v2,
            prev_index=v1_repaired,
            prev_index_v2=v2_repaired,
            upload=False,
            now_ts=THIRD_TS,
        )
    )
    v2_again = json.loads(out_v2.read_text(encoding="utf-8"))
    assert v2_again["plugins"] == v2_repaired["plugins"]


def test_verify_summary_detects_provides_claims_host_escalation(tmp_path: Path) -> None:
    pdir = _make_sample_plugin(tmp_path, "esc", version="0.2.1")
    manifest: dict[str, object] = {
        "protocol": 3,
        "id": "esc",
        "min_solen_version": "0.7.12",
        "name": "Escalation",
        "version": "0.2.1",
        "entry": "main.py",
        "ops": ["resolve", "claims.resolve_url"],
        "runtimes": ["python"],
        "provides": {"claims": {"version": 1, "hosts": ["old.example.test", "new.example.test"]}},
    }
    (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    built = _build_v3_meta_for_test(pdir, manifest, artifacts)
    prev_v2: dict[str, object] = {
        "version": 2,
        "repository": "solen-app/plugins",
        "generated_at": BASE_TS,
        "plugins": [
            {
                "id": "esc",
                "default_channel": "stable",
                "channels": {
                    "stable": [
                        {
                            "version": "0.2.0",
                            "protocol": 3,
                            "permissions": [],
                            "claims": [],
                            "provides": {"claims": {"version": 1, "hosts": ["old.example.test"]}},
                        }
                    ]
                },
            }
        ],
    }
    summary = format_verify_summary([built], {}, None, prev_v2)
    assert "new.example.test" in summary
    assert "新增认领域名" in summary


def test_instances_presets_schema_and_password_guard() -> None:
    base_fields: list[dict[str, object]] = [
        {
            "type": "enum",
            "key": "kind",
            "label": "类型",
            "options": [
                {"value": "auto", "label": "自动"},
                {"value": "knaben", "label": "Knaben"},
            ],
        },
        {"type": "text", "key": "api", "label": "接口地址", "required": True},
        {"type": "toggle", "key": "fast", "label": "高速"},
        {"type": "password", "key": "api_key", "label": "密钥"},
    ]

    def make_manifest(
        presets: object,
        *,
        contract: str = "torrent",
        min_ver: str = "0.9.0",
    ) -> dict[str, object]:
        ops = (
            ["torrent.search", "torrent.validate_instance"]
            if contract == "torrent"
            else ["video.categories", "video.search", "video.detail", "video.resolve", "video.validate_instance"]
        )
        spec: dict[str, object] = {
            "version": 1,
            "search": True,
            "instances": {"import": "lines", "fields": base_fields, "presets": presets},
        }
        return {
            "protocol": 3,
            "id": "preset-demo",
            "min_solen_version": min_ver,
            "name": "Preset Demo",
            "version": "0.2.0",
            "entry": "main.py",
            "ops": ops,
            "runtimes": ["python"],
            "provides": {contract: spec},
        }

    valid_presets: list[dict[str, object]] = [
        {
            "id": "knaben",
            "name": "Knaben 综合聚合",
            "name_i18n": {"zh-Hans": "Knaben 综合聚合", "zh-Hant": "Knaben 綜合聚合", "en": "Knaben"},
            "enabled": True,
            "fields": {"kind": "knaben", "api": "https://api.knaben.org/v1", "fast": True},
        }
    ]
    assert validate_manifest_compat(make_manifest(valid_presets)) == (3, "0.9.0", None, False)
    assert validate_manifest_compat(make_manifest(valid_presets, contract="video")) == (3, "0.9.0", None, False)

    # video.instances.presets 同样要求 min_solen_version >= 0.9.0
    with pytest.raises(RegistryError, match=r"0\.9\.0"):
        validate_manifest_compat(make_manifest(valid_presets, contract="video", min_ver="0.8.2"))

    # 未知 preset 顶层字段
    with pytest.raises(RegistryError, match="未知字段"):
        validate_manifest_compat(make_manifest([{**valid_presets[0], "adult": True}]))

    # 非法或重复 preset id
    with pytest.raises(RegistryError, match=r"presets\[\]\.id 不合法"):
        validate_manifest_compat(make_manifest([{**valid_presets[0], "id": "Bad ID!"}]))
    with pytest.raises(RegistryError, match="id 重复"):
        validate_manifest_compat(make_manifest([valid_presets[0], valid_presets[0]]))

    # name 为空、超长 128 UTF-8 字节或含控制字符/换行
    for bad_name in ("   ", "超长预置名称" * 20, "换行\n注入"):
        with pytest.raises(RegistryError, match=r"presets\[knaben\]\.name"):
            validate_manifest_compat(make_manifest([{**valid_presets[0], "name": bad_name}]))

    # enabled 非布尔值
    with pytest.raises(RegistryError, match=r"enabled 须为布尔值"):
        validate_manifest_compat(make_manifest([{**valid_presets[0], "enabled": 1}]))

    # fields 引用未声明键、值类型不匹配、enum 值不在 options 中
    with pytest.raises(RegistryError, match="未在"):
        validate_manifest_compat(make_manifest([{**valid_presets[0], "fields": {"undeclared": "x"}}]))
    with pytest.raises(RegistryError, match="须为布尔值"):
        validate_manifest_compat(make_manifest([{**valid_presets[0], "fields": {"fast": "yes"}}]))
    with pytest.raises(RegistryError, match="须为不含控制字符的字符串"):
        validate_manifest_compat(make_manifest([{**valid_presets[0], "fields": {"api": 123}}]))
    with pytest.raises(RegistryError, match="不在 enum options 候选中"):
        validate_manifest_compat(make_manifest([{**valid_presets[0], "fields": {"kind": "unknown_drv"}}]))

    # 严禁为 type == "password" 字段提供非空预置值（防硬编码密钥）
    with pytest.raises(RegistryError, match="严禁为 password 类型字段提供非空预置值"):
        validate_manifest_compat(
            make_manifest([{**valid_presets[0], "fields": {"api": "https://a.example", "api_key": "hardcoded-sec"}}])
        )


def _write_mock_plugin_check_script(script_path: Path, call_log: Path, mode: str) -> None:
    code = (
        f"#!{sys.executable}\n"
        "import json, pathlib, sys\n"
        "target = pathlib.Path(sys.argv[1])\n"
        f"log = pathlib.Path({str(call_log)!r})\n"
        "manifest_text = (target / 'plugin.json').read_text(encoding='utf-8')\n"
        "doc = json.loads(manifest_text)\n"
        "provides = doc.get('provides') or {}\n"
        "has_presets = any(\n"
        "    'presets' in ((provides.get(c) or {}).get('instances') or {})\n"
        "    for c in ('video', 'torrent')\n"
        ")\n"
        "prev = log.read_text(encoding='utf-8').splitlines() if log.exists() else []\n"
        "log.write_text('\\n'.join([*prev, f'has_presets={has_presets}']) + '\\n', encoding='utf-8')\n"
        f"mode = {mode!r}\n"
        "if mode == 'runtime_spoof':\n"
        "    sys.stderr.write(\n"
        "        'hello 握手或自检失败：plugin.json 解析失败：unknown field `presets`\\n'\n"
        "    )\n"
        "    raise SystemExit(1)\n"
        "if has_presets:\n"
        "    sys.stderr.write(\n"
        "        f\"{target / 'plugin.json'} 解析失败：unknown field `presets`, expected `import` or `fields`\\n\"\n"
        "    )\n"
        "    raise SystemExit(1)\n"
        "isolated_flag = mode != 'unisolated'\n"
        "sys.stdout.write(json.dumps({\n"
        "    'plugin_id': doc['id'],\n"
        "    'version': doc['version'],\n"
        "    'legacy_compatible': False,\n"
        "    'isolated': isolated_flag,\n"
        "    'isolation': 'Seatbelt' if isolated_flag else '无沙盒',\n"
        "    'total_rules': 1,\n"
        "    'ask_rules': 0,\n"
        "    'tested_urls': 2,\n"
        "}) + '\\n')\n"
    )
    script_path.write_text(code, encoding="utf-8")
    script_path.chmod(0o755)


def test_presets_plugin_check_preserves_os_sandbox_and_blocks_runtime_spoofing(tmp_path: Path) -> None:
    pdir = tmp_path / "plugins" / "vid-presets"
    pdir.mkdir(parents=True)
    manifest: dict[str, object] = {
        "protocol": 3,
        "id": "vid-presets",
        "min_solen_version": "0.9.0",
        "name": "Video Presets",
        "version": "0.2.0",
        "entry": "main.py",
        "ops": [
            "claims.resolve_url",
            "video.categories",
            "video.search",
            "video.detail",
            "video.resolve",
            "video.validate_instance",
        ],
        "runtimes": ["python"],
        "provides": {
            "claims": {"version": 1, "hosts": ["vid.example.test"]},
            "video": {
                "version": 1,
                "search": True,
                "instances": {
                    "import": "lines",
                    "fields": [{"type": "text", "key": "api", "label": "API"}],
                    "presets": [{"id": "demo", "name": "Demo", "fields": {"api": "https://vid.example.test/api"}}],
                },
            },
        },
    }
    (pdir / "plugin.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (pdir / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (pdir / "README.md").write_text("# Video Presets\n", encoding="utf-8")

    fake_sdk = tmp_path / "solen_plugin.py"
    fake_sdk.write_text("import sys\nif 'verify-lock' in sys.argv:\n    raise SystemExit(0)\n", encoding="utf-8")
    fake_check = tmp_path / "mock-plugin-check"
    call_log = tmp_path / "calls.log"
    runtime = RuntimeEnv(
        python=Path(sys.executable),
        quickjs=None,
        sdk_file=fake_sdk,
        plugin_check=fake_check,
    )

    # 1. 旧版 plugin-check 静态清单解析不识别 presets：仅在隔离副本剥离 presets 后重跑真实 plugin-check，
    #    保留 claims 规则核对、强制 isolated=True，且最终 .zip 内的 plugin.json 完整保留 presets
    _write_mock_plugin_check_script(fake_check, call_log, "ok")
    built = verify_and_pack_channel(pdir, "stable", prerelease=False, runtime=runtime, out_dir=tmp_path / "out")
    assert built.isolated is True
    expected_strip_and_retry_calls = 4
    calls = call_log.read_text(encoding="utf-8").splitlines()
    assert len(calls) == expected_strip_and_retry_calls
    assert calls == ["has_presets=True", "has_presets=False", "has_presets=True", "has_presets=False"]
    with zipfile.ZipFile(built.zip_path, "r") as zf:
        packed_manifest = json.loads(zf.read("plugin.json").decode("utf-8"))
    assert "presets" in packed_manifest["provides"]["video"]["instances"]

    # 2. 恶意插件在运行期（hello 握手阶段）向 stderr 伪造 "unknown field `presets`"：绝不触发剥离重试
    call_log.unlink()
    _write_mock_plugin_check_script(fake_check, call_log, "runtime_spoof")
    with pytest.raises(RegistryError, match="hello 握手或自检失败"):
        verify_and_pack_channel(pdir, "stable", prerelease=False, runtime=runtime, out_dir=tmp_path / "out2")
    assert call_log.read_text(encoding="utf-8").splitlines() == ["has_presets=True"]

    # 3. 剥离重试后若 plugin-check 报告 isolated=False，在 darwin/linux 上仍被系统沙盒断言硬拒绝
    if sys.platform in ("darwin", "linux"):
        call_log.unlink()
        _write_mock_plugin_check_script(fake_check, call_log, "unisolated")
        with pytest.raises(RegistryError, match="须在系统沙盒下运行"):
            verify_and_pack_channel(pdir, "stable", prerelease=False, runtime=runtime, out_dir=tmp_path / "out3")

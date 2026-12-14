"""插件仓库打包确定性、源码树安全约束、PR 变更校验与索引生成单元测试。"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import shutil
import subprocess
import zipfile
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
    as_dict,
    as_list,
    build_deterministic_zip_bytes,
    compute_wheels_summary,
    diff_zip_packages,
    locked_follow_version,
    validate_manifest_compat,
    validate_plugin_source_tree,
)

if TYPE_CHECKING:
    from pathlib import Path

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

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

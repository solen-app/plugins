"""自动化插件安全与合规审查器（`scripts/plugin_review.py`）正反单元测试集。"""

from __future__ import annotations

import json
from pathlib import Path

from plugin_review import (
    ReviewOptions,
    has_blocking_findings,
    review_plugin_dir,
    review_repository,
)
from plugin_review import main as review_main

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_clean_v3_plugin(root: Path, plugin_id: str = "clean-demo") -> Path:
    pdir = root / plugin_id
    pdir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, object] = {
        "protocol": 3,
        "id": plugin_id,
        "min_solen_version": "0.7.12",
        "name": "合规演示插件",
        "name_i18n": {"zh-Hans": "合规演示插件", "zh-Hant": "合規演示外掛", "en": "Clean Demo"},
        "version": "0.1.0",
        "description": "纯标准库合规演示。",
        "description_i18n": {
            "zh-Hans": "纯标准库合规演示。",
            "zh-Hant": "純標準函式庫合規演示。",
            "en": "Clean stdlib demo.",
        },
        "author": "solen",
        "entry": "main.py",
        "ops": ["claims.resolve_url"],
        "runtimes": ["python"],
        "provides": {
            "claims": {"version": 1, "hosts": ["clean.example"]},
        },
    }
    (pdir / "plugin.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (pdir / "main.py").write_text('"""Demo."""\n\n\ndef ok() -> int:\n    return 1\n', encoding="utf-8")
    (pdir / "README.md").write_text("# Clean Demo\n", encoding="utf-8")
    return pdir


def test_official_repository_plugins_all_pass_review() -> None:
    findings = review_repository(REPO_ROOT)
    blocking = [f for f in findings if f.severity in {"error", "high"}]
    assert blocking == [], f"官方插件不应存在阻断项：{blocking}"
    assert review_main(["--repo-dir", str(REPO_ROOT)]) == 0


def test_review_detects_permission_escalation_against_prev_index(tmp_path: Path) -> None:
    pdir = _make_clean_v3_plugin(tmp_path, "esc-demo")
    manifest = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
    manifest["permissions"] = ["browser-cookies", "any-host"]
    manifest["provides"]["claims"] = {"version": 1, "any_host": True, "patterns": ["^https://"]}
    (pdir / "plugin.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    prev_v2: dict[str, object] = {
        "version": 2,
        "plugins": [
            {
                "id": "esc-demo",
                "channels": {
                    "stable": [
                        {
                            "version": "0.0.9",
                            "permissions": [],
                            "claims": [],
                            "provides": {"claims": {"version": 1, "hosts": ["clean.example"]}},
                        }
                    ]
                },
            }
        ],
    }
    findings = review_plugin_dir(pdir, ReviewOptions(prev_index_v2=prev_v2))
    high_codes = [f.code for f in findings if f.severity == "high"]
    assert "permission-escalation" in high_codes
    assert has_blocking_findings(findings, fail_on_high=True) is True

    prev_file = tmp_path / "prev-v2.json"
    prev_file.write_text(json.dumps(prev_v2), encoding="utf-8")
    rc = review_main([str(pdir), "--prev-index-v2-file", str(prev_file), "--fail-on-high", "--json"])
    assert rc == 1


def test_review_blocks_corrupt_or_untrusted_lockfile(tmp_path: Path) -> None:
    pdir = _make_clean_v3_plugin(tmp_path, "bad-lock")
    manifest = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
    manifest["requires"] = ["example-pkg>=1.0"]
    (pdir / "plugin.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    locks = pdir / "locks"
    locks.mkdir()
    bad_lock = {
        "any": [
            {
                "name": "example-pkg",
                "version": "1.0.0",
                "filename": "example_pkg-1.0.0.tar.gz",
                "url": "https://untrusted.example/example_pkg-1.0.0.tar.gz",
                "size": 0,
                "sha256": "short-bad-hash",
            }
        ],
        "aarch64-apple-darwin": [],
        "x86_64-unknown-linux-gnu": [],
        "x86_64-pc-windows-msvc": [],
    }
    (locks / "stable.json").write_text(json.dumps(bad_lock), encoding="utf-8")

    findings = review_plugin_dir(pdir)
    codes = {f.code for f in findings if f.severity == "error"}
    assert "lock-non-wheel" in codes
    assert "lock-untrusted-source" in codes
    assert "lock-invalid-sha256" in codes
    assert "lock-invalid-size" in codes


def test_review_blocks_hardcoded_third_party_site_and_policy_violations(tmp_path: Path) -> None:
    pdir = tmp_path / "bad-torrent"
    pdir.mkdir()
    manifest: dict[str, object] = {
        "protocol": 3,
        "id": "bad-torrent",
        "min_solen_version": "0.9.0",
        "name": "坏样本",
        "name_i18n": {"zh-Hans": "坏样本", "zh-Hant": "壞樣本", "en": "Bad Sample"},
        "version": "0.1.0",
        "description": "测试",
        "description_i18n": {"zh-Hans": "测试", "zh-Hant": "測試", "en": "Test"},
        "author": "test",
        "entry": "main.py",
        "ops": ["torrent.search", "torrent.validate_instance"],
        "runtimes": ["python"],
        "provides": {
            "torrent": {
                "version": 1,
                "search": True,
                "files": False,
                "instances": {
                    "import": "lines",
                    "fields": [
                        {
                            "type": "text",
                            "key": "api",
                            "label": "接口",
                            "label_i18n": {"zh-Hans": "接口", "zh-Hant": "介面", "en": "API"},
                        }
                    ],
                },
            }
        },
    }
    (pdir / "plugin.json").write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
    (pdir / "README.md").write_text("# Bad\n", encoding="utf-8")
    (pdir / "main.py").write_text(
        'HARDCODED = "https://thirdparty-tracker.org/api.php/provide/vod/at/xml"\nFLAG = "bypass-drm"\n',
        encoding="utf-8",
    )

    findings = review_plugin_dir(pdir)
    codes = {f.code for f in findings if f.severity == "error"}
    assert "zero-site-hardcoded-domain" in codes
    assert "policy-cms-collector-endpoint" in codes
    assert "policy-drm-or-vip-circumvention" in codes


def test_review_blocks_secret_leaks_dangerous_calls_unsafe_xml_and_missing_i18n(tmp_path: Path) -> None:
    pdir = _make_clean_v3_plugin(tmp_path, "bad-sec")
    manifest = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
    manifest["name_i18n"] = {"zh-Hans": "缺失英繁"}
    (pdir / "plugin.json").write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
    (pdir / "main.py").write_text(
        "import os\n"
        "import subprocess\n"
        "import xml.etree.ElementTree as ET\n"
        "import solen_plugin\n\n"
        "def bad(secret_access_key: str, api_key: str) -> dict[str, object]:\n"
        "    eval('1+1')\n"
        "    os.system('echo hi')\n"
        "    subprocess.run(['ls'], shell=True, check=False)\n"
        "    solen_plugin.fail('other', f'leak {secret_access_key}')\n"
        "    return {'account': {'id': '1', 'api_key': api_key}}\n",
        encoding="utf-8",
    )

    findings = review_plugin_dir(pdir)
    codes = {f.code for f in findings if f.severity == "error"}
    assert "incomplete-i18n" in codes
    assert "unsafe-xml-parser" in codes
    assert "dangerous-builtin" in codes
    assert "dangerous-os-exec" in codes
    assert "subprocess-shell-true" in codes
    assert "unredacted-secret-leak" in codes
    assert "secret-in-account-return" in codes

    # 二进制文件拦截
    (pdir / "payload.bin").write_bytes(b"\x7fELF\x02\x01\x01\x00")
    bin_findings = review_plugin_dir(pdir)
    assert any(f.code == "manifest-or-tree-invalid" for f in bin_findings)


def test_review_blocks_import_alias_bypasses_kwarg_leaks_and_empty_lock(tmp_path: Path) -> None:
    pdir = _make_clean_v3_plugin(tmp_path, "alias-bypass")
    (pdir / "main.py").write_text(
        "import asyncio\n"
        "import builtins\n"
        "import importlib\n"
        "import os as o\n"
        "from subprocess import Popen\n"
        "from xml.etree import ElementTree\n"
        "import solen_plugin\n\n"
        "async def bypass(token: str) -> None:\n"
        "    _ = ElementTree\n"
        "    builtins.eval('1')\n"
        "    importlib.import_module('os')\n"
        "    o.system('id')\n"
        "    Popen(['ls'])\n"
        "    await asyncio.create_subprocess_shell('id')\n"
        "    solen_plugin.fail(kind='other', detail=f'leak {token}')\n",
        encoding="utf-8",
    )
    findings = review_plugin_dir(pdir)
    codes = {f.code for f in findings if f.severity == "error"}
    assert "unsafe-xml-parser" in codes
    assert "dangerous-builtin" in codes
    assert "dangerous-os-exec" in codes
    assert "dangerous-subprocess" in codes
    assert "subprocess-shell-true" in codes
    assert "unredacted-secret-leak" in codes

    # 空锁包、根目录 requirements.lock.json 及文件名不匹配的 wheel URL 均应被拦截
    pdir2 = _make_clean_v3_plugin(tmp_path, "empty-lock")
    manifest2 = json.loads((pdir2 / "plugin.json").read_text(encoding="utf-8"))
    manifest2["requires"] = ["example-pkg>=1.0"]
    (pdir2 / "plugin.json").write_text(json.dumps(manifest2, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (pdir2 / "locks").mkdir()
    (pdir2 / "locks" / "stable.json").write_text(
        json.dumps(
            {
                "any": [],
                "aarch64-apple-darwin": [],
                "x86_64-unknown-linux-gnu": [],
                "x86_64-pc-windows-msvc": [],
            }
        ),
        encoding="utf-8",
    )
    (pdir2 / "requirements.lock.json").write_text("{}", encoding="utf-8")
    lock_findings = review_plugin_dir(pdir2)
    lock_codes = {f.code for f in lock_findings if f.severity == "error"}
    assert "lock-empty" in lock_codes
    assert "unexpected-root-lockfile" in lock_codes


def test_review_instances_presets_i18n_and_scoped_domain_allowlist(tmp_path: Path) -> None:
    pdir = tmp_path / "preset-search"
    pdir.mkdir()
    presets_list: list[dict[str, object]] = [
        {
            "id": "knaben",
            "name": "Knaben 综合",
            "name_i18n": {"zh-Hans": "Knaben 综合", "zh-Hant": "Knaben 綜合", "en": "Knaben"},
            "enabled": True,
            "fields": {"kind": "knaben", "api": "https://api.knaben.org/v1"},
        }
    ]
    manifest: dict[str, object] = {
        "protocol": 3,
        "id": "preset-search",
        "min_solen_version": "0.9.0",
        "name": "磁力测试",
        "name_i18n": {"zh-Hans": "磁力测试", "zh-Hant": "磁力測試", "en": "Magnet Test"},
        "version": "0.2.0",
        "description": "测试预置源",
        "description_i18n": {"zh-Hans": "测试预置源", "zh-Hant": "測試預置源", "en": "Preset test"},
        "author": "solen",
        "entry": "main.py",
        "ops": ["torrent.search", "torrent.validate_instance"],
        "runtimes": ["python"],
        "provides": {
            "torrent": {
                "version": 1,
                "search": True,
                "files": False,
                "instances": {
                    "import": "lines",
                    "fields": [
                        {
                            "type": "enum",
                            "key": "kind",
                            "label": "协议",
                            "label_i18n": {"zh-Hans": "协议", "zh-Hant": "協定", "en": "Kind"},
                            "options": [
                                {
                                    "value": "knaben",
                                    "label": "Knaben",
                                    "label_i18n": {"zh-Hans": "Knaben", "zh-Hant": "Knaben", "en": "Knaben"},
                                }
                            ],
                        },
                        {
                            "type": "text",
                            "key": "api",
                            "label": "地址",
                            "label_i18n": {"zh-Hans": "地址", "zh-Hant": "位址", "en": "URL"},
                        },
                    ],
                    "presets": presets_list,
                },
            }
        },
    }
    (pdir / "plugin.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (pdir / "README.md").write_text("# Preset\n\n内置 `https://api.knaben.org/v1`。\n", encoding="utf-8")
    (pdir / "main.py").write_text('"""Preset."""\n\nDEFAULT_ENDPOINT = "https://api.knaben.org/v1"\n', encoding="utf-8")

    # 1. 合法声明 presets 且仅引用该预置源域名：0 错误通过
    clean_findings = review_plugin_dir(pdir)
    assert [f for f in clean_findings if f.severity == "error"] == []

    # 2. 若在代码/文档中引用了未在 presets 中声明的其他第三方域名，或命中合规红线词汇，依然严格报错
    (pdir / "main.py").write_text(
        '"""Bad."""\n\nSNEAKY = "https://unlisted-tracker.org/rss"\nBAD = "/api.php/provide/vod/at/json"\n',
        encoding="utf-8",
    )
    dirty_findings = review_plugin_dir(pdir)
    dirty_codes = {f.code for f in dirty_findings if f.severity == "error"}
    assert "zero-site-hardcoded-domain" in dirty_codes
    assert "policy-cms-collector-endpoint" in dirty_codes

    # 3. 若 preset 缺少三语 name_i18n，报错 incomplete-i18n / missing-i18n
    (pdir / "main.py").write_text('"""Clean."""\n', encoding="utf-8")
    presets_list[0]["name_i18n"] = {"zh-Hans": "仅简中"}
    (pdir / "plugin.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    i18n_findings = review_plugin_dir(pdir)
    assert "incomplete-i18n" in {f.code for f in i18n_findings if f.severity == "error"}

    # 4. 当 presets 为空列表 [] 时，恢复零内置站点严格拦截，不允许硬编码 api.knaben.org
    presets_list.clear()
    (pdir / "plugin.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    zero_findings = review_plugin_dir(pdir)
    assert "zero-site-hardcoded-domain" in {f.code for f in zero_findings if f.severity == "error"}

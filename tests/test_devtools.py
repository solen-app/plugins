"""场景 H 端到端自动化验收：脚手架初始化、ui.version=2 校验与预览、脱敏日志、热重载与打包升级回退。"""

from __future__ import annotations

import json
import zipfile
from typing import TYPE_CHECKING

import pytest

from plugin_dev import (
    DevToolsError,
    HotReloadSupervisor,
    IsolatedPluginProcess,
    ScaffoldOptions,
    install_or_upgrade_local,
    pack_plugin_local,
    preview_plugin_ui,
    resolve_sdk_dir,
    rollback_local_install,
    scaffold_plugin,
)
from plugin_dev import main as devtools_main
from plugin_ui_preview import (
    UiValidationError,
    redact_log_text,
    redact_payload,
    render_view_html,
    render_view_terminal,
    validate_ui_view,
)
from registry_pack import as_dict, as_list, validate_manifest_compat, validate_plugin_source_tree

if TYPE_CHECKING:
    from pathlib import Path


def _sdk_dir() -> Path:
    return resolve_sdk_dir()


def _verify_pack_upgrade_rollback(pdir: Path, tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    install_root = tmp_path / "installed"
    zip_v1, sha_v1 = pack_plugin_local(pdir, dist_dir)
    rec_v1 = install_or_upgrade_local(zip_v1, install_root)
    assert rec_v1.version == "0.1.0"
    assert rec_v1.sha256 == sha_v1
    assert rec_v1.previous_version is None

    m_v2 = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
    m_v2["version"] = "0.2.0"
    (pdir / "plugin.json").write_text(json.dumps(m_v2, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    zip_v2, sha_v2 = pack_plugin_local(pdir, dist_dir)
    assert sha_v2 != sha_v1
    rec_v2 = install_or_upgrade_local(zip_v2, install_root)
    assert rec_v2.version == "0.2.0"
    assert rec_v2.previous_version == "0.1.0"

    rolled = rollback_local_install(install_root, "acme-media")
    assert rolled.version == "0.1.0"
    assert rolled.sha256 == sha_v1
    restored_manifest = json.loads((rolled.install_dir / "plugin.json").read_text(encoding="utf-8"))
    assert restored_manifest["version"] == "0.1.0"


def test_scenario_h_end_to_end_scaffold_preview_pack_upgrade_rollback(tmp_path: Path) -> None:
    """场景 H：从空目录脚手架初始化 → 本地协议/UI 校验与预览 → 确定性打包 → 升级 → 回退全链路。"""
    workspace = tmp_path / "empty-author-workspace"
    workspace.mkdir()

    # 1. 从空目录一键脚手架初始化（含协议 2、ui.version=2、三语与最小权限）
    pdir = scaffold_plugin(
        ScaffoldOptions(
            plugin_id="acme-media",
            target_dir=workspace,
            name_zh="示例媒体站",
            name_zh_hant="範例媒體站",
            name_en="Acme Media",
            host="acme.example.test",
            with_login=True,
        )
    )
    manifest = validate_plugin_source_tree(pdir)
    expected_proto = 2
    expected_ui_v2 = 2
    assert validate_manifest_compat(manifest) == (expected_proto, "0.7.2", expected_ui_v2, False)

    # 2. 本地隔离目录启动插件、校验 ui.version=2 首屏视图并渲染终端与 HTML 预览
    html_out = tmp_path / "preview.html"
    report, term_preview = preview_plugin_ui(pdir, sdk_dir=_sdk_dir(), locale="en", html_out=html_out)
    assert report.ui_version == expected_ui_v2
    assert report.navigation_count == 1
    assert "Browse catalog" in term_preview
    assert html_out.is_file()
    html_text = html_out.read_text(encoding="utf-8")
    assert "<script" not in html_text
    assert "Browse catalog" in html_text

    # 3. 隔离进程完整交互：browse submit -> entries、resolve -> media、login 脱敏日志验证
    proc = IsolatedPluginProcess(pdir, sdk_dir=_sdk_dir(), generation=1)
    try:
        ack = proc.start()
        assert ack["id"] == "acme-media"
        assert ack["version"] == "0.1.0"

        browse_resp = proc.request(
            {
                "op": "browse",
                "flow": "f1",
                "rev": 1,
                "event": "submit",
                "action": "import_selected",
                "values": {"selected": ["demo-001", "demo-002"]},
            }
        )
        entries = as_list((as_dict(browse_resp.get("ok")) or {}).get("entries"))
        expected_entries = 2
        assert len(entries) == expected_entries

        resolve_resp = proc.request({"op": "resolve", "url": "https://acme.example.test/item/demo-001"})
        media = as_dict((as_dict(resolve_resp.get("ok")) or {}).get("media")) or {}
        assert media["id"] == "demo-001"

        login_resp = proc.request(
            {
                "op": "login",
                "flow": "l1",
                "rev": 1,
                "event": "submit",
                "action": "submit_token",
                "values": {"token": "super-secret-token-987654"},
            }
        )
        account = as_dict((as_dict(login_resp.get("ok")) or {}).get("account")) or {}
        assert account["id"] == "demo-user"
        joined_logs = "\n".join(proc.redacted_logs)
        assert "super-secret-token-987654" not in joined_logs
        assert "[REDACTED]" in joined_logs
    finally:
        proc.stop()

    # 4. 打包 v0.1.0 -> 安装至隔离目录 -> 升级 v0.2.0 -> 回退至 v0.1.0 并核对版本与摘要
    _verify_pack_upgrade_rollback(pdir, tmp_path)


def test_hot_reload_preserves_inflight_downloads_and_recovers_from_syntax_error(tmp_path: Path) -> None:
    pdir = scaffold_plugin(
        ScaffoldOptions(
            plugin_id="reload-demo",
            target_dir=tmp_path,
            name_zh="热重载测试",
            name_zh_hant="熱重載測試",
            name_en="Reload Demo",
            host="reload.example.test",
        )
    )
    sup = HotReloadSupervisor(pdir, sdk_dir=_sdk_dir())
    try:
        gen1 = sup.start()
        assert gen1.hello_ack["version"] == "0.1.0"

        # 登记一条在途下载任务：热重载期间 gen1 必须继续存活直到该下载结束
        inflight_proc = sup.begin_download()
        assert inflight_proc is gen1

        m_data = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
        m_data["version"] = "0.2.0"
        (pdir / "plugin.json").write_text(json.dumps(m_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        reloaded = sup.poll_reload()
        assert reloaded is True
        assert sup.active is not None
        assert sup.active is not gen1
        assert sup.active.hello_ack["version"] == "0.2.0"
        # 旧代仍在 draining 列表中存活，可继续完成在途请求
        assert gen1 in sup.draining
        still_alive_resp = gen1.request({"op": "resolve", "url": "https://reload.example.test/item/keep-alive"})
        assert "ok" in still_alive_resp

        # 在途下载结束后，旧代被优雅回收
        sup.finish_download(inflight_proc)
        assert sup.draining == []

        # 写入损坏的语法：热重载失败时必须保留当前健康代 gen2
        main_py = pdir / "main.py"
        original_code = main_py.read_text(encoding="utf-8")
        main_py.write_text("def broken(:\n", encoding="utf-8")
        assert sup.poll_reload() is False
        assert sup.active is not None
        assert sup.active.hello_ack["version"] == "0.2.0"
        main_py.write_text(original_code, encoding="utf-8")
    finally:
        sup.shutdown_all()


def test_ui_v2_validator_rejects_protocol_violations_and_redacts_secrets() -> None:
    # 1. browse 返回 qr / password 必须硬拒绝
    with pytest.raises(UiValidationError, match="仅 login 操作允许"):
        validate_ui_view(
            {
                "rev": 1,
                "title": "非法二维码",
                "blocks": [{"type": "qr", "payload": "secret", "expires_in": 60, "poll_ms": 2000}],
                "actions": [],
            },
            op="browse",
            ui_version=2,
        )
    with pytest.raises(UiValidationError, match="禁止携带初值"):
        validate_ui_view(
            {
                "rev": 1,
                "title": "非法密码初值",
                "blocks": [
                    {
                        "type": "form",
                        "fields": [{"type": "password", "key": "pwd", "label": "密码", "value": "leaked"}],
                    }
                ],
                "actions": [{"id": "go", "label": "提交", "send": ["pwd"]}],
            },
            op="login",
            ui_version=2,
        )

    # 2. ui.version=1 禁止使用 navigation；第一栏 navigation 禁止声明 more
    nav_view: dict[str, object] = {
        "rev": 1,
        "title": "导航",
        "blocks": [
            {
                "type": "navigation",
                "key": "nav",
                "label": "栏目",
                "action": "pick",
                "items": [{"id": "a", "title": "A"}],
                "value": "a",
            }
        ],
        "actions": [],
    }
    with pytest.raises(UiValidationError, match=r"ui\.version >= 2"):
        validate_ui_view(nav_view, op="browse", ui_version=1)

    nav_with_more = json.loads(json.dumps(nav_view))
    nav_with_more["blocks"][0]["more"] = True
    with pytest.raises(UiValidationError, match="第一栏 navigation 禁止声明 more"):
        validate_ui_view(nav_with_more, op="browse", ui_version=2)

    # 3. 动作 send 引用不存在的键被拒绝
    with pytest.raises(UiValidationError, match="不存在或不可由按钮提交的输入键"):
        validate_ui_view(
            {
                "rev": 1,
                "title": "错误引用",
                "blocks": [{"type": "note", "text": "提示"}],
                "actions": [{"id": "go", "label": "提交", "send": ["missing_key"]}],
            },
            op="browse",
            ui_version=2,
        )

    # 4. 敏感脱敏覆盖文本、JSON、QR 与预览输出
    raw_log = 'Authorization: Bearer ghp_SecretToken1234567890\nCookie: sid=abc; token=xyz\n{"password":"p1"}'
    safe_log = redact_log_text(raw_log)
    assert "ghp_SecretToken1234567890" not in safe_log
    assert "sid=abc" not in safe_log
    assert '"p1"' not in safe_log

    qr_view: dict[str, object] = {
        "rev": 1,
        "title": "扫码",
        "blocks": [{"type": "qr", "payload": "otpauth://secret-qr-token", "expires_in": 60, "poll_ms": 2000}],
        "actions": [],
    }
    validate_ui_view(qr_view, op="login", ui_version=2)
    redacted_obj = redact_payload(qr_view)
    assert "secret-qr-token" not in json.dumps(redacted_obj)
    assert "secret-qr-token" not in render_view_terminal(qr_view)
    assert "secret-qr-token" not in render_view_html(qr_view, plugin_id="demo", op="login")


def test_devtools_cli_smoke(tmp_path: Path) -> None:
    rc_init = devtools_main(["init", "cli-demo", "--dir", str(tmp_path), "--host", "cli.example.test"])
    assert rc_init == 0
    pdir = tmp_path / "cli-demo"
    rc_prev = devtools_main(["preview", str(pdir), "--sdk", str(_sdk_dir())])
    assert rc_prev == 0
    rc_dev = devtools_main(["dev", str(pdir), "--sdk", str(_sdk_dir()), "--once"])
    assert rc_dev == 0
    rc_pack = devtools_main(["pack", str(pdir), "--out-dir", str(tmp_path / "out")])
    assert rc_pack == 0


def test_security_boundaries_path_traversal_login_redaction_and_strict_ui(tmp_path: Path) -> None:
    # 1. 恶意 plugin.json id 路径穿越与非法 rollback 参数必须硬拒绝
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr(
            "plugin.json",
            json.dumps(
                {
                    "protocol": 1,
                    "id": "../../victim",
                    "name": "Evil",
                    "version": "1.0.0",
                    "entry": "main.py",
                    "ops": ["resolve"],
                }
            ),
        )
        zf.writestr("main.py", "print('x')\n")
    with pytest.raises(DevToolsError, match="非法的插件编号"):
        install_or_upgrade_local(evil_zip, tmp_path / "install")
    assert not (tmp_path / "install" / ".staging").exists()

    with pytest.raises(DevToolsError, match="非法的插件编号"):
        rollback_local_install(tmp_path / "install", "../victim")

    # 2. login 任意自定义字段名（如 two_fa / pwd）与非字符串敏感值、转义引号均彻底脱敏
    login_payload = {"op": "login", "event": "submit", "values": {"two_fa": "998877", "pwd": "MySecret123"}}
    safe_login = json.dumps(redact_payload(login_payload))
    assert "998877" not in safe_login
    assert "MySecret123" not in safe_login
    assert "123456" not in json.dumps(redact_payload({"otp": [123456]}))
    assert "cd" not in redact_log_text(r'{"password":"ab\"cd"}')

    # 3. ui.version=2 严格白名单：拒绝 login 返回 navigation、空 blocks、navigation 非开头
    with pytest.raises(UiValidationError, match="仅在 browse 操作"):
        validate_ui_view(
            {
                "rev": 1,
                "title": "非法导航",
                "blocks": [
                    {
                        "type": "navigation",
                        "key": "nav",
                        "label": "栏",
                        "action": "pick",
                        "items": [{"id": "a", "title": "A"}],
                        "value": "a",
                    }
                ],
                "actions": [],
            },
            op="login",
            ui_version=2,
        )
    empty_blocks_view: dict[str, object] = {
        "rev": 1,
        "title": "空块",
        "blocks": [],
        "actions": [{"id": "go", "label": "确定", "send": []}],
    }
    with pytest.raises(UiValidationError, match=r"1\.\.=16"):
        validate_ui_view(empty_blocks_view, op="browse", ui_version=2)
    with pytest.raises(UiValidationError, match="连续位于 blocks 开头"):
        validate_ui_view(
            {
                "rev": 1,
                "title": "顺序错",
                "blocks": [
                    {"type": "note", "text": "先放说明"},
                    {
                        "type": "navigation",
                        "key": "nav",
                        "label": "栏",
                        "action": "pick",
                        "items": [{"id": "a", "title": "A"}],
                        "value": "a",
                    },
                ],
                "actions": [],
            },
            op="browse",
            ui_version=2,
        )

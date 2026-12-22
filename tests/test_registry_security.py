"""双索引 minisign 签名/防篡改、权限增量提示与多版本回退兼容自动化回归测试。"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from registry import PublishOptions, build_and_publish_index, format_verify_summary
from registry import main as registry_main
from registry_minisign import (
    MINISIGN_MAX_SIG_BYTES,
    HostCompatProfile,
    MinisignError,
    MinisignPublicKey,
    diff_plugin_permissions,
    find_minisign_cli,
    generate_test_keypair,
    index_trusted_comment,
    parse_public_key,
    parse_signature,
    select_compatible_release,
    sign_and_verify_index_files,
    sign_bytes_pure,
    verify_file_with_cli,
    verify_minisign_bytes,
    verify_minisign_file,
)
from registry_pack import BuiltChannel, as_dict, as_list, build_deterministic_zip_bytes, compute_wheels_summary

BASE_TS = 1796600000
NEXT_TS = 1796700000


@dataclass(frozen=True)
class _PluginSpec:
    version: str
    permissions: tuple[str, ...] = ()
    claims: tuple[dict[str, object], ...] = ()
    min_solen_version: str | None = None
    protocol: int = 1
    ui_version: int | None = None
    legacy_compatible: bool = field(default=True)


def _make_sample_plugin(repo: Path, plugin_id: str, spec: _PluginSpec) -> Path:
    pdir = repo / "plugins" / plugin_id
    pdir.mkdir(parents=True, exist_ok=True)
    ops: list[str] = ["resolve"]
    claims = list(spec.claims) if spec.claims else [{"hosts": [f"{plugin_id}.test"]}]
    manifest: dict[str, object] = {
        "protocol": spec.protocol,
        "id": plugin_id,
        "name": f"插件 {plugin_id}",
        "version": spec.version,
        "description": "回归测试插件",
        "author": "solen",
        "entry": "main.py",
        "ops": ops,
        "runtimes": ["python"],
        "permissions": list(spec.permissions),
        "claims": claims,
    }
    if spec.min_solen_version is not None:
        manifest["min_solen_version"] = spec.min_solen_version
    if spec.ui_version is not None:
        ops.append("browse")
        manifest["ui"] = {
            "version": spec.ui_version,
            "entries": [{"key": "main", "op": "browse", "label": "浏览"}],
        }
    (pdir / "plugin.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (pdir / "main.py").write_text(f"VERSION = {spec.version!r}\n", encoding="utf-8")
    (pdir / "README.md").write_text(f"# {plugin_id}\n", encoding="utf-8")
    return pdir


def _write_built_meta(pdir: Path, artifacts: Path, spec: _PluginSpec) -> BuiltChannel:
    manifest = as_dict(json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))) or {}
    plugin_id = str(manifest["id"])
    zip_bytes = build_deterministic_zip_bytes(pdir, "stable")
    tag = f"{plugin_id}-stable-{spec.version}"
    asset_name = f"{tag}.zip"
    zip_path = artifacts / asset_name
    zip_path.write_bytes(zip_bytes)
    claims = [c for c in (as_dict(x) for x in as_list(manifest.get("claims"))) if c is not None]
    built = BuiltChannel(
        plugin_id=plugin_id,
        channel="stable",
        prerelease=False,
        manifest_version=spec.version,
        published_version=spec.version,
        package_version=None,
        tag=tag,
        asset_name=asset_name,
        zip_path=zip_path,
        size=len(zip_bytes),
        sha256=hashlib.sha256(zip_bytes).hexdigest(),
        wheels=compute_wheels_summary(None),
        claims=claims,
        isolated=True,
        isolation="隔离 · 只能联网",
        total_rules=len(claims),
        ask_rules=0,
        tested_urls=2,
        protocol=spec.protocol,
        min_solen_version=spec.min_solen_version,
        ui_version=spec.ui_version,
        legacy_compatible=spec.legacy_compatible,
        ops=[str(op) for op in as_list(manifest.get("ops")) if isinstance(op, str)],
        runtimes=["python"],
        permissions=[str(p) for p in as_list(manifest.get("permissions")) if isinstance(p, str)],
        name=str(manifest["name"]),
    )
    (artifacts / f"{plugin_id}-stable.meta.json").write_text(json.dumps(built.to_json_dict()), encoding="utf-8")
    return built


def test_pure_minisign_verify_prehashed_and_legacy() -> None:
    seed, pub = generate_test_keypair()
    payload = b'{"version":2,"repository":"solen-app/plugins","plugins":[]}\n'
    trusted = index_trusted_comment("solen-app/plugins", "index-v2.json")

    # 标准两行 .pub 与单行 Base64 均可解析
    parsed_from_file = parse_public_key(pub.to_file_text())
    parsed_from_b64 = parse_public_key(pub.to_base64())
    assert parsed_from_file == pub
    assert parsed_from_b64 == pub

    # ED (BLAKE2b-512 预哈希) 与 Ed (非预哈希) 均可通过验签
    for prehashed in (True, False):
        sig_bytes = sign_bytes_pure(payload, (seed, pub), trusted_comment=trusted, prehashed=prehashed)
        verified = verify_minisign_bytes(payload, sig_bytes, pub, expected_trusted_comment=trusted)
        assert verified.prehashed is prehashed
        assert verified.trusted_comment == trusted


def test_minisign_tamper_and_forgery_hard_rejected() -> None:
    seed, pub = generate_test_keypair()
    _, other_pub = generate_test_keypair()
    payload = b'{"version":2,"repository":"solen-app/plugins","generated_at":1796600000,"plugins":[]}\n'
    trusted = index_trusted_comment("solen-app/plugins", "index-v2.json")
    sig_bytes = sign_bytes_pure(payload, (seed, pub), trusted_comment=trusted, prehashed=True)

    # 1. 篡改任意单字节（首字节、中间字节、末字节、追加单字节）均被硬拒绝
    for pos in (0, len(payload) // 2, len(payload) - 1):
        mutated = bytearray(payload)
        mutated[pos] ^= 0x01
        with pytest.raises(MinisignError, match="签名校验失败"):
            verify_minisign_bytes(bytes(mutated), sig_bytes, pub, expected_trusted_comment=trusted)

    with pytest.raises(MinisignError, match="签名校验失败"):
        verify_minisign_bytes(payload + b" ", sig_bytes, pub, expected_trusted_comment=trusted)

    # 2. 跨文件替换（用 index-v2.json 签名冒充 index.json）与跨仓重放均被拒绝
    with pytest.raises(MinisignError, match="可信注释不匹配"):
        verify_minisign_bytes(
            payload,
            sig_bytes,
            pub,
            expected_trusted_comment=index_trusted_comment("solen-app/plugins", "index.json"),
        )
    with pytest.raises(MinisignError, match="可信注释不匹配"):
        verify_minisign_bytes(
            payload,
            sig_bytes,
            pub,
            expected_trusted_comment=index_trusted_comment("evil-org/plugins", "index-v2.json"),
        )

    # 3. 错误公钥（key_id 不匹配）被拒绝
    with pytest.raises(MinisignError, match="密钥编号不匹配"):
        verify_minisign_bytes(payload, sig_bytes, other_pub, expected_trusted_comment=trusted)

    # 4. 篡改签名字节或全局签名字节被拒绝
    lines = sig_bytes.decode("utf-8").splitlines()
    raw_sig = bytearray(base64.b64decode(lines[1]))
    raw_sig[-1] ^= 0x80
    forged_sig = "\n".join([lines[0], base64.b64encode(bytes(raw_sig)).decode("ascii"), lines[2], lines[3]]) + "\n"
    with pytest.raises(MinisignError, match="签名校验失败"):
        verify_minisign_bytes(payload, forged_sig.encode("utf-8"), pub, expected_trusted_comment=trusted)

    raw_global = bytearray(base64.b64decode(lines[3]))
    raw_global[0] ^= 0x01
    forged_global = (
        "\n".join([lines[0], lines[1], lines[2], base64.b64encode(bytes(raw_global)).decode("ascii")]) + "\n"
    )
    with pytest.raises(MinisignError, match="全局签名校验失败"):
        verify_minisign_bytes(payload, forged_global.encode("utf-8"), pub, expected_trusted_comment=trusted)

    # 5. 篡改可信注释（即使不传 expected_trusted_comment，全局签名也必失败）
    tampered_comment = "\n".join([lines[0], lines[1], "trusted comment: solen-plugins evil/repo index.json", lines[3]])
    with pytest.raises(MinisignError, match="全局签名校验失败"):
        verify_minisign_bytes(payload, (tampered_comment + "\n").encode("utf-8"), pub)

    # 6. 畸形签名（截断、非法 UTF-8、Unicode 行分隔符、超长）被拒绝
    with pytest.raises(MinisignError, match="须为 4 行"):
        parse_signature(b"untrusted comment: short\n")
    with pytest.raises(MinisignError, match="不是有效的 UTF-8"):
        parse_signature(b"\xff\xfe\xfd\n")
    with pytest.raises(MinisignError, match="须为 4 行"):
        parse_signature(sig_bytes.decode("utf-8").replace("\n", "\u2028").encode("utf-8"))
    with pytest.raises(MinisignError, match="大小上限"):
        parse_signature(b"a" * (MINISIGN_MAX_SIG_BYTES + 1))


def test_minisign_rejects_low_order_keys_and_bad_comment_params() -> None:
    payload = b'{"version":2}\n'
    trusted = index_trusted_comment("solen-app/plugins", "index-v2.json")

    # 低阶点公钥（单位元公钥与全零公钥）和低阶 R 签名必须被硬拒绝
    key_id = b"\x01" * 8
    identity_bytes = b"\x01" + b"\x00" * 31
    zero_bytes = b"\x00" * 32
    for weak_key_bytes in (identity_bytes, zero_bytes):
        weak_b64 = base64.b64encode(b"Ed" + key_id + weak_key_bytes).decode("ascii")
        with pytest.raises(MinisignError, match="非低阶点"):
            parse_public_key(weak_b64)
        weak_pub = MinisignPublicKey(key_id=key_id, public_key=weak_key_bytes)
        forged_low_order_sig = identity_bytes + b"\x00" * 32
        forged_doc = (
            "untrusted comment: forged\n"
            + base64.b64encode(b"ED" + key_id + forged_low_order_sig).decode("ascii")
            + f"\ntrusted comment: {trusted}\n"
            + base64.b64encode(forged_low_order_sig).decode("ascii")
            + "\n"
        ).encode("utf-8")
        with pytest.raises(MinisignError, match="签名校验失败"):
            verify_minisign_bytes(payload, forged_doc, weak_pub, expected_trusted_comment=trusted)

    # 非法仓库名或含换行/空格的索引可信注释参数必须被拒绝
    for bad_repo, bad_name in (
        ("solen-app/plugins\nevil", "index.json"),
        ("solen-app/plugins extra", "index.json"),
        ("solen-app/plugins", "../index.json"),
    ):
        with pytest.raises(MinisignError, match="无效的索引可信注释参数"):
            index_trusted_comment(bad_repo, bad_name)


def test_verify_minisign_file_rejects_non_utf8_and_oversized_pub(tmp_path: Path) -> None:
    idx = tmp_path / "index.json"
    sig = tmp_path / "index.json.minisig"
    pub = tmp_path / "bad.pub"
    idx.write_bytes(b"{}\n")
    sig.write_bytes(b"untrusted comment: x\nAAAA\ntrusted comment: y\nAAAA\n")

    pub.write_bytes(b"\xff\xfe\xfd\n")
    with pytest.raises(MinisignError, match="不是有效的 UTF-8"):
        verify_minisign_file(idx, sig, pub)

    pub.write_bytes(b"a" * 2048)
    with pytest.raises(MinisignError, match="大小上限"):
        verify_minisign_file(idx, sig, pub)


def test_minisign_cli_interop_and_publish_integration(tmp_path: Path) -> None:
    minisign_bin = find_minisign_cli()
    if minisign_bin is None:
        pytest.skip("当前环境未安装 minisign CLI，跳过 CLI 互操作测试")

    # 1. 用真实 minisign -G -W 在临时目录生成测试密钥对
    key_file = tmp_path / "test.key"
    pub_file = tmp_path / "test.pub"
    subprocess.run(
        [str(minisign_bin), "-G", "-W", "-p", str(pub_file), "-s", str(key_file)],
        stdin=subprocess.DEVNULL,
        check=True,
        capture_output=True,
    )

    # 2. 准备插件并执行 publish（不传密钥时安全跳过；传密钥时自动签出 .minisig 并双验）
    repo_dir = tmp_path / "repo"
    spec = _PluginSpec(version="1.0.0")
    pdir = _make_sample_plugin(repo_dir, "alpha", spec)
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    _write_built_meta(pdir, artifacts, spec)

    out_unsigned = tmp_path / "unsigned" / "index.json"
    out_unsigned_v2 = tmp_path / "unsigned" / "index-v2.json"
    build_and_publish_index(
        PublishOptions(
            repo_dir=repo_dir,
            repository="solen-app/plugins",
            commit="1" * 40,
            artifacts_dir=artifacts,
            out_index=out_unsigned,
            out_index_v2=out_unsigned_v2,
            prev_index=None,
            upload=False,
            now_ts=BASE_TS,
        )
    )
    assert out_unsigned.is_file()
    assert out_unsigned_v2.is_file()
    assert not Path(f"{out_unsigned}.minisig").exists()
    assert not Path(f"{out_unsigned_v2}.minisig").exists()

    out_signed = tmp_path / "signed" / "index.json"
    out_signed_v2 = tmp_path / "signed" / "index-v2.json"
    build_and_publish_index(
        PublishOptions(
            repo_dir=repo_dir,
            repository="solen-app/plugins",
            commit="1" * 40,
            artifacts_dir=artifacts,
            out_index=out_signed,
            out_index_v2=out_signed_v2,
            prev_index=None,
            upload=False,
            now_ts=BASE_TS,
            minisign_key_file=key_file,
            minisign_pub_file=pub_file,
        )
    )
    sig_v1 = Path(f"{out_signed}.minisig")
    sig_v2 = Path(f"{out_signed_v2}.minisig")
    assert sig_v1.is_file()
    assert sig_v2.is_file()

    # 3. 纯 Python 验签器与 registry.py verify-index 子命令均通过
    verify_minisign_file(
        out_signed,
        sig_v1,
        pub_file,
        expected_trusted_comment="solen-plugins solen-app/plugins index.json",
    )
    verify_minisign_file(
        out_signed_v2,
        sig_v2,
        pub_file,
        expected_trusted_comment="solen-plugins solen-app/plugins index-v2.json",
    )
    rc = registry_main(
        [
            "verify-index",
            "--pub",
            str(pub_file),
            "--repository",
            "solen-app/plugins",
            str(out_signed),
            str(out_signed_v2),
        ]
    )
    assert rc == 0

    # 4. 反向互操作：纯 Python 签出的 .minisig 也能通过真实 minisign -V 校验
    pure_seed, pure_pub = generate_test_keypair()
    pure_pub_file = tmp_path / "pure.pub"
    pure_pub_file.write_text(pure_pub.to_file_text(), encoding="utf-8")
    pure_sig_file = tmp_path / "pure-index.json.minisig"
    pure_sig_file.write_bytes(
        sign_bytes_pure(
            out_signed.read_bytes(),
            (pure_seed, pure_pub),
            trusted_comment="solen-plugins solen-app/plugins index.json",
            prehashed=True,
        )
    )
    verify_file_with_cli(out_signed, pure_pub_file, sig_path=pure_sig_file, minisign_bin=minisign_bin)

    # 5. 私钥与公钥不匹配时，sign_and_verify_index_files 必须硬失败
    with pytest.raises(MinisignError, match="密钥编号不匹配"):
        sign_and_verify_index_files(
            [out_signed],
            repository="solen-app/plugins",
            secret_key_path=key_file,
            pub_key_path=pure_pub_file,
            minisign_bin=minisign_bin,
        )


def test_permission_delta_detection_and_pr_summary_warning(tmp_path: Path) -> None:
    no_change = diff_plugin_permissions(
        ["any-host"],
        ["any-host"],
        [{"hosts": ["example.test"]}],
        [{"hosts": ["example.test"]}],
    )
    assert not no_change.requires_confirmation

    reduced = diff_plugin_permissions(
        ["browser-cookies", "any-host"],
        ["any-host"],
        [{"hosts": ["a.test", "b.test"]}],
        [{"hosts": ["a.test"]}],
    )
    assert not reduced.requires_confirmation
    assert reduced.removed_permissions == ("browser-cookies",)

    escalated = diff_plugin_permissions(
        [],
        ["browser-cookies"],
        [{"hosts": ["a.test"]}],
        [{"hosts": ["a.test", "b.test"]}, {"any_host": True, "pattern": "^https://"}],
    )
    assert escalated.requires_confirmation
    assert escalated.added_permissions == ("browser-cookies",)
    assert escalated.added_hosts == ("b.test",)
    assert escalated.escalated_any_host is True

    # refuse 规则不计入有效认领范围：移除 refuse 视为放宽，新增 refuse 不误报增权
    unblocked = diff_plugin_permissions(
        [],
        [],
        [{"hosts": ["drm.test"], "refuse": "drm"}],
        [{"hosts": ["drm.test"]}],
    )
    assert unblocked.requires_confirmation
    assert unblocked.added_hosts == ("drm.test",)

    added_refuse = diff_plugin_permissions(
        [],
        [],
        [{"hosts": ["ok.test"]}],
        [{"hosts": ["ok.test"]}, {"hosts": ["drm.test"], "refuse": "drm"}],
    )
    assert not added_refuse.requires_confirmation

    # 验证 format_verify_summary 对权限增量输出醒目告警
    media_spec = _PluginSpec(
        version="1.1.0",
        permissions=("browser-cookies",),
        claims=({"hosts": ["media.test", "extra.test"]},),
    )
    pdir = _make_sample_plugin(tmp_path, "media", media_spec)
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    built = _write_built_meta(pdir, artifacts, media_spec)
    prev_v2: dict[str, object] = {
        "version": 2,
        "repository": "solen-app/plugins",
        "generated_at": BASE_TS,
        "plugins": [
            {
                "id": "media",
                "channels": {
                    "stable": [
                        {
                            "version": "1.0.0",
                            "permissions": [],
                            "claims": [{"hosts": ["media.test"]}],
                        }
                    ]
                },
            }
        ],
    }
    summary = format_verify_summary([built], {}, None, prev_v2)
    assert "> [!WARNING]" in summary
    assert "`browser-cookies`" in summary
    assert "`extra.test`" in summary
    assert "权限增量提示" in summary


def test_multi_version_rollback_and_forward_compat_selection(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    out_v1 = tmp_path / "dist" / "index.json"
    out_v2 = tmp_path / "dist" / "index-v2.json"

    # v1.0.0: 0.6.x 兼容无权限基线
    spec_100 = _PluginSpec(version="1.0.0", legacy_compatible=True)
    pdir = _make_sample_plugin(repo, "connector", spec_100)
    _write_built_meta(pdir, artifacts, spec_100)
    v1_doc = build_and_publish_index(
        PublishOptions(
            repo_dir=repo,
            repository="solen-app/plugins",
            commit="1" * 40,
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

    # v1.1.0: 0.7.0 协议 2 + ui.version=1（无敏感权限）
    spec_110 = _PluginSpec(
        version="1.1.0",
        min_solen_version="0.7.0",
        protocol=2,
        ui_version=1,
        legacy_compatible=False,
    )
    _make_sample_plugin(repo, "connector", spec_110)
    _write_built_meta(pdir, artifacts, spec_110)
    v1_doc = build_and_publish_index(
        PublishOptions(
            repo_dir=repo,
            repository="solen-app/plugins",
            commit="2" * 40,
            artifacts_dir=artifacts,
            out_index=out_v1,
            out_index_v2=out_v2,
            prev_index=v1_doc,
            prev_index_v2=v2_doc,
            upload=False,
            now_ts=NEXT_TS,
        )
    )
    v2_doc = json.loads(out_v2.read_text(encoding="utf-8"))

    # v2.0.0: 0.7.2 协议 2 + ui.version=2 + 新增 browser-cookies 权限
    spec_200 = _PluginSpec(
        version="2.0.0",
        permissions=("browser-cookies",),
        min_solen_version="0.7.2",
        protocol=2,
        ui_version=2,
        legacy_compatible=False,
    )
    _make_sample_plugin(repo, "connector", spec_200)
    _write_built_meta(pdir, artifacts, spec_200)
    v1_doc = build_and_publish_index(
        PublishOptions(
            repo_dir=repo,
            repository="solen-app/plugins",
            commit="3" * 40,
            artifacts_dir=artifacts,
            out_index=out_v1,
            out_index_v2=out_v2,
            prev_index=v1_doc,
            prev_index_v2=v2_doc,
            upload=False,
            now_ts=NEXT_TS + 100,
        )
    )
    v2_doc = json.loads(out_v2.read_text(encoding="utf-8"))

    # 注入面向未来宿主 0.9.0 的未知能力候选与结构化能力字段（不应破坏当前宿主解析与选包）
    v2_doc["future_field"] = "ignored-by-older-hosts"
    v2_doc["plugins"][0]["channels"]["stable"].insert(
        0,
        {
            "version": "2.9.0",
            "protocol": 2,
            "min_solen_version": "0.7.0",
            "ui_version": 2,
            "ops": ["resolve"],
            "runtimes": [{"type": "wasm"}],
            "permissions": [{"kind": "fs-write"}],
            "sha256": "e" * 64,
        },
    )
    v2_doc["plugins"][0]["channels"]["stable"].insert(
        0,
        {
            "version": "3.0.0",
            "protocol": 3,
            "min_solen_version": "0.9.0",
            "ui_version": 3,
            "ops": ["resolve", "offload"],
            "runtimes": ["python"],
            "permissions": [],
            "sha256": "f" * 64,
        },
    )

    # 1. 0.6.5 旧宿主只能看到 index.json 中的 1.0.0，且权限未被污染
    v1_plugin = as_dict(as_list(v1_doc.get("plugins"))[0]) or {}
    v1_stable = as_dict((as_dict(v1_plugin.get("channels")) or {}).get("stable")) or {}
    assert v1_stable["version"] == "1.0.0"
    assert v1_plugin["permissions"] == []

    # 2. 0.7.0 宿主（仅支持 ui_version=1）选出 1.1.0；0.7.5 宿主选出 2.0.0（宽容跳过 3.0.0）
    sel_070 = select_compatible_release(
        v2_doc,
        "connector",
        "stable",
        HostCompatProfile(solen_version="0.7.0", supported_ui_versions=frozenset({1})),
    )
    assert sel_070 is not None
    assert sel_070["version"] == "1.1.0"

    sel_075 = select_compatible_release(
        v2_doc,
        "connector",
        "stable",
        HostCompatProfile(solen_version="0.7.5"),
    )
    assert sel_075 is not None
    assert sel_075["version"] == "2.0.0"

    # 3. 升级 1.1.0 -> 2.0.0 存在权限增量；若用户拒绝增权，旧版 1.1.0 仍完整保留在索引中可供回退
    old_perms = [str(p) for p in as_list(sel_070.get("permissions")) if isinstance(p, str)]
    new_perms = [str(p) for p in as_list(sel_075.get("permissions")) if isinstance(p, str)]
    delta = diff_plugin_permissions(old_perms, new_perms)
    assert delta.requires_confirmation
    assert delta.added_permissions == ("browser-cookies",)
    versions_in_v2 = [r["version"] for r in v2_doc["plugins"][0]["channels"]["stable"]]
    assert versions_in_v2 == ["3.0.0", "2.9.0", "2.0.0", "1.1.0", "1.0.0"]

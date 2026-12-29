"""S3 官方只读对象存储连接器离线单测与本地 SigV4 验签服务端集成测试。"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import http.client
import http.server
import json
import os
import queue
import threading
import urllib.parse
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

import pytest

from plugin_loader import load_plugin_module
from plugin_ui_preview import (
    validate_storage_list,
    validate_storage_resolve,
    validate_storage_roots,
    validate_ui_view,
)
from registry_pack import as_dict, as_list, validate_manifest_compat

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    import solen_plugin

s3_mod: Any = load_plugin_module("s3", "main")
s3_sigv4: Any = load_plugin_module("s3", "s3_sigv4")
s3_xml: Any = load_plugin_module("s3", "s3_xml")
s3_http: Any = load_plugin_module("s3", "s3_http")

TEST_AK = "AKIAIOSFODNN7EXAMPLE"
TEST_SK = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
SHUTDOWN_REQ_ID = 9999
EXPECTED_PROTOCOL_V3 = 3
EXPECTED_UI_V2 = 2
EXPECTED_ROOT_ENTRIES = 2
EXPECTED_FIRST_PAGE_LEN = 1
EXPECTED_LONG_CURSOR_MAX = 256
DATE_STAMP_LEN = 8
HTTP_OK_STATUS = 200


def _obj(value: object) -> dict[str, object]:
    return as_dict(value) or {}


def _items(value: object) -> list[dict[str, object]]:
    return [_obj(item) for item in as_list(value)]


class _PipeSession:
    def __init__(self, app: solen_plugin.Plugin) -> None:
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        self._req_r = os.fdopen(in_r, "r", encoding="utf-8", buffering=1)
        self._req_w = os.fdopen(in_w, "w", encoding="utf-8", buffering=1)
        self._rep_r = os.fdopen(out_r, "r", encoding="utf-8", buffering=1)
        self._rep_w = os.fdopen(out_w, "w", encoding="utf-8", buffering=1)
        self._messages: queue.Queue[dict[str, object] | None] = queue.Queue()
        self._t_srv = threading.Thread(target=self._serve, args=(app,), daemon=True)
        self._t_rd = threading.Thread(target=self._read, daemon=True)
        self._t_srv.start()
        self._t_rd.start()

    def _serve(self, app: solen_plugin.Plugin) -> None:
        try:
            app.serve_streams(self._req_r, self._rep_w, exit_on_abort=False)
        finally:
            self._rep_w.close()
            self._req_r.close()

    def _read(self) -> None:
        try:
            for line in self._rep_r:
                if line.strip():
                    self._messages.put(_obj(json.loads(line)))
        finally:
            self._messages.put(None)
            self._rep_r.close()

    def call(self, frame: Mapping[str, object]) -> dict[str, object]:
        self._req_w.write(json.dumps(dict(frame), ensure_ascii=True) + "\n")
        self._req_w.flush()
        target_id = frame["id"]
        while True:
            msg = self._messages.get(timeout=10.0)
            assert msg is not None, "S3 插件响应管道意外关闭"
            if msg.get("id") == target_id and ("ok" in msg or "error" in msg):
                return msg

    def close(self) -> None:
        if not self._req_w.closed:
            self._req_w.close()
        self._t_srv.join(timeout=3.0)
        self._t_rd.join(timeout=3.0)


def _run_session(
    requests: list[Mapping[str, object]],
    tmp_path: Path,
    *,
    role: str = "account",
    account_id: str | None = None,
    data_dir: Path | None = None,
) -> list[dict[str, object]]:
    actual_data = data_dir or (tmp_path / "data")
    cache_dir = tmp_path / "cache"
    actual_data.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    hello: dict[str, object] = {
        "id": 0,
        "op": "hello",
        "protocol": 3,
        "ui_versions": [1, 2],
        "contracts": {"storage": [1]},
        "session": {"mode": "multiplex", "scope": "account", "role": role, "account_id": account_id},
        "runtimes": {"python": "python3"},
        "data_dir": str(actual_data),
        "cache_dir": str(cache_dir),
        "settings": {},
        "proxy": "",
        "speed_limit": None,
    }
    app, _ = s3_mod.create_plugin()
    pipe = _PipeSession(app)
    try:
        ack = pipe.call(hello)
        assert ack["id"] == 0, ack
        assert "ok" in ack, ack
        results = [pipe.call(req) for req in requests]
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
        return results
    finally:
        pipe.close()


def _verify_sigv4_query_signature(
    method: str,
    raw_path: str,
    raw_query: str,
    host_header: str,
    region: str,
) -> bool:
    pairs = urllib.parse.parse_qsl(raw_query, keep_blank_values=True)
    sig = ""
    unsigned_pairs: list[tuple[str, str]] = []
    amz_date = ""
    for k, v in pairs:
        if k == "X-Amz-Signature":
            sig = v
        else:
            unsigned_pairs.append((k, v))
            if k == "X-Amz-Date":
                amz_date = v
    if not sig or len(amz_date) < DATE_STAMP_LEN:
        return False
    date_stamp = amz_date[:DATE_STAMP_LEN]
    canon_query = s3_sigv4.canonical_query_string(unsigned_pairs)
    canon_req = f"{method.upper()}\n{raw_path}\n{canon_query}\nhost:{host_header}\n\nhost\nUNSIGNED-PAYLOAD"
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    req_hash = hashlib.sha256(canon_req.encode("utf-8")).hexdigest()
    str_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}"
    signing_key = s3_sigv4.derive_signing_key(TEST_SK, date_stamp, region)
    expected = hmac.new(signing_key, str_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)


def test_manifest_xxe_and_readonly_guards() -> None:
    manifest = _obj(json.loads(Path(s3_mod.MANIFEST_PATH).read_text(encoding="utf-8")))
    assert validate_manifest_compat(manifest) == (EXPECTED_PROTOCOL_V3, "0.7.12", EXPECTED_UI_V2, False)
    assert manifest["id"] == "s3"
    assert manifest["min_solen_version"] == "0.7.12"
    assert _obj(manifest["provides"])["storage"] == {"version": 1, "accounts": True}
    assert "requires" not in manifest

    # XXE 拦截
    for bad_xml in (
        b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ListBucketResult/>',
        b'<?xml version="1.0"?><!ENTITY boom "boom"><ListBucketResult/>',
    ):
        with pytest.raises(s3_xml.solen_plugin.PluginError) as exc_info:
            s3_xml.parse_list_objects_v2(bad_xml, current_prefix="")
        assert exc_info.value.kind == "other"
        assert "DOCTYPE" in exc_info.value.detail

    # 只读边界：拒绝写方法
    transport = s3_http.StdS3Transport()
    for method in ("PUT", "POST", "DELETE"):
        with pytest.raises(s3_http.solen_plugin.PluginError) as exc_write:
            transport.request(s3_http.HttpRequest(url="http://127.0.0.1:9/bucket/a", method=method))
        assert exc_write.value.kind == "unsupported"


def test_sigv4_five_providers_and_special_keys_vectors() -> None:
    fixed_time = dt.datetime(2026, 12, 29, 8, 30, 0, tzinfo=dt.UTC)
    special_key = "中文 目录/clip #1 (4K) [a+b] ~test!.mp4"

    providers = [
        (
            "aws-s3",
            "https://s3.us-east-1.amazonaws.com",
            "us-east-1",
            "media-archive",
            "auto",
            "media-archive.s3.us-east-1.amazonaws.com",
            "/%E4%B8%AD%E6%96%87%20%E7%9B%AE%E5%BD%95/",
        ),
        (
            "cloudflare-r2",
            "https://acct123456.r2.cloudflarestorage.com",
            "auto",
            "r2-bucket",
            "auto",
            "acct123456.r2.cloudflarestorage.com",
            "/r2-bucket/%E4%B8%AD%E6%96%87%20%E7%9B%AE%E5%BD%95/",
        ),
        (
            "aliyun-oss",
            "https://oss-cn-hangzhou.aliyuncs.com",
            "oss-cn-hangzhou",
            "oss-media",
            "auto",
            "oss-media.oss-cn-hangzhou.aliyuncs.com",
            "/%E4%B8%AD%E6%96%87%20%E7%9B%AE%E5%BD%95/",
        ),
        (
            "tencent-cos",
            "https://cos.ap-guangzhou.myqcloud.com",
            "ap-guangzhou",
            "cos-media-1250000000",
            "auto",
            "cos-media-1250000000.cos.ap-guangzhou.myqcloud.com",
            "/%E4%B8%AD%E6%96%87%20%E7%9B%AE%E5%BD%95/",
        ),
        (
            "minio-path-style",
            "http://127.0.0.1:9000",
            "us-east-1",
            "local-bucket",
            "auto",
            "127.0.0.1:9000",
            "/local-bucket/%E4%B8%AD%E6%96%87%20%E7%9B%AE%E5%BD%95/",
        ),
    ]

    for _name, endpoint, region, bucket, style, exp_host, exp_prefix in providers:
        cfg = s3_sigv4.S3EndpointConfig(
            endpoint_url=endpoint,
            region=region,
            bucket=bucket,
            access_key_id=TEST_AK,
            secret_access_key=TEST_SK,
            address_style=style,
        )
        list_url_raw, headers = s3_sigv4.sign_headers(
            cfg,
            object_key="",
            query_params=[("prefix", "中文 目录/"), ("list-type", "2"), ("delimiter", "/")],
            now=fixed_time,
        )
        list_url = str(list_url_raw)
        assert headers["Host"] == exp_host
        assert headers["x-amz-content-sha256"] == "UNSIGNED-PAYLOAD"
        assert headers["x-amz-date"] == "20261229T083000Z"
        assert f"Credential={TEST_AK}/20261229/{region}/s3/aws4_request" in headers["Authorization"]
        assert TEST_SK not in headers["Authorization"]
        # Canonical Query String 必须按字母序：delimiter -> list-type -> prefix
        query_part = urllib.parse.urlsplit(list_url).query
        assert query_part.startswith("delimiter=%2F&list-type=2&prefix=%E4%B8%AD%E6%96%87%20%E7%9B%AE%E5%BD%95%2F")

        presigned = str(s3_sigv4.presign_get_url(cfg, object_key=special_key, expires=3600, now=fixed_time))
        assert TEST_SK not in presigned
        parsed = urllib.parse.urlsplit(presigned)
        assert parsed.netloc == exp_host
        assert parsed.path.startswith(exp_prefix)
        assert "%231%20%284K%29%20%5Ba%2Bb%5D%20~test%21.mp4" in parsed.path
        assert _verify_sigv4_query_signature("GET", parsed.path, parsed.query, exp_host, region)


def test_sigv4_official_aws_presigned_reference_vector() -> None:
    """对照 AWS 官方 S3 SigV4 Query Presigned GET 标准测试向量核对精确签名值。"""
    cfg = s3_sigv4.S3EndpointConfig(
        endpoint_url="https://s3.amazonaws.com",
        region="us-east-1",
        bucket="examplebucket",
        access_key_id=TEST_AK,
        secret_access_key=TEST_SK,
        address_style="virtual-hosted",
    )
    ref_time = dt.datetime(2013, 5, 24, 0, 0, 0, tzinfo=dt.UTC)
    url = str(s3_sigv4.presign_get_url(cfg, object_key="test.txt", expires=86400, now=ref_time))
    expected_sig = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
    assert f"X-Amz-Signature={expected_sig}" in url


class _FakeS3Handler(http.server.BaseHTTPRequestHandler):
    bucket: str = "demo-bucket"
    region: str = "us-east-1"
    file_bytes: bytes = b""
    long_token: str = ""

    def _verify_header_auth(self) -> bool:
        auth = self.headers.get("Authorization") or ""
        amz_date = self.headers.get("x-amz-date") or ""
        if not auth.startswith("AWS4-HMAC-SHA256 ") or len(amz_date) < DATE_STAMP_LEN:
            return False
        parsed = urllib.parse.urlsplit(self.path)
        expected_cfg = s3_sigv4.S3EndpointConfig(
            endpoint_url=f"http://{self.headers.get('Host')}",
            region=self.region,
            bucket=self.bucket,
            access_key_id=TEST_AK,
            secret_access_key=TEST_SK,
            address_style="path-style",
        )
        req_time = dt.datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.UTC)
        q_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        _, expected_headers = s3_sigv4.sign_headers(
            expected_cfg,
            object_key="",
            query_params=q_pairs,
            extra_headers={"User-Agent": self.headers.get("User-Agent") or ""},
            now=req_time,
        )
        return hmac.compare_digest(expected_headers["Authorization"], auth)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        qs = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))

        # 1. Presigned GET 对象下载
        if "X-Amz-Signature" in qs:
            ok = _verify_sigv4_query_signature(
                "GET",
                parsed.path,
                parsed.query,
                self.headers.get("Host") or "",
                self.region,
            )
            if not ok:
                self._send_xml(403, "<Error><Code>SignatureDoesNotMatch</Code><Message>bad sig</Message></Error>")
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(self.file_bytes)))
            self.end_headers()
            self.wfile.write(self.file_bytes)
            return

        # 2. ListObjectsV2 请求（带 SigV4 Authorization 头验签）
        if not self._verify_header_auth():
            self._send_xml(403, "<Error><Code>InvalidAccessKeyId</Code><Message>bad creds</Message></Error>")
            return

        prefix = qs.get("prefix", "")
        token = qs.get("continuation-token", "")
        if prefix == "media/":
            if not token:
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                    f"<Name>{self.bucket}</Name><Prefix>media/</Prefix>"
                    "<IsTruncated>true</IsTruncated>"
                    f"<NextContinuationToken>{self.long_token}</NextContinuationToken>"
                    "<CommonPrefixes><Prefix>media/clips/</Prefix></CommonPrefixes>"
                    "<Contents><Key>media/中文 视频.mp4</Key>"
                    "<LastModified>2026-12-28T10:00:00.000Z</LastModified>"
                    f"<Size>{len(self.file_bytes)}</Size></Contents>"
                    "</ListBucketResult>"
                )
            else:
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                    f"<Name>{self.bucket}</Name><Prefix>media/</Prefix>"
                    "<IsTruncated>false</IsTruncated>"
                    "<Contents><Key>media/page2.mkv</Key>"
                    "<LastModified>2026-12-28T11:00:00.000Z</LastModified>"
                    "<Size>2048</Size></Contents>"
                    "</ListBucketResult>"
                )
            self._send_xml(200, xml)
            return

        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            f"<Name>{self.bucket}</Name><Prefix>{prefix}</Prefix><IsTruncated>false</IsTruncated>"
            "<Contents><Key>media/clips/sample.mp4</Key><Size>128</Size></Contents>"
            "</ListBucketResult>"
        )
        self._send_xml(200, xml)

    def _send_xml(self, status: int, xml: str) -> None:
        raw = xml.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def s3_server() -> Iterator[tuple[str, bytes]]:
    file_bytes = b"SOLEN-S3-PRESIGNED-PAYLOAD-" * 64
    long_token = "tok_" + ("x" * 300)
    handler_cls = type(
        "BoundS3Handler",
        (_FakeS3Handler,),
        {"file_bytes": file_bytes, "long_token": long_token},
    )
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield base_url, file_bytes
    finally:
        srv.shutdown()
        srv.server_close()


def _assert_second_page_cursor(data_dir: Path, tmp_path: Path, account_id: str) -> None:
    app, _ = s3_mod.create_plugin()
    pipe = _PipeSession(app)
    try:
        ack = pipe.call(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "ui_versions": [1, 2],
                "contracts": {"storage": [1]},
                "session": {"mode": "multiplex", "scope": "account", "role": "account", "account_id": account_id},
                "runtimes": {"python": "python3"},
                "data_dir": str(data_dir),
                "cache_dir": str(tmp_path / "cache"),
                "settings": {},
                "proxy": "",
                "speed_limit": None,
            }
        )
        assert "ok" in ack
        p1 = _obj(
            pipe.call({"id": 10, "op": "storage.list", "account_id": account_id, "root": "root", "path": ""})["ok"]
        )
        p2 = _obj(
            pipe.call(
                {
                    "id": 11,
                    "op": "storage.list",
                    "account_id": account_id,
                    "root": "root",
                    "path": "",
                    "cursor": p1["next"],
                }
            )["ok"]
        )
        validate_storage_list(p2)
        assert len(_items(p2["entries"])) == EXPECTED_FIRST_PAGE_LEN
        assert _items(p2["entries"])[0]["name"] == "page2.mkv"
        assert "next" not in p2
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def _assert_presigned_download(presigned_url: str, expected_payload: bytes) -> None:
    parsed_dl = urllib.parse.urlsplit(presigned_url)
    conn = http.client.HTTPConnection(parsed_dl.hostname or "127.0.0.1", parsed_dl.port or 80, timeout=5)
    try:
        conn.request("GET", f"{parsed_dl.path}?{parsed_dl.query}")
        resp = conn.getresponse()
        assert resp.status == HTTP_OK_STATUS
        assert resp.read() == expected_payload
    finally:
        conn.close()


def test_s3_login_list_pagination_and_presigned_download(s3_server: tuple[str, bytes], tmp_path: Path) -> None:
    endpoint_url, expected_payload = s3_server
    data_dir = tmp_path / "s3_acct"
    invalid_cred = "WRONG-CREDENTIAL-999"

    login_replies = _run_session(
        [
            {"id": 1, "op": "login", "flow": "f1", "event": "open", "proxy": ""},
            {
                "id": 2,
                "op": "login",
                "flow": "f1",
                "rev": 1,
                "event": "submit",
                "action": "connect",
                "values": {
                    "endpoint_url": endpoint_url,
                    "region": "us-east-1",
                    "bucket": "demo-bucket",
                    "access_key_id": TEST_AK,
                    "secret_access_key": invalid_cred,
                    "address_style": "path-style",
                    "root_prefix": "media",
                    "display_name": "Local MinIO",
                },
            },
            {
                "id": 3,
                "op": "login",
                "flow": "f1",
                "rev": 2,
                "event": "submit",
                "action": "connect",
                "values": {
                    "endpoint_url": endpoint_url,
                    "region": "us-east-1",
                    "bucket": "demo-bucket",
                    "access_key_id": TEST_AK,
                    "secret_access_key": TEST_SK,
                    "address_style": "auto",
                    "root_prefix": "media",
                    "display_name": "Local MinIO",
                },
            },
        ],
        tmp_path,
        role="login",
        data_dir=data_dir,
    )
    validate_ui_view(_obj(_obj(login_replies[0]["ok"])["view"]), ui_version=2, op="login")
    retry_view = _obj(_obj(login_replies[1]["ok"])["view"])
    validate_ui_view(retry_view, ui_version=2, op="login")
    assert invalid_cred not in json.dumps(retry_view)

    account = _obj(_obj(login_replies[2]["ok"])["account"])
    account_id = str(account["id"])
    assert account["name"] == "Local MinIO"
    assert TEST_SK not in json.dumps(account)

    storage_replies = _run_session(
        [
            {"id": 1, "op": "storage.roots", "account_id": account_id},
            {"id": 2, "op": "storage.list", "account_id": account_id, "root": "root", "path": ""},
            {"id": 3, "op": "storage.resolve", "account_id": account_id, "root": "root", "path": "中文 视频.mp4"},
        ],
        tmp_path,
        account_id=account_id,
        data_dir=data_dir,
    )
    roots_ok = _obj(storage_replies[0]["ok"])
    validate_storage_roots(roots_ok)
    assert _items(roots_ok["roots"]) == [{"id": "root", "name": "Local MinIO", "kind": "folder"}]

    page1_ok = _obj(storage_replies[1]["ok"])
    validate_storage_list(page1_ok)
    p1_entries = _items(page1_ok["entries"])
    assert len(p1_entries) == EXPECTED_ROOT_ENTRIES
    assert p1_entries[0] == {"name": "clips", "path": "clips", "dir": True}
    assert p1_entries[1]["name"] == "中文 视频.mp4"
    assert p1_entries[1]["size"] == len(expected_payload)
    assert len(str(page1_ok["next"]).encode("utf-8")) <= EXPECTED_LONG_CURSOR_MAX

    _assert_second_page_cursor(data_dir, tmp_path, account_id)

    res_ok = _obj(storage_replies[2]["ok"])
    validate_storage_resolve(res_ok)
    presigned_url = str(res_ok["url"])
    assert _obj(res_ok["headers"]) == {}
    assert TEST_SK not in json.dumps(res_ok)
    assert "X-Amz-Signature=" in presigned_url
    assert "X-Amz-Expires=3600" in presigned_url
    _assert_presigned_download(presigned_url, expected_payload)


def test_s3_virtual_hosted_edge_cases_mapping_and_xml_depth() -> None:
    # 1. bucket 名称恰好与服务前缀同名（如 "s3" / "cos"）时不能跳过桶名前缀拼接
    cfg_s3_name = s3_sigv4.S3EndpointConfig(
        endpoint_url="https://s3.us-east-1.amazonaws.com",
        region="us-east-1",
        bucket="s3",
        access_key_id=TEST_AK,
        secret_access_key=TEST_SK,
        address_style="auto",
    )
    _, host_hdr, _, _ = s3_sigv4.build_request_target(cfg_s3_name, "a.mp4")
    assert host_hdr == "s3.s3.us-east-1.amazonaws.com"

    # 2. 已包含桶名的厂商虚拟托管端点不会重复拼接
    cfg_already = s3_sigv4.S3EndpointConfig(
        endpoint_url="https://media-bucket.oss-cn-hangzhou.aliyuncs.com",
        region="oss-cn-hangzhou",
        bucket="media-bucket",
        access_key_id=TEST_AK,
        secret_access_key=TEST_SK,
        address_style="virtual-hosted",
    )
    _, host_already, _, _ = s3_sigv4.build_request_target(cfg_already, "a.mp4")
    assert host_already == "media-bucket.oss-cn-hangzhou.aliyuncs.com"

    # 3. 强制 virtual-hosted 下大写桶名强制转小写，且带路径前缀 Endpoint 应报错
    cfg_upper = s3_sigv4.S3EndpointConfig(
        endpoint_url="https://s3.us-east-1.amazonaws.com",
        region="us-east-1",
        bucket="MyBucket",
        access_key_id=TEST_AK,
        secret_access_key=TEST_SK,
        address_style="virtual-hosted",
    )
    _, host_upper, _, _ = s3_sigv4.build_request_target(cfg_upper, "a.mp4")
    assert host_upper == "mybucket.s3.us-east-1.amazonaws.com"

    cfg_path_vh = s3_sigv4.S3EndpointConfig(
        endpoint_url="https://storage.example/s3api",
        region="us-east-1",
        bucket="demo",
        access_key_id=TEST_AK,
        secret_access_key=TEST_SK,
        address_style="virtual-hosted",
    )
    with pytest.raises(ValueError, match="路径前缀"):
        s3_sigv4.build_request_target(cfg_path_vh, "a.mp4")

    # 4. canonical_query_string 支持任意 Mapping（如 MappingProxyType）
    assert s3_sigv4.canonical_query_string(MappingProxyType({"b": "2", "a": "1"})) == "a=1&b=2"

    # 5. S3 XML 解析器拒绝超深嵌套攻击
    deep_xml = b"<a>" * 70 + b"x" + b"</a>" * 70
    with pytest.raises(Exception, match="嵌套深度"):
        s3_xml.parse_list_objects_v2(deep_xml, current_prefix="")

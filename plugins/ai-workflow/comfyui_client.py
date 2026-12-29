"""ComfyUI 标准 HTTP 工作流客户端（`/upload/image` -> `/prompt` -> `/history` -> `/view`，支持 `/interrupt` 取消）。"""

from __future__ import annotations

import contextlib
import json
import mimetypes
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

import solen_plugin
from workflow_http import (
    HTTP_FORBIDDEN,
    HTTP_OK,
    HTTP_TOO_MANY_REQUESTS,
    HTTP_UNAUTHORIZED,
    DownloadFileSpec,
    HttpRequest,
    MultipartUploadSpec,
    WorkflowTransport,
    effective_proxy_for,
    has_control_char,
    normalize_service_url,
    redact_secrets,
)

if TYPE_CHECKING:
    from pathlib import Path

USER_AGENT = "Solen-AI-Workflow-Plugin/0.1.0"
MAX_WORKFLOW_JSON_BYTES = 2 * 1024 * 1024
POLL_INTERVAL_SECONDS = 1.0
PROGRESS_POLL_START = 25.0
PROGRESS_POLL_MAX = 88.0

_VALID_PRESETS: frozenset[str] = frozenset({"video_enhance", "frame_upscale", "style_transfer", "custom_json"})
_OUTPUT_COLLECTIONS: tuple[str, ...] = ("videos", "gifs", "images", "audio")
_SAFE_OUTPUT_EXTS: frozenset[str] = frozenset(
    {"mp4", "mkv", "mov", "webm", "gif", "png", "jpg", "jpeg", "webp", "wav", "mp3", "flac", "m4a"}
)


@dataclass(frozen=True)
class ComfyUiRunSpec:
    """单次 ComfyUI 工作流执行配置。"""

    endpoint_url: str
    access_token: str
    bypass_local_proxy: bool
    input_path: Path
    output_dir: Path
    requested_output: Path | None
    workflow_preset: str
    workflow_file: str
    input_mode: str
    prompt: str
    negative_prompt: str
    strength: float
    timeout_minutes: int
    poll_interval: float = POLL_INTERVAL_SECONDS


def _auth_headers(access_token: str) -> dict[str, str]:
    headers = {"User-Agent": USER_AGENT}
    if access_token.strip():
        headers["Authorization"] = f"Bearer {access_token.strip()}"
    return headers


def _check_http_status(status: int, body: bytes, *, step: str, secret_values: tuple[str, ...]) -> None:
    if status == HTTP_OK:
        return
    if status in {HTTP_UNAUTHORIZED, HTTP_FORBIDDEN}:
        solen_plugin.fail("blocked", f"ComfyUI {step}鉴权失败（HTTP {status}），请检查访问令牌设置")
    if status == HTTP_TOO_MANY_REQUESTS:
        solen_plugin.fail("rate_limited", f"ComfyUI {step}请求过于频繁（HTTP 429）")
    snippet = redact_secrets(body[:256].decode("utf-8", errors="replace").strip(), secret_values)
    solen_plugin.fail("network", f"ComfyUI {step}返回 HTTP {status}" + (f"：{snippet}" if snippet else ""))


def _parse_json_obj(body: bytes, *, step: str) -> dict[str, object]:
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        solen_plugin.fail("other", f"ComfyUI {step}返回非 JSON 响应：{err}", cause=err)
    mapped = solen_plugin.as_mapping(parsed)
    if mapped is None:
        solen_plugin.fail("other", f"ComfyUI {step}响应顶层不是 JSON 对象")
    return dict(mapped)


def build_builtin_workflow(preset: str) -> dict[str, object]:
    """生成通用合规的 ComfyUI API 工作流骨架（通过占位符注入参数，不绑定特定专有模型文件）。"""
    if preset == "frame_upscale":
        return {
            "1": {
                "class_type": "LoadImage",
                "inputs": {"image": "{{INPUT_NAME}}"},
            },
            "2": {
                "class_type": "ImageScaleBy",
                "inputs": {
                    "image": ["1", 0],
                    "upscale_method": "lanczos",
                    "scale_by": "{{STRENGTH_SCALE}}",
                },
            },
            "3": {
                "class_type": "SaveImage",
                "inputs": {"images": ["2", 0], "filename_prefix": "solen_upscale"},
            },
        }
    mode_tag = "style_transfer" if preset == "style_transfer" else "video_enhance"
    return {
        "1": {
            "class_type": "LoadMedia",
            "inputs": {
                "media": "{{INPUT_NAME}}",
                "path": "{{INPUT_PATH}}",
                "mode": mode_tag,
            },
        },
        "2": {
            "class_type": "MediaWorkflowProcessor",
            "inputs": {
                "media": ["1", 0],
                "prompt": "{{PROMPT}}",
                "negative_prompt": "{{NEGATIVE_PROMPT}}",
                "strength": "{{STRENGTH}}",
                "seed": "{{SEED}}",
            },
        },
        "3": {
            "class_type": "SaveMedia",
            "inputs": {"media": ["2", 0], "filename_prefix": f"solen_{mode_tag}"},
        },
    }


def _read_custom_workflow_file(spec: ComfyUiRunSpec) -> dict[str, object]:
    raw_path = spec.workflow_file.strip()
    if not raw_path:
        solen_plugin.fail("other", "选择「自定义 API JSON」时必须填写工作流 JSON 文件路径")
    if has_control_char(raw_path):
        solen_plugin.fail("other", "工作流 JSON 文件路径包含非法控制字符")
    raw_cand = type(spec.input_path)(raw_path)
    if ".." in raw_cand.parts:
        solen_plugin.fail("other", "工作流 JSON 文件路径不允许包含 '..'")
    wf_path = raw_cand if raw_cand.is_absolute() else (spec.input_path.parent / raw_cand)
    if wf_path.suffix.lower() != ".json":
        solen_plugin.fail("other", "自定义 ComfyUI 工作流文件须为 .json 后缀")
    if wf_path.is_symlink():
        solen_plugin.fail("other", "禁止读取符号链接作为 ComfyUI 工作流模板")
    if not wf_path.is_file():
        solen_plugin.fail("unavailable", f"找不到指定的 ComfyUI 工作流 JSON 文件：{wf_path.name}")
    try:
        if wf_path.stat().st_size > MAX_WORKFLOW_JSON_BYTES:
            solen_plugin.fail("other", f"工作流 JSON 文件体积超过上限（{MAX_WORKFLOW_JSON_BYTES} 字节）")
        with wf_path.open("rb") as rf:
            raw_bytes = rf.read(MAX_WORKFLOW_JSON_BYTES + 1)
    except OSError as err:
        solen_plugin.fail("disk", f"读取 ComfyUI 工作流 JSON 失败：{err}", cause=err)
    if len(raw_bytes) > MAX_WORKFLOW_JSON_BYTES:
        solen_plugin.fail("other", f"工作流 JSON 文件体积超过上限（{MAX_WORKFLOW_JSON_BYTES} 字节）")
    return _parse_json_obj(raw_bytes, step="读取工作流模板")


def load_workflow_template(spec: ComfyUiRunSpec) -> dict[str, object]:
    """加载内置通用工作流模板或用户指定的只读自定义 ComfyUI API JSON 文件。"""
    if spec.workflow_preset not in _VALID_PRESETS:
        solen_plugin.fail("other", f"未知的工作流模板：{spec.workflow_preset!r}")
    if spec.workflow_preset != "custom_json":
        return build_builtin_workflow(spec.workflow_preset)
    return _read_custom_workflow_file(spec)


def substitute_placeholders(
    node: object,
    replacements: dict[str, object],
) -> object:
    """递归将工作流模板中的占位符替换为类型精确的运行时参数。"""
    if isinstance(node, str):
        if node in replacements:
            return replacements[node]
        result = node
        for token, val in replacements.items():
            if token in result:
                result = result.replace(token, str(val))
        return result
    if isinstance(node, list):
        return [substitute_placeholders(item, replacements) for item in cast("list[object]", node)]
    mapped = solen_plugin.as_mapping(node)
    if mapped is not None:
        return {str(k): substitute_placeholders(v, replacements) for k, v in mapped.items()}
    return node


def _extract_first_output_asset(history_item: dict[str, object]) -> tuple[str, str, str] | None:
    outputs = solen_plugin.as_mapping(history_item.get("outputs"))
    if outputs is None:
        return None
    for node_val in outputs.values():
        node_map = solen_plugin.as_mapping(node_val)
        if node_map is None:
            continue
        for key in _OUTPUT_COLLECTIONS:
            for raw_asset in solen_plugin.as_list(node_map.get(key)):
                asset = solen_plugin.as_mapping(raw_asset)
                if asset is None:
                    continue
                filename = str(asset.get("filename") or "").strip()
                if filename:
                    subfolder = str(asset.get("subfolder") or "").strip()
                    asset_type = str(asset.get("type") or "output").strip() or "output"
                    return filename, subfolder, asset_type
    return None


def check_history_status(history_item: dict[str, object], *, has_asset: bool) -> None:
    """校验 ComfyUI `/history` 状态：报错或无输出完成时立即失败。"""
    status_map = solen_plugin.as_mapping(history_item.get("status"))
    if status_map is None:
        return
    status_str = str(status_map.get("status_str") or "").lower()
    if status_str == "error":
        solen_plugin.fail("other", "ComfyUI 执行工作流失败，请检查 ComfyUI 服务端节点与模型配置")
    if status_map.get("completed") is True and not has_asset:
        solen_plugin.fail("other", "ComfyUI 工作流已完成但未产出任何媒体文件，请检查输出节点配置")


def _choose_output_path(spec: ComfyUiRunSpec, remote_filename: str) -> Path:
    if spec.requested_output is not None:
        return spec.requested_output
    raw_ext = remote_filename.rsplit(".", 1)[-1].lower() if "." in remote_filename else ""
    ext = raw_ext if raw_ext in _SAFE_OUTPUT_EXTS else "mp4"
    stem = spec.input_path.stem or "output"
    safe_stem = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in stem)[:80] or "output"
    return spec.output_dir / f"{safe_stem}_comfyui.{ext}"


@dataclass(frozen=True)
class _ComfySession:
    transport: WorkflowTransport
    base_url: str
    headers: dict[str, str]
    proxy: str
    secret_values: tuple[str, ...]


class _InterruptGuard:
    """一次性推理中断守卫：确保仅在服务端推理期间且至多发送一次带 `prompt_id` 的 `/interrupt`。"""

    def __init__(self, session: _ComfySession, prompt_id: str) -> None:
        self._session = session
        self._prompt_id = prompt_id
        self._lock = threading.Lock()
        self._active = True
        self._sent = False

    def deactivate(self) -> None:
        with self._lock:
            self._active = False

    def trigger(self) -> None:
        with self._lock:
            if not self._active or self._sent:
                return
            self._sent = True
        body = json.dumps({"prompt_id": self._prompt_id}).encode("utf-8")
        with contextlib.suppress(Exception):
            self._session.transport.request(
                HttpRequest(
                    url=f"{self._session.base_url}/interrupt",
                    method="POST",
                    headers={**self._session.headers, "Content-Type": "application/json"},
                    body=body,
                    proxy=self._session.proxy,
                    timeout=5.0,
                    secrets=self._session.secret_values,
                ),
                ctx=None,
            )


def _upload_input_file(session: _ComfySession, spec: ComfyUiRunSpec, ctx: solen_plugin.Context) -> str:
    ctx.stage("uploading")
    ctx.progress_percent(10.0, "正在向 ComfyUI 上传只读源媒体")
    mime, _ = mimetypes.guess_type(spec.input_path.name)
    resp = session.transport.upload_multipart(
        MultipartUploadSpec(
            url=f"{session.base_url}/upload/image",
            file_field="image",
            file_path=spec.input_path,
            filename=spec.input_path.name,
            content_type=mime or "application/octet-stream",
            fields=(("overwrite", "true"), ("type", "input")),
            headers=session.headers,
            proxy=session.proxy,
            timeout=max(60.0, float(spec.timeout_minutes) * 60.0),
            secrets=session.secret_values,
        ),
        ctx=ctx,
    )
    _check_http_status(resp.status, resp.body, step="上传源媒体", secret_values=session.secret_values)
    data = _parse_json_obj(resp.body, step="上传源媒体")
    uploaded_name = str(data.get("name") or spec.input_path.name).strip()
    subfolder = str(data.get("subfolder") or "").strip().strip("/")
    return f"{subfolder}/{uploaded_name}" if subfolder else uploaded_name


def _poll_until_finished(
    session: _ComfySession,
    prompt_id: str,
    spec: ComfyUiRunSpec,
    interrupt_guard: _InterruptGuard,
    ctx: solen_plugin.Context,
) -> tuple[str, str, str]:
    deadline = time.monotonic() + float(spec.timeout_minutes) * 60.0
    poll_count = 0
    while True:
        if ctx.is_cancelled:
            interrupt_guard.trigger()
            raise solen_plugin.CancelledError
        if time.monotonic() > deadline:
            interrupt_guard.trigger()
            solen_plugin.fail("network", f"ComfyUI 工作流等待超时（超过 {spec.timeout_minutes} 分钟），已请求中止")

        hist_resp = session.transport.request(
            HttpRequest(
                url=f"{session.base_url}/history/{urllib.parse.quote(prompt_id, safe='')}",
                method="GET",
                headers=session.headers,
                proxy=session.proxy,
                timeout=30.0,
                secrets=session.secret_values,
            ),
            ctx=ctx,
        )
        _check_http_status(hist_resp.status, hist_resp.body, step="查询执行历史", secret_values=session.secret_values)
        hist_doc = _parse_json_obj(hist_resp.body, step="查询执行历史")
        entry = solen_plugin.as_mapping(hist_doc.get(prompt_id))
        if entry is not None:
            entry_dict = dict(entry)
            asset = _extract_first_output_asset(entry_dict)
            check_history_status(entry_dict, has_asset=asset is not None)
            if asset is not None:
                return asset

        poll_count += 1
        pct = min(PROGRESS_POLL_MAX, PROGRESS_POLL_START + poll_count * 5.0)
        ctx.progress_percent(pct, "ComfyUI 推理执行中")
        time.sleep(spec.poll_interval)


def run_comfyui_workflow(
    transport: WorkflowTransport,
    spec: ComfyUiRunSpec,
    ctx: solen_plugin.Context,
) -> tuple[Path, str]:
    """执行完整 ComfyUI 工作流并返回 `(输出文件路径, 摘要)`。"""
    base_url = normalize_service_url(spec.endpoint_url, label="ComfyUI 服务地址")
    session = _ComfySession(
        transport=transport,
        base_url=base_url,
        headers=_auth_headers(spec.access_token),
        proxy=effective_proxy_for(base_url, ctx.proxy, bypass_local=spec.bypass_local_proxy),
        secret_values=(spec.access_token,) if spec.access_token.strip() else (),
    )

    ctx.check_cancelled()
    template = load_workflow_template(spec)
    input_ref_name = _upload_input_file(session, spec, ctx) if spec.input_mode == "upload" else spec.input_path.name

    ctx.stage("submitting")
    ctx.progress_percent(20.0, "正在向 ComfyUI 提交工作流")
    strength_scale = round(1.0 + max(0.0, min(1.0, spec.strength)) * 3.0, 2)
    replacements: dict[str, object] = {
        "{{INPUT_NAME}}": input_ref_name,
        "{{INPUT_PATH}}": str(spec.input_path),
        "{{PROMPT}}": spec.prompt,
        "{{NEGATIVE_PROMPT}}": spec.negative_prompt,
        "{{STRENGTH}}": spec.strength,
        "{{STRENGTH_SCALE}}": strength_scale,
        "{{SEED}}": secrets.randbelow(2**31 - 1),
    }
    workflow_graph = substitute_placeholders(template, replacements)
    client_id = f"solen-{secrets.token_hex(8)}"
    prompt_body = json.dumps({"prompt": workflow_graph, "client_id": client_id}).encode("utf-8")

    submit_resp = session.transport.request(
        HttpRequest(
            url=f"{session.base_url}/prompt",
            method="POST",
            headers={**session.headers, "Content-Type": "application/json"},
            body=prompt_body,
            proxy=session.proxy,
            timeout=60.0,
            secrets=session.secret_values,
        ),
        ctx=ctx,
    )
    _check_http_status(submit_resp.status, submit_resp.body, step="提交工作流", secret_values=session.secret_values)
    submit_doc = _parse_json_obj(submit_resp.body, step="提交工作流")
    prompt_id = str(submit_doc.get("prompt_id") or "").strip()
    if not prompt_id:
        solen_plugin.fail("other", "ComfyUI /prompt 响应缺少 prompt_id")

    interrupt_guard = _InterruptGuard(session, prompt_id)
    ctx.on_cancel(interrupt_guard.trigger)
    ctx.stage("processing")
    ctx.progress_percent(PROGRESS_POLL_START, "ComfyUI 推理执行中")
    try:
        filename, subfolder, asset_type = _poll_until_finished(session, prompt_id, spec, interrupt_guard, ctx)
    finally:
        interrupt_guard.deactivate()

    ctx.stage("downloading")
    ctx.progress_percent(92.0, "正在取回 ComfyUI 处理成品")
    query = urllib.parse.urlencode({"filename": filename, "subfolder": subfolder, "type": asset_type})
    out_path = _choose_output_path(spec, filename)
    written = session.transport.download_file(
        DownloadFileSpec(
            url=f"{session.base_url}/view?{query}",
            dest_path=out_path,
            headers=session.headers,
            proxy=session.proxy,
            timeout=max(60.0, float(spec.timeout_minutes) * 60.0),
            secrets=session.secret_values,
        ),
        ctx=ctx,
    )
    ctx.progress_percent(100.0, "ComfyUI 工作流处理完成")
    return out_path, f"ComfyUI 工作流已完成，输出 {out_path.name}（{written:,} B）"

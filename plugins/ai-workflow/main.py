"""Solen 官方通用 AI 视频与媒体工作流后处理连接器（协议第 3 版 `provides.postprocess`）。"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import solen_plugin
from comfyui_client import ComfyUiRunSpec, run_comfyui_workflow
from whisper_client import WhisperRunSpec, run_speech_to_srt
from workflow_http import StdWorkflowTransport, WorkflowTransport, has_control_char

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

PLUGIN_ID = "ai-workflow"
MANIFEST_PATH = Path(__file__).resolve().parent / "plugin.json"
DEFAULT_COMFYUI_URL = "http://127.0.0.1:8188"
DEFAULT_WHISPER_URL = "http://127.0.0.1:8000"


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_dict(value: object) -> dict[str, object]:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else {}


def _as_float(value: object, default: float) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return default


def _as_int(value: object, default: int) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return default


def _as_bool(value: object, *, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    return default


def _reject_symlink_inside_sandbox(cand: Path, resolved_out_dir: Path) -> None:
    """在 `resolve()` 之前逐段检查目标路径在沙盒目录内的每一级均非符号链接。"""
    if cand.is_symlink():
        solen_plugin.fail("other", "output_path 不允许指向符号链接")
    cur = cand
    while cur not in (resolved_out_dir, cur.parent):
        if cur.is_symlink():
            solen_plugin.fail("other", "output_path 中间路径包含符号链接")
        cur = cur.parent


def _validate_requested_output(raw_output_path: str, resolved_out_dir: Path, resolved_input: Path) -> Path | None:
    if not raw_output_path:
        return None
    if has_control_char(raw_output_path):
        solen_plugin.fail("other", "output_path 包含非法控制字符")
    raw_cand = Path(raw_output_path)
    if ".." in raw_cand.parts:
        solen_plugin.fail("other", "output_path 不允许包含 '..' 路径穿越")
    cand = raw_cand if raw_cand.is_absolute() else (resolved_out_dir / raw_cand)
    _reject_symlink_inside_sandbox(cand, resolved_out_dir)
    resolved_cand = cand.resolve()
    if resolved_out_dir not in resolved_cand.parents:
        solen_plugin.fail("other", "output_path 越界，必须位于宿主专属临时输出目录内")
    if resolved_cand == resolved_input:
        solen_plugin.fail("other", "安全策略禁止覆盖或修改只读源媒体文件")
    return resolved_cand


def _validate_sandbox_paths(
    req: Mapping[str, object],
) -> tuple[Path, Path, Path | None]:
    """严格校验只读输入文件与专属临时输出沙盒目录，杜绝源件覆盖、符号链接逃逸与路径穿越。"""
    raw_input = _as_str(req.get("input") or req.get("input_path")).strip()
    raw_output_dir = _as_str(req.get("output_dir")).strip()
    raw_output_path = _as_str(req.get("output_path")).strip()

    if not raw_input or has_control_char(raw_input):
        solen_plugin.fail("other", "postprocess.run 缺少合法的只读输入文件路径")
    input_path = Path(raw_input)
    if not input_path.is_file():
        solen_plugin.fail("unavailable", f"输入媒体文件不存在：{input_path.name}")
    resolved_input = input_path.resolve()

    if not raw_output_dir or has_control_char(raw_output_dir):
        solen_plugin.fail("other", "postprocess.run 缺少宿主授权的临时输出目录 output_dir")
    output_dir = Path(raw_output_dir)
    if ".." in output_dir.parts:
        solen_plugin.fail("other", "output_dir 不允许包含 '..' 路径段")
    if output_dir.is_symlink():
        solen_plugin.fail("other", "禁止向符号链接目录写入后处理输出")
    if output_dir.exists() and not output_dir.is_dir():
        solen_plugin.fail("other", "output_dir 已存在且不是目录")
    output_dir.mkdir(parents=True, exist_ok=True)
    resolved_out_dir = output_dir.resolve()
    requested_output = _validate_requested_output(raw_output_path, resolved_out_dir, resolved_input)
    return resolved_input, resolved_out_dir, requested_output


def _assert_output_safe(out_path: Path, resolved_out_dir: Path, resolved_input: Path) -> Path:
    if out_path.is_symlink():
        solen_plugin.fail("other", "输出成品不允许为符号链接")
    resolved = out_path.resolve()
    if resolved_out_dir not in resolved.parents:
        solen_plugin.fail("other", "输出成品越界出宿主临时目录")
    if resolved == resolved_input:
        solen_plugin.fail("other", "安全策略禁止将源媒体文件作为输出覆盖")
    if not resolved.is_file() or resolved.stat().st_size == 0:
        solen_plugin.fail("other", "后处理成品文件缺失或为空")
    return resolved


class AiWorkflowService:
    """通用 AI 媒体工作流后处理服务。"""

    def __init__(
        self,
        transport_factory: Callable[[], WorkflowTransport] = StdWorkflowTransport,
        *,
        poll_interval: float = 1.0,
    ) -> None:
        """注入可替换的传输层与轮询间隔（便于离线测试）。"""
        self._transport = transport_factory()
        self._poll_interval = poll_interval

    def handle_postprocess_run(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """调度 `comfyui_video_workflow` 或 `speech_to_srt` 后处理动作。"""
        action = _as_str(req.get("action")).strip()
        params = _as_dict(req.get("params"))
        input_path, output_dir, requested_output = _validate_sandbox_paths(req)
        bypass_local = _as_bool(ctx.settings.get("bypass_local_proxy"), default=True)

        if action == "comfyui_video_workflow":
            endpoint = _as_str(params.get("endpoint")).strip() or _as_str(ctx.settings.get("comfyui_url")).strip()
            endpoint = endpoint or DEFAULT_COMFYUI_URL
            token = _as_str(ctx.settings.get("comfyui_token"))
            out_path, summary = run_comfyui_workflow(
                self._transport,
                ComfyUiRunSpec(
                    endpoint_url=endpoint,
                    access_token=token,
                    bypass_local_proxy=bypass_local,
                    input_path=input_path,
                    output_dir=output_dir,
                    requested_output=requested_output,
                    workflow_preset=_as_str(params.get("workflow_preset")).strip() or "video_enhance",
                    workflow_file=_as_str(params.get("workflow_file")).strip(),
                    input_mode=_as_str(params.get("input_mode")).strip() or "upload",
                    prompt=_as_str(params.get("prompt")),
                    negative_prompt=_as_str(params.get("negative_prompt")),
                    strength=_as_float(params.get("strength"), 0.35),
                    timeout_minutes=max(1, _as_int(params.get("timeout_minutes"), 30)),
                    poll_interval=self._poll_interval,
                ),
                ctx,
            )
            verified = _assert_output_safe(out_path, output_dir, input_path)
            return solen_plugin.postprocess_output(verified, summary=summary)

        if action == "speech_to_srt":
            endpoint = _as_str(params.get("endpoint")).strip() or _as_str(ctx.settings.get("whisper_url")).strip()
            endpoint = endpoint or DEFAULT_WHISPER_URL
            api_key = _as_str(ctx.settings.get("whisper_api_key"))
            out_path, summary = run_speech_to_srt(
                self._transport,
                WhisperRunSpec(
                    endpoint_url=endpoint,
                    api_key=api_key,
                    bypass_local_proxy=bypass_local,
                    input_path=input_path,
                    output_dir=output_dir,
                    requested_output=requested_output,
                    model=_as_str(params.get("model")).strip() or "whisper-1",
                    language=_as_str(params.get("language")).strip(),
                    prompt=_as_str(params.get("prompt")),
                    timeout_minutes=max(1, _as_int(params.get("timeout_minutes"), 15)),
                ),
                ctx,
            )
            verified = _assert_output_safe(out_path, output_dir, input_path)
            return solen_plugin.postprocess_output(verified, summary=summary)

        return solen_plugin.fail("unsupported", f"不支持的后处理动作：{action!r}")


def create_plugin(
    transport_factory: Callable[[], WorkflowTransport] = StdWorkflowTransport,
    *,
    poll_interval: float = 1.0,
) -> tuple[solen_plugin.Plugin, AiWorkflowService]:
    """装配并返回 AI 媒体工作流后处理插件实例与服务对象。"""
    app = solen_plugin.Plugin.from_manifest(MANIFEST_PATH)
    svc = AiWorkflowService(transport_factory, poll_interval=poll_interval)
    app.on_hello(lambda _ctx: None)
    app.register("postprocess.run", svc.handle_postprocess_run)
    return app, svc


plugin, service = create_plugin()


if __name__ == "__main__":
    plugin.run()

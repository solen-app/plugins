# AI 媒体工作流连接器

面向 Solen「媒体处理」工作台与下载完成自动后处理流水线的官方纯协议后处理插件（`protocol: 3` / `provides.postprocess`）。插件仅使用 Python 标准库，**零模型权重打包、零 PyTorch/CUDA 依赖**，通过标准 HTTP 协议桥接用户本机或局域网自建的推理服务。

**插件 0.1.0 需要 Solen 0.8.1 或更高版本。**

## 提供的后处理动作

1. **`comfyui_video_workflow`（ComfyUI 媒体工作流）**
   - 对接本机或局域网自建 ComfyUI 服务（默认 `http://127.0.0.1:8188`，可在插件设置中配置默认地址与可选 Bearer Token）。
   - 支持通用画质增强、画面超分辨率、视觉风格转绘等内置通用工作流骨架，也支持载入用户导出的任意自定义 ComfyUI API JSON 工作流（自动替换 `{{INPUT_NAME}}`、`{{INPUT_PATH}}`、`{{PROMPT}}`、`{{NEGATIVE_PROMPT}}`、`{{STRENGTH}}`、`{{SEED}}` 占位符）。
   - 完整实现 `/upload/image`（或本机只读路径模式）→ `/prompt` → 轮询 `/history/{prompt_id}` 实时上报进度 → `/view` 流式回写，取消任务时立即调用 `/interrupt` 中止远端推理。

2. **`speech_to_srt`（AI 语音转字幕 `.srt`）**
   - 对接标准 OpenAI 兼容 `/v1/audio/transcriptions` 接口（如 `faster-whisper-server`、LocalAI、Whisper.cpp HTTP Server），支持指定模型名、ISO-639-1 语言代码与词表提示，输出标准 UTF-8 `.srt` 字幕文件。

## 安全与只读不变量

- 严格只读访问宿主传入的源媒体文件，**绝不修改或覆盖源件**；
- 全部成品均通过原子临时文件写入宿主授予的 `.solen-pp-tmp-*` 专属沙盒目录；
- 默认对本机回环与局域网服务绕过全局代理，公网自建端点自动遵守宿主代理设置；所有报错与日志均对 `Authorization` 与 API Key 自动脱敏。

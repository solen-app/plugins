# Hugging Face

免登录高速下载与跨天断点续传开源大模型（GGUF / Safetensors / ONNX）与数据集（Parquet / JSONL）；支持按量化精度筛选多选、将下载地址锁定到具体 Git 提交哈希防止模型更新导致续传文件漂移，并自动提取 Git LFS `oid`（SHA-256）完成零手动核验。

**需要 Solen 0.7.2 或更高版本。** 零第三方依赖，在操作系统沙盒隔离下运行。

## 直接粘贴链接下载

支持 `huggingface.co` 与 `hf-mirror.com` 同构链接：

- **单文件链接**：`.../blob/<rev>/<path>`、`.../resolve/<rev>/<path>`、`.../raw/<rev>/<path>`（自动穿透为真实二进制权重或配置文件，绝不下回 HTML 网页；大权重交由宿主多连接引擎满速下载，预签名直链过期或中途切换镜像端点后可自动刷新续传）
- **模型、数据集与 Space 仓库主页或子目录**：`https://huggingface.co/<owner>/<repo>`、`.../datasets/<owner>/<repo>`、`.../tree/<rev>[/<subpath>]`（自动锁定当前 40 位提交哈希并列出文件清单与精确体积、LFS SHA-256 进入宿主批量勾选预览）

## 浏览仓库文件树与按量化精度筛选

1. 在 Solen「插件」页打开 **Hugging Face**，点击「浏览模型与数据集」（公开仓库无需登录；已登录账号还可打开「我的模型与数据集」直接浏览本人名下仓库）。
2. 输入 `owner/repo`（如 `bartowski/Llama-3.3-70B-Instruct-GGUF`）、`datasets/owner/repo` 或直接粘贴任意 Hugging Face 链接。
3. 在首栏切换分支/标签版本，在次栏按目录浏览或选择「全部目录文件（含子目录）」。
4. 使用「量化与格式」下拉框（`Q4_K_M`、`Q4_K_S / IQ4`、`Q5_K_M`、`Q6_K`、`Q8_0`、`FP16 / BF16`、`全部 GGUF`、`Safetensors`、`Parquet 数据集`、`配置与分词器`）及文件名关键词快速筛选分片文件。
5. 勾选所需文件点击「预览下载」，所有导出地址自动锁定至当前 40 位 Revision Commit SHA 并保留子目录相对路径信息。

## Gated 受限模型授权与镜像端点

- **访问已获授权的 Gated 模型（如 Llama 系列）**：可在插件「账号」区点击「登录」粘贴 Hugging Face Access Token（`hf_...`，仅需 Read 只读权限），或在插件设置项中配置 Access Token；未登录或尚未在网页签署模型许可协议时会精确提示对应状态。
- **自定义镜像端点**：可在插件设置项「服务端点」中填写 `https://hf-mirror.com` 等 HTTPS 镜像站；跨天续传时即便切换镜像端点，已固定提交哈希的任务也可无缝换源继续下载。
- **凭据安全**：大文件预签名 CDN 直链不含个人 Access Token，个人令牌不会落入宿主任务数据库、日志或诊断包。

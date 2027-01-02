# Solen 官方插件仓库（`solen-app/plugins`）

[Solen](https://github.com/solen-app/solen) 官方公开合规插件仓库。可在 [官网插件目录](https://solenapp.org/plugins) 在线浏览全部官方插件，或在 Solen 应用「插件」页核对来源、权限与沙盒隔离状态后一键安装启用（应用会自动安装所需运行时与经 SHA-256 校验的离线依赖）。从零开发与提交插件请参见 [Solen 插件开发者文档](https://solenapp.org/plugins/develop) 与主仓库 [PLUGINS.md](https://github.com/solen-app/solen/blob/dev/PLUGINS.md)。

## 官方公开合规插件（11 款）

| 插件 | ID | 协议与契约 | 核心能力 |
|---|---|---|---|
| [**yt-dlp**](plugins/yt-dlp/README.md) | `yt-dlp` | 协议 1（自动 `follow` 上游） | 解析主流音视频站点的多档清晰度、人工与自动字幕轨、非 DRM DASH 清单与直播流；优先复用扩展按站授权的内存 Cookie，亦支持读取浏览器登录状态 |
| [**Telegram**](plugins/telegram/README.md) | `telegram` | 协议 3（`provides.claims` / `provides.storage`） | 基于静态构建的 `solen-tdjson` 账号隔离多路复用会话，在原生「浏览」中按文件夹浏览频道、会话与群组话题，支持媒体消息直链、游标分批与断点续传 |
| [**GitHub**](plugins/github/README.md) | `github` | 协议 3（`provides.claims` / `provides.generic`） | 在原生「浏览」与 `⌘K` 中搜索和浏览仓库发行版、分支、标签及目录树，按操作系统与架构筛选安装包，支持仓库单文件与 Git LFS 直下并自动核验 SHA-256 |
| [**Hugging Face**](plugins/huggingface/README.md) | `huggingface` | 协议 3（`provides.claims` / `provides.generic`） | 搜索与高速续传开源及已获授权的 Gated 模型与数据集，按 GGUF 量化精度筛选，锁定 40 位提交 SHA、支持 `hf-mirror.com` 换源并自动核验 Git LFS SHA-256 |
| [**WebDAV / OpenList**](plugins/webdav/README.md) | `webdav` | 协议 3（`provides.claims` / `provides.storage`） | 纯 Python 标准库零依赖，只读直连 OpenList、AList、Nextcloud、群晖 DSM 与标准 RFC 4918 WebDAV，支持多账号位置浏览、跨目录多选与短期直链过期自动刷新续传 |
| [**S3 对象存储**](plugins/s3/README.md) | `s3` | 协议 3（`provides.storage`） | 纯 Python 标准库 AWS SigV4 只读对象存储连接器，兼容 AWS S3、Cloudflare R2、阿里云 OSS、腾讯云 COS 与 MinIO，通过短期预签名 GET 直链交由宿主高速多连接分段下载 |
| [**PikPak 云离线**](plugins/pikpak/README.md) | `pikpak` | 协议 3（`provides.cloud`，`>= 0.9.0`） | 纯 Python 标准库零依赖，通过官方设备授权码登录用户本人账号（不经手密码、不规避服务端限速），支持 `magnet:`、`ed2k://` 与 `.torrent` 云端离线提交、分块 SHA-1 `GCID` 完整性校验与宿主多连接断点取回 |
| [**图文与播客合集 / Galleries & Podcasts**](plugins/gallery/README.md) | `gallery` | 协议 3（`provides.claims`） | 纯 Python 标准库零依赖，解析 Wikimedia Commons 图集（`Category:` / `File:`）、Podcast RSS / Atom 与 JSON Feed 1.1 媒体合集，一键展开批量下载 |
| [**AI 媒体工作流连接器**](plugins/ai-workflow/README.md) | `ai-workflow` | 协议 3（`provides.postprocess`，`>= 0.8.1`） | 纯协议轻量后处理桥接（零模型权重依赖），连接本机/局域网自建 ComfyUI 工作流与 OpenAI 兼容 Whisper 语音转 `.srt` 字幕接口，严格只读源件并输出至临时沙盒 |
| [**磁力聚合搜索**](plugins/torznab/README.md) | `torznab` | 协议 3（`provides.torrent`，`>= 0.9.0`） | 纯 Python 标准库多源磁力聚合搜索引擎，开箱预置主流公开 JSON 与 BT RSS 索引源，并支持自定义添加标准 BT RSS、JSON 接口与自建 Torznab（Prowlarr / Jackett / Bitmagnet）实例，内置防 XXE 解析与 Base32/Hex `infohash` 规范化 |
| [**通用影视接口**](plugins/vod-api/README.md) | `vod-api` | 协议 3（`provides.video`，`>= 0.9.0`） | 100% 零内置第三方站点的纯标准库视频目录协议连接器，支持标准 JSON / XML（防 XXE）双格式自动识别、一二级分类映射与分页、`ac=videolist`/`ac=detail` 回退与 `.m3u8`/`.mp4` 直链线路优选 |

- [**Python 示例插件**](examples/example/README.md) 与 [**TypeScript 多源示例插件**](examples/ts-multi-instance/README.md) 位于 `examples/` 目录，分别演示 Python 协议第 1 版与 QuickJS-NG / `@solen/plugin-sdk` 协议第 3 版多源实例开发（参与 CI 沙盒与真实 QuickJS-NG 校验，绝不进入公开索引）。

## 收录范围与合规边界

本仓库**仅收录公开合规、无版权或逆向争议、简/繁/英三语齐全的正式插件**（如通用开源媒体解析工具封装、公开站点协议适配、标准开放接口与公开索引连接器、仅使用用户本人账号登录且不规避服务端限速的云存储与离线连接器，以及受控成品后处理插件）。非官方破解或规避限速的逆向网盘与未公开采集站等插件不在本仓库收录范围内。

## 协议第 3 版 `provides` 契约与旧宿主兼容

从 Solen `0.7.12` 起，官方插件逐步采用协议第 3 版（`"protocol": 3`、`min_solen_version >= "0.7.12"`）通过清单 `provides` 声明通用能力，由主应用原生渲染界面：

- **`provides.claims`**：声明式网址认领与粘贴解析，返回下载项或带类型容器引用；
- **`provides.storage`**：接入原生「浏览」工作台的文件与频道存储源（支持游标分批整目录下载与账号隔离 `cache://` 缩略图）；
- **`provides.generic`**：接入原生「浏览」与 `⌘K` 统一搜索的结构化列表、筛选与账户列表；
- **`provides.postprocess`**（宿主 `>= 0.8.1`）：向「媒体处理」工作台注册沙盒成品后处理步骤（单输入文件只读保护、专属 `.solen-pp-tmp-*` 临时输出、不占下载并发名额且永不覆盖原文件）；
- **`provides.video` / `provides.torrent` / `provides.cloud` 与 QuickJS-NG 运行时**（宿主 `>= 0.9.0`）：支持多源实例（`instances` + `validate_instance` 健康探活）、`runtimes: ["quickjs"]`、受控 `globalThis.host`（`http` / `crypto` / `kv`）与 `network` 域名白名单。

### `@solen/plugin-sdk`（TypeScript SDK 与单文件构建模板）

本仓库在 [`packages/plugin-sdk/`](packages/plugin-sdk/README.md) 提供零原生依赖的协议第 3 版 TypeScript SDK、离线协议测试驱动器（`createTestHarness`）与基于 `esbuild` 的单文件确定性打包工具 `solen-plugin-build`：

```bash
# 初始化 QuickJS-NG TypeScript 插件模板
uv run python scripts/plugin_dev.py init my-source --runtime quickjs --dir examples --host api.example.com

# 单文件打包（target: es2023，零外部依赖，可直接被 QuickJS-NG 0.18.0 加载）
node packages/plugin-sdk/bin/solen-plugin-build.mjs build \
  --entry examples/ts-multi-instance/src/index.ts \
  --out examples/ts-multi-instance/main.js

# 核验构建产物确定性一致
node packages/plugin-sdk/bin/solen-plugin-build.mjs check \
  --entry examples/ts-multi-instance/src/index.ts \
  --out examples/ts-multi-instance/main.js
```

`index-v2.json` 按 `(protocol, min_solen_version, ui_version)` 兼容基线为每条渠道保留多版历史包：升级到协议第 3 版的插件仍可让旧版 Solen 自动获取其兼容的最新协议第 1 / 2 版发布包。

## 目录结构

每个插件位于 `plugins/<id>/` 下（目录名须与 `plugin.json` 的 `id` 完全一致）：

```text
plugins/
  <id>/
    plugin.json           # 插件清单（协议版本、provides 契约、能力、运行时、权限、依赖、渠道、设置项、认领规则）
    main.py               # 协议入口脚本
    README.md             # 插件说明（在应用插件详情页按提交哈希只读渲染）
    CHANGELOG.md          # 可选：版本记录（`## [<version>] - YYYY-MM-DD` 加一句话说明）
    claims.tests.json     # 可选：声明式认领测试集（或由 build 脚本在打包前生成）
    build.py              # 可选：打包前构建脚本（生成 claims.json 等运行文件，生成物不进 Git）
    locks/
      <channel>.json      # 可选：各渠道的三平台预编译 wheel 锁定文件
registry.pub              # 官方仓库双索引离线验签 minisign 公钥
```

## 提交插件与 `minisign` 签名发布流程

1. 新增或修改 `plugins/<id>/` 均通过 Pull Request 提交；修改插件代码或配置时必须递增 `plugin.json` 中的 `version`（由 `follow` 定时自动跟进上游依赖的提交除外）。
2. 有 PyPI 依赖的插件须使用主仓库的 `solen_plugin.py lock plugins/<id>` 为清单声明的全部渠道生成 `locks/<channel>.json`（仅允许 `files.pythonhosted.org` 上的预编译 `.whl`）。
3. PR 检查工作流（`verify.yml`）在无密钥、只读权限下运行：
   - 核对清单字段、`provides` 契约、目录名、版本号变更与新增/修改的 `follow` 声明；
   - 对照 PyPI 官方索引校验 `locks/<channel>.json` 的下载地址、字节大小、SHA-256 与三平台依赖闭合性，并执行离线 `pip install --no-index --no-deps`；
   - 在隔离暂存目录执行 `build` 脚本（若声明），随后在 macOS（`disclaim` + Seatbelt）与 Linux（Landlock）真实沙盒下使用与桌面端一致的随带 CPython 与 QuickJS-NG 运行 `plugin-check`；
   - 连续两次构建确定性 `.zip` 包核对字节一致，并在 PR 摘要中输出相对上一发布版的文件变更。
4. 合并入 `main` 后，`publish.yml` 将新增版本的 `.zip` 上传至 GitHub Releases，使用 `MINISIGN_SECRET_KEY` 对双索引签发离线签名并对照仓库根目录 [`registry.pub`](registry.pub) 复验，随后原子更新固定 `index` Release 下的双索引与签名文件：
   - 新版索引（供 0.7.0+ 使用，按渠道与兼容基线保留多版本记录）：`https://github.com/solen-app/plugins/releases/download/index/index-v2.json`（及 `index-v2.json.minisig`）
   - 旧版索引（供 0.6.x 使用，仅包含旧客户端可解析安装的包）：`https://github.com/solen-app/plugins/releases/download/index/index.json`（及 `index.json.minisig`）
5. 声明了 `"follow": "<包名>"` 的插件由定时工作流 `follow.yml` 自动检测上游 PyPI 新版本；依赖版本变化且全套构建与沙盒一致性检查通过后，自动提交更新后的 `locks/<channel>.json` 并以 `<清单版本>+<上游包版本>` 上架，检查失败时自动创建告警 Issue 并保留上一版。

## 自建插件仓库复用本仓 CI

任何遵循相同 `plugins/<id>/` 目录结构的公开 GitHub 仓库均可直接引用本仓库的可复用工作流，无需复制构建与发布脚本：

- `.github/workflows/verify.yml`：`uses: solen-app/plugins/.github/workflows/verify.yml@main`
- `.github/workflows/publish.yml`：`uses: solen-app/plugins/.github/workflows/publish.yml@main`（配置 `MINISIGN_SECRET_KEY` 并在根目录提交 `registry.pub` 即可启用双索引 `minisign` 签名发布）
- `.github/workflows/follow.yml`：`uses: solen-app/plugins/.github/workflows/follow.yml@main`

完整配置示例与 `index-v2.json` 规范见 [官网插件开发者文档](https://solenapp.org/plugins/develop) 与主仓库 [`PLUGINS.md`](https://github.com/solen-app/solen/blob/dev/PLUGINS.md) 第 7 节。

## 本地开发工具链与 Agent Skill

本仓库内置免宿主改动的本地插件开发工具链（`scripts/plugin_dev.py`、`scripts/plugin_ui_preview.py` 与 `scripts/plugin_review.py`）以及配套 Agent Skill（[solen-plugin-dev](skills/solen-plugin-dev/SKILL.md)、[solen-plugin-review](skills/solen-plugin-review/SKILL.md)）：

- **一键脚手架**：`uv run python scripts/plugin_dev.py init <id> --dir plugins --host <domain>` 生成符合三语规范的最小插件骨架。
- **隔离热重载与脱敏日志**：`uv run python scripts/plugin_dev.py dev plugins/<id>` 在隔离临时目录运行插件，源码变更时自动热重载新代进程且不中断旧代在途传输，所有凭据与令牌字段自动脱敏。
- **原生视图校验与预览**：`uv run python scripts/plugin_dev.py preview plugins/<id> --locale zh-Hans --html-out dist/preview.html` 对 `ui.version = 1/2` 声明式视图执行严格白名单校验并输出终端/静态 HTML 预览。
- **安全与合规自动化审查**：`uv run python scripts/plugin_review.py plugins/<id> --prev-index-v2-file dist/index-v2.json` 核查清单契约、合规红线、权限增量、锁包哈希、三语覆盖与凭据脱敏。
- **确定性打包与上架自检**：`uv run python scripts/plugin_dev.py pack plugins/<id>` 校验源码树并双打确定性 `.zip`，提交 PR 前运行 `SOLEN_CORE_DIR=<solen路径> bash scripts/check.sh`。

## 许可证

本仓库代码与构建脚本按 [MIT License](LICENSE) 授权；各插件运行时从 PyPI 安装的第三方依赖库遵循其各自的上游开源许可证。

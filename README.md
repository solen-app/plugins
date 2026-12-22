# Solen 官方插件仓库（`solen-app/plugins`）

在 [Solen](https://github.com/solen-app/solen) 的「插件」页面选择插件，查看权限后安装并启用。Solen 会一并安装运行时和所需依赖。

- [Telegram](plugins/telegram/README.md) 支持粘贴消息链接保存附件。在 Solen 0.7.2 或更高版本中，还可以按文件夹浏览会话，在群组话题中搜索并多选媒体。
- [yt-dlp](plugins/yt-dlp/README.md) 提供网站视频与音频解析，支持清晰度选择、直播流提取和浏览器登录信息。
- [GitHub](plugins/github/README.md) 支持浏览开源与授权仓库的发行版、分支与标签源码，按操作系统与架构筛选安装包，支持仓库单文件与 Git LFS 直下并自动核验 SHA-256 校验值。
- [Hugging Face](plugins/huggingface/README.md) 支持浏览开源与已获授权的受限（Gated）模型和数据集，按 GGUF 量化精度与权重格式筛选多选，锁定提交版本 SHA 续传、支持 `hf-mirror.com` 镜像换源并自动核验 Git LFS SHA-256。
- [示例插件](examples/example/README.md) 位于 `examples/` 目录，面向开发者演示网址认领、媒体解析和断点续传（仅供开发参考与 CI 沙盒校验，不上架公开索引）。开发规范见 [Solen 插件协议](https://github.com/solen-app/solen/blob/dev/PLUGINS.md)。

## 收录范围与合规边界

本仓库**仅收录公开合规、无版权或逆向争议的插件**（如通用开源媒体解析工具封装、公开站点协议适配、标准开放接口连接器与协议示范插件）。非官方逆向网盘、资源搜索与采集站等插件不在本仓库收录范围内。

## 目录结构

每个插件位于 `plugins/<id>/` 下（目录名须与 `plugin.json` 的 `id` 完全一致）：

```text
plugins/
  <id>/
    plugin.json           # 插件清单（协议版本、能力、运行时、权限、依赖、渠道、设置项、认领规则）
    main.py               # 协议入口脚本
    README.md             # 插件说明（在应用插件详情页按提交哈希只读渲染）
    CHANGELOG.md          # 可选：版本记录（`## [<version>] - YYYY-MM-DD` 加一句话说明）
    claims.tests.json     # 可选：声明式认领测试集（或由 build 脚本在打包前生成）
    build.py              # 可选：打包前构建脚本（生成 claims.json 等运行文件，生成物不进 Git）
    locks/
      <channel>.json      # 可选：各渠道的三平台预编译 wheel 锁定文件
```

## 提交插件与发版约定

1. 新增或修改 `plugins/<id>/` 均通过 Pull Request 提交；修改插件代码或配置时必须递增 `plugin.json` 中的 `version`（由 `follow` 定时自动跟进上游依赖的提交除外）。
2. 有 PyPI 依赖的插件须使用主仓库的 `solen_plugin.py lock plugins/<id>` 为清单声明的全部渠道生成 `locks/<channel>.json`（仅允许 `files.pythonhosted.org` 上的预编译 `.whl`）。
3. PR 检查工作流（`verify.yml`）在无密钥、只读权限下运行：
   - 核对清单字段、目录名、版本号变更与新增/修改的 `follow` 声明；
   - 对照 PyPI 官方索引校验 `locks/<channel>.json` 的下载地址、字节大小、SHA-256 与三平台依赖闭合性，并执行离线 `pip install --no-index --no-deps`；
   - 在隔离暂存目录执行 `build` 脚本（若声明），随后在 macOS（`disclaim` + Seatbelt）与 Linux（Landlock）真实沙盒下使用与桌面端一致的随带 CPython 与 QuickJS-NG 运行 `plugin-check`；
   - 连续两次构建确定性 `.zip` 包核对字节一致，并在 PR 摘要中输出相对上一发布版的文件变更。
4. 合并入 `main` 后，`publish.yml` 将新增版本的 `.zip` 上传至 GitHub Releases，并原子更新固定 `index` Release 下的双索引直链：
   - 旧版索引（供 0.6.x 使用，仅包含旧客户端可解析安装的包）：`https://github.com/solen-app/plugins/releases/download/index/index.json`
   - 新版索引（供 0.7.0+ 使用，按渠道保留多版本兼容记录）：`https://github.com/solen-app/plugins/releases/download/index/index-v2.json`
5. 声明了 `"follow": "<包名>"` 的插件由定时工作流 `follow.yml` 自动检测上游 PyPI 新版本；依赖版本变化且全套构建与沙盒一致性检查通过后，自动提交更新后的 `locks/<channel>.json` 并以 `<清单版本>+<上游包版本>` 上架，检查失败时自动创建告警 Issue 并保留上一版。

## 自建插件仓库复用本仓 CI

任何遵循相同 `plugins/<id>/` 目录结构的公开 GitHub 仓库均可直接引用本仓库的可复用工作流，无需复制构建与发布脚本：

- `.github/workflows/verify.yml`：`uses: solen-app/plugins/.github/workflows/verify.yml@main`
- `.github/workflows/publish.yml`：`uses: solen-app/plugins/.github/workflows/publish.yml@main`
- `.github/workflows/follow.yml`：`uses: solen-app/plugins/.github/workflows/follow.yml@main`

完整配置示例与 `index.json` 字段定义见主仓库 `PLUGINS.md` 第 7 节。

## 本地开发工具链与 Agent Skill

本仓库内置免宿主改动的本地插件开发工具链（`scripts/plugin_dev.py` 与 `scripts/plugin_ui_preview.py`）以及配套 Agent Skill（[solen-plugin-dev](skills/solen-plugin-dev/SKILL.md)）：

- **一键脚手架**：`uv run python scripts/plugin_dev.py init <id> --dir plugins --host <domain>` 生成符合协议第 2 版、`ui.version = 2` 与三语规范的最小插件骨架。
- **隔离热重载与脱敏日志**：`uv run python scripts/plugin_dev.py dev plugins/<id>` 在隔离临时目录运行插件，源码变更时自动热重载新代进程且不中断旧代在途传输，所有凭据与令牌字段自动脱敏。
- **原生视图校验与预览**：`uv run python scripts/plugin_dev.py preview plugins/<id> --locale zh-Hans --html-out dist/preview.html` 对 `ui.version = 1/2` 声明式视图执行严格白名单校验并输出终端/静态 HTML 预览。
- **确定性打包与上架自检**：`uv run python scripts/plugin_dev.py pack plugins/<id>` 校验源码树并双打确定性 `.zip`，提交 PR 前运行 `SOLEN_CORE_DIR=<solen路径> bash scripts/check.sh`。

## 许可证

本仓库代码与构建脚本按 [MIT License](LICENSE) 授权；各插件运行时从 PyPI 安装的第三方依赖库遵循其各自的上游开源许可证。

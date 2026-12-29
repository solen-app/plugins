---
name: solen-plugin-dev
description: 开发、调试、校验、打包并上架 Solen 插件（Python 与 QuickJS-NG TypeScript `@solen/plugin-sdk`、协议第 2/3 版、`provides` 契约、单文件 ESM 打包、认领正则测试、最小权限、锁包生成与三语元数据）。当需要新建 Solen 插件、编写 plugin.json 与 claims.tests.json、本地热重载调试、打包 TypeScript 插件、生成 locks/*.json 或提交 solen-app/plugins 上架 PR 时使用。
---

# Solen 插件开发与上架规范（`solen-plugin-dev`）

本 Skill 面向独立插件作者与 AI 编码代理，覆盖从空目录初始化到通过 `solen-app/plugins` CI 审核上架的完整闭环（主程序零改代码）。

## 1. 一键起步与本地工作流

在 `solen-app/plugins` 仓库根目录（需设置 `SOLEN_CORE_DIR` 指向 `solen-app/solen` 检出目录，或先运行一次 `bash scripts/check.sh` 注入 `build/sdk/solen_plugin.py`）：

```bash
# 1. 一键初始化协议第 2 版 + ui.version = 2 + 三语最小插件骨架
uv run python scripts/plugin_dev.py init my-source \
  --dir plugins \
  --host example.com \
  --name "示例来源" \
  --name-zh-hant "範例來源" \
  --name-en "Example Source"

# 需要原生账号登录时追加 --with-login
uv run python scripts/plugin_dev.py init my-cloud --dir plugins --host cloud.example.com --with-login

# 或初始化 QuickJS-NG 协议第 3 版 TypeScript 插件（使用 @solen/plugin-sdk）
uv run python scripts/plugin_dev.py init my-ts-source \
  --runtime quickjs \
  --dir examples \
  --host api.example.com \
  --name "示例 TS 来源" \
  --name-zh-hant "範例 TS 來源" \
  --name-en "Example TS Source"

# 2. 本地隔离目录启动、热重载监听与脱敏日志控制台（重载不打断在途传输）
uv run python scripts/plugin_dev.py dev plugins/my-source

# 3. 校验并预览原生 ui.version = 2 声明式视图（支持 zh-Hans / zh-Hant / en 与离线 HTML 导出）
uv run python scripts/plugin_dev.py preview plugins/my-source --locale zh-Hans --html-out dist/preview.html

# 4. 源码树校验与确定性 .zip 本地打包
uv run python scripts/plugin_dev.py pack plugins/my-source --out-dir dist/local

# 5. 上架前全量质量门（格式、lint、严格类型检查、零抑制注释、全量单测）
SOLEN_CORE_DIR=../solen bash scripts/check.sh
```

## 2. 清单 `plugin.json` 规范与自洽不变量

1. **版本与兼容基线**：
   - 使用协议第 2 版（`protocol: 2`）与声明式界面（`ui.version = 2`）时，必须声明 `min_solen_version: "0.7.2"`（三段非负整数，无前导零或后缀）。
   - 每个插件独立维护自己的 SemVer `version`；PR 修改非锁文件时**必须递增 `version`**，绝不复用已发布版本号。
2. **三语元数据必填**：
   - `name`、`description`、`ui.entries[].label` 及界面视图文案均须提供 `zh-Hans`（原字段）、`zh-Hant` 与 `en`（`*_i18n`），禁止空字符串与控制字符。
3. **能力组合不变量（违例会被 `plugin-check` 与仓库校验硬拒绝）**：
   - 声明 `login` 或 `browse` 时必须声明 `ui.version`（推荐 `2`）；声明 `browse` 时 `ui.entries` 至少包含 1 个 `op: "browse"` 入口。
   - 声明 `login` 但未声明 `session: {"mode": "multiplex", "scope": "account"}` 时，`ops` 必须同时声明 `logout`。
   - 声明 `cleanup` 时 `ops` 必须包含 `download`；传输控制原语（`hello`/`cancel`/`control`/`shutdown`）严禁写入 `ops`。

## 3. 原生 `ui.version = 2` 声明式视图约束

宿主不加载插件 HTML/JS，所有交互界面由插件返回严格白名单的 `view` JSON，由宿主原生渲染：
- **支持块类型**：`note`、`form`（`text`/`bool`/`enum`/`otp`/`password`）、`list`、`navigation`（最多 3 栏，首栏禁 `more`/`reuse`，后续栏禁 `pending`）、`multi_list`、`qr`（仅 `login`）。
- **硬上限**：单视图序列化 JSON `<= 256 KiB`、`blocks <= 16`、跨块输入键总数 `<= 32`、单项列表/枚举 `<= 100`、`actions <= 4`。
- **安全边界**：`browse` 严禁返回 `qr`/`otp`/`password`；`otp`/`password` 严禁携带初值 `value`；所有键名与动作 ID 须匹配 `^[a-z0-9][a-z0-9_-]{0,63}$`。
- 每次修改视图后，运行 `scripts/plugin_dev.py preview` 立即执行全量白名单与三语核验。

## 4. 认领规则 `claims` 与 `claims.tests.json`

- `claims` 优先精确声明目标域名 `hosts` 与紧凑的 `pattern` 正则，避免无必要地开启 `any_host: true`。
- 对明确不合法或受 DRM 保护的路径使用 `{"hosts": [...], "refuse": "drm"}` 明确拒绝。
- 必须编写 `claims.tests.json`，同时覆盖：
  - 正面命中用例（`"expect": "claim"`）
  - 同域不相关路径（`"expect": "none"`）
  - 异域链接（`"expect": "none"`）
  - 如有拒绝规则，补充 `"expect": "drm"` 等用例。

## 5. 权限最小化与安全红线

- **默认零权限（`permissions: []`）**：优先使用标准库或公开 API；仅在确需读取任意主机或浏览器 Cookie 时才申请 `any-host` / `browser-cookies`（升级新增权限会触发 PR 告警与宿主二次确认）。
- **禁止项**：严禁携带原生可执行文件/动态库（`.exe`/`.dll`/`.so`/`.dylib`/ELF/Mach-O/PE）；严禁包含符号链接；严禁规避限速、绕过 DRM 或侵权采集。
- **凭据保密**：绝不在日志、`stderr`、`account` 返回对象或错误文案中输出密码、OTP、Token、Cookie 或二维码 `payload`。
- **网络与路径防护**：验证重定向与下载 URL 仅限 `http://`/`https://`，防范 SSRF 与输出路径穿越（禁止 `/`、`\`、`..`）。

## 6. TypeScript / QuickJS-NG 插件开发（`@solen/plugin-sdk`，宿主 `>= 0.9.0`）

当插件不需要重型 Python 生态依赖时，推荐使用宿主随带的 QuickJS-NG `0.18.0` 运行时与 `@solen/plugin-sdk`（`packages/plugin-sdk/`），完整示例见 `examples/ts-multi-instance/`：

1. **清单要求（`plugin.json`）**：
   - 声明 `"protocol": 3`、`"min_solen_version": "0.9.0"`、`"runtimes": ["quickjs"]`、`"entry": "main.js"`（或 `.mjs`）；
   - 声明 `"network": ["api.example.com", "*.example.org"]` 域名白名单，宿主按白名单放行 `host.http` 请求并统一走宿主代理与超时；
   - 禁止声明 Python `requires` / `follow`；支持全部协议第 3 版 `provides` 契约（`claims`、`storage`、`generic`、`video`、`torrent`、`postprocess`、`cloud`），其中 `video` 与 `torrent` 均支持同构 `instances` 多源实例与 `validate_instance` 健康探活。
2. **宿主受控 `globalThis.host` 最佳实践**：
   - 宿主启动命令为 `qjs --std --memory-limit 262144 -I <solen_plugin_qjs.js> -m <entry.js> serve`，并在加载插件前移除 `globalThis.std` / `os` / `bjson`；插件禁止导入 `node:*` 模块。
   - 网络请求统一经 `ctx.host.http.request / get / post`，摘要与签名统一经 `ctx.host.crypto.digest / hmac / randomBytes`，轻量缓存与状态统一经 `ctx.host.kv.get / set / delete / list`。
   - 长耗时操作务必检查 `ctx.checkCancelled()` 或监听 `ctx.signal.addEventListener("abort", ...)` 以响应宿主协作取消，并使用 `PluginError.auth / network / rateLimit / invalidInput / notFound / unsupported` 抛出结构化错误（SDK 会自动脱敏凭据与代理地址并输出纯 ASCII `\uXXXX` JSON）。
3. **单文件确定性打包与离线测试**：
   ```bash
   # 将 src/index.ts 打包为单文件自包含 ESM main.js（target: es2023，零外部依赖）
   node packages/plugin-sdk/bin/solen-plugin-build.mjs build \
     --entry examples/ts-multi-instance/src/index.ts \
     --out examples/ts-multi-instance/main.js

   # 核验 main.js 与源码构建结果逐字节一致（CI 必检）
   node packages/plugin-sdk/bin/solen-plugin-build.mjs check \
     --entry examples/ts-multi-instance/src/index.ts \
     --out examples/ts-multi-instance/main.js
   ```
   - 单元测试使用 `@solen/plugin-sdk/testing` 提供的 `createTestHarness(plugin, { mockHost })` 在 Node 下离线执行，并在提交前通过 `SOLEN_CORE_DIR=../solen bash scripts/check.sh` 经真实 QuickJS-NG 二进制跑通端到端协议校验。

## 7. Python 依赖锁包（`locks/<channel>.json`）

- 纯 Python 标准库零依赖插件无需 `requires` 与 `locks/`（推荐优先方案）。
- 如需第三方纯 Python / wheel 依赖，在 `plugin.json` 声明 `requires` 后，使用随带 Python 与 `solen_plugin.py` 生成跨平台锁包并离线校验：
  ```bash
  python -I -X utf8 build/sdk/solen_plugin.py lock plugins/<id> --channel stable --output plugins/<id>/locks/stable.json
  python -I -X utf8 build/sdk/solen_plugin.py verify-lock plugins/<id> --channel stable --install-dir /tmp/solen-site
  ```
- 若插件声明 `follow: "<pypi-pkg>"`，合并后定时任务将自动跟进上游发版并校验。

## 8. 上架自检清单

提 PR 到 `solen-app/plugins` 前逐项确认：
- [ ] `plugins/<id>/` 目录名与 `plugin.json` 的 `id` 完全一致，含非空 `README.md` 与 `claims.tests.json`。
- [ ] Python 插件使用 `scripts/plugin_dev.py preview` 通过 `ui.version = 2` 严格校验，三语展示无缺漏；TypeScript 插件使用 `solen-plugin-build check` 核验 `main.js` 确定性一致。
- [ ] `scripts/plugin_dev.py pack` 连续两次确定性打包一致，无临时文件、源码目录或缓存残留。
- [ ] `SOLEN_CORE_DIR=<solen路径> bash scripts/check.sh` 100% 全绿（零抑制注释）。
- [ ] 升级版本时已递增 `version`，且若新增权限或 `network` 域名已在 PR 描述中说明理由。

# `@solen/plugin-sdk`

Solen QuickJS-NG 插件协议第 3 版 TypeScript SDK、离线测试驱动器与单文件 ESM 构建工具。

## 特性

- **运行时零原生依赖**：主入口 `@solen/plugin-sdk` 不依赖任何 Node.js 内置模块或第三方运行时包，可直接被 `esbuild` 打包为单个自包含 ESM 文件（`target: es2023`），在宿主随带的 QuickJS-NG `0.18.0` 沙盒中加载执行。
- **协议第 3 版全契约强类型**：完整覆盖 `claims`、`storage`、`generic`（含 15 键封闭 `Attrs` 词表）、`video`（含 `instances` 与 `validate_instance`）、`torrent`（含同构 `instances`）、`postprocess`、`cloud` 与 `login`/`logout`。
- **宿主受控能力接口**：精确类型化 `globalThis.host`（`host.http` / `host.crypto` / `host.kv`），支持 `network` 域名白名单约束与零落盘凭据隔离。
- **协作取消与结构化错误**：内置适配无 Web API 环境的 `SolenAbortSignal`（将宿主 `cancel` / `shutdown` 转为标准 `signal` 中止）与 `PluginError`（`auth` / `network` / `rate_limit` / `invalid_input` / `not_found` / `unsupported`）及自动凭据脱敏。
- **类型安全 `UiView` 构建器**：提供 `ui.note` / `ui.form` / `ui.text` / `ui.bool` / `ui.enum` / `ui.otp` / `ui.password` / `ui.qr` / `ui.view`，在编译期禁止敏感输入携带初值。
- **确定性打包与离线测试**：提供 `solen-plugin-build`（`build` / `check` / `init`）与 `@solen/plugin-sdk/testing`（`createTestHarness` + `createMockHost`）。

## 快速开始

```bash
# 初始化并构建一个 QuickJS-NG TypeScript 插件
npx solen-plugin-build init my-source --dir examples --host api.example.com --name "示例源"

# 打包为单文件 main.js
npx solen-plugin-build build --entry src/index.ts --out main.js

# 核验 main.js 与源码构建结果逐字节一致
npx solen-plugin-build check --entry src/index.ts --out main.js
```

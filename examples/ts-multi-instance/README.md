# TypeScript 多源示例（`ts-multi-instance`）

本目录为 Solen 插件协议第 3 版（QuickJS-NG 运行时）的教学示例插件，演示如何使用 `@solen/plugin-sdk` 编写、打包并测试具备多源实例管理能力的 TypeScript 插件。

> 本插件仅位于 `examples/` 用于开发教学与 CI 端到端校验，绝不进入公开索引 `index.json` / `index-v2.json`。

## 演示能力

- **清单契约**：`protocol: 3`、`min_solen_version: "0.9.0"`、`runtimes: ["quickjs"]`、`network` 域名白名单、`provides.claims` 与带 `instances` 批量导入的 `provides.video`。
- **宿主受控 API**：通过 `ctx.host.http.get` 请求白名单域名，经 `ctx.host.kv` 记录实例探活缓存，经 `ctx.host.crypto.digest` 生成下载项校验摘要。
- **协作取消与阶段上报**：全链路使用 `ctx.checkCancelled()` 响应宿主 `cancel` 信号，并通过 `ctx.reportStage(...)` 实时上报进度阶段。

## 本地重新打包与核验

```bash
node packages/plugin-sdk/bin/solen-plugin-build.mjs build \
  --entry examples/ts-multi-instance/src/index.ts \
  --out examples/ts-multi-instance/main.js

node packages/plugin-sdk/bin/solen-plugin-build.mjs check \
  --entry examples/ts-multi-instance/src/index.ts \
  --out examples/ts-multi-instance/main.js
```

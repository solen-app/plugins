# 更新日志

## [0.2.0] - 2026-12-24

- 升级至插件协议第 3 版（`protocol: 3`，`min_solen_version: "0.7.12"`），声明 `provides.storage`（`version: 1, accounts: true`）与 `provides.claims`。
- 实现 `storage.roots`、`storage.list`（游标分页与文件/目录元数据）与 `storage.resolve`（实时解析预签名直链或认证头，支持短期直链过期刷新续传）。
- 实现 `claims.resolve_url`：目录链接返回 `open.storage` 容器引用，单文件链接返回 `download` 下载项。
- 迁出旧版插件管理 `browse` 覆层，保留声明式账号登录表单、`resolve` 与 `download` 断点续传。

## [0.1.1] - 2026-12-20

- 补齐简/繁/英三语译文并优化 WebDAV 浏览与直链探测稳定性。

# 更新日志

## [0.2.0] - 2026-12-24

- 升级至插件协议第 3 版（`protocol: 3`，`min_solen_version: "0.7.12"`），声明 `provides.generic`（仓库搜索 + 已登录账号「我的星标 / 我的仓库」列表）与 `provides.claims`。
- 实现 `generic.search`、`generic.list`（仓库头部卡片、Releases 系统/架构筛选与 SHA-256 摘要、Branches / Tags、目录树无栏数限制逐层浏览，严禁将个人 Token 写入宿主直链）。
- 实现 `claims.resolve_url`：仓库主页、`/releases`、`/tags`、`/tree/` 容器链接返回 `open.generic`，单个 Release Asset、源码归档、`/blob/` 与 Git LFS 单文件返回 `download`。
- 迁出旧版插件管理 `browse` 覆层，保留 Device Flow / PAT 登录表单、`resolve`、`download` 与 `cleanup`。

## [0.1.1] - 2026-12-20

- 补齐简/繁/英三语译文并增强 Release 校验摘要与 Git LFS 下载稳定性。

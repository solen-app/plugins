# 更新日志

## [0.2.0] - 2026-12-24

- 升级至插件协议第 3 版（`protocol: 3`，`min_solen_version: "0.7.12"`），声明 `provides.generic`（模型/数据集搜索、量化精度与格式筛选、已登录账号「我的模型 / 我的数据集 / 我的收藏」列表）与 `provides.claims`。
- 实现 `generic.search` 与 `generic.list`：固定 40 位 commit SHA 文件树逐层 `Page` 浏览，自动透传 Git LFS `sha256` 校验摘要与子目录相对路径，保留 `hf-mirror.com` 自定义端点兼容。
- 实现 `claims.resolve_url`：模型/数据集主页与 `/tree/` 目录返回 `open.generic`，`/resolve/`、`/blob/`、`/raw/` 单文件返回 `download`。
- 迁出旧版插件管理 `browse` 覆层，保留声明式 Token 登录表单、`resolve`、`download` 与 `cleanup`。

## [0.1.1] - 2026-12-20

- 补齐简/繁/英三语译文并优化 GGUF 量化筛选与 `hf-mirror` 换源稳定性。

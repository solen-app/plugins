# 更新日志

## [0.2.0] - 2026-12-24

- 升级至插件协议第 3 版（`protocol: 3`，`min_solen_version: "0.7.12"`），收敛为纯解析层 `provides.claims`。
- 实现 `claims.resolve_url`：粘贴 Wikimedia Commons 分类/单文件或 Podcast RSS / Atom / JSON Feed 链接后直接返回去重后的 `download` 批次下载列表。
- 迁出旧版插件管理 `browse` 覆层，保留 `resolve` 兼容单条与合集解析。

## [0.1.1] - 2026-12-20

- 补齐简/繁/英三语译文并优化 RSS / JSON Feed 媒体提取与去重。

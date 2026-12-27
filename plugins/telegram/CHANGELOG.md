# 更新日志

## [0.2.1] - 2026-12-27

- 修复新本地 TDLib 数据库首次在位置中打开「已保存的消息」时因未先初始化本人私聊而报 `Chat not found` 的问题，并对正数私聊会话跳过无谓的论坛话题探测。
- 在插件统一请求包装层捕获 `TdCallError` 并映射为结构化错误码与友好提示，补齐 `Chat not found` / `MESSAGE_NOT_FOUND` 不可用分类，杜绝向界面暴露裸 Python 堆栈与本地路径。

## [0.2.0] - 2026-12-24

- 升级至插件协议第 3 版（`protocol: 3`，`min_solen_version: "0.7.12"`），声明 `provides.storage`（`version: 1, accounts: true`）与 `provides.claims`。
- 实现 `storage.roots`（列出文件夹、已保存消息、频道与群组）、`storage.list`（将频道、群组与论坛话题映射为目录，媒体消息映射为文件并携带大小、时间、MIME、时长、分辨率等元数据与游标分页）及 `storage.resolve`（保持 `tdjson` 多路复用会话独占与跨重启断点续传）。
- 实现 `claims.resolve_url`：单条媒体消息链接返回 `download`，频道、群组与话题链接返回 `open.storage`。
- 迁出旧版插件管理 `browse` 覆层，保留扫码与手机号声明式登录表单、`resolve`、`download` 与 `cleanup`。

## [0.1.5] - 2026-12-20

- 优化评论区与话题消息链接定位、三语提示与多路复用会话稳定性。

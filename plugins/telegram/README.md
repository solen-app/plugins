# Telegram（非官方）

本插件为基于 Telegram API（TDLib）实现的**非官方** Solen 插件，与 Telegram FZ-LLC 无隶属或官方合作关系。

## 功能

- **账号授权（`login` / `logout`）**：支持扫码登录（自动刷新过期二维码）、手机号与验证码登录以及两步验证密码。账号会话由宿主按账号物理隔离在独立沙盒目录内，退登时通知服务端注销并清理本地会话数据。
- **单条消息解析（`resolve`）**：支持公开频道/群组消息链接、`/s/` 预览链接、私有频道 `/c/<id>/<msg>` 与论坛话题 `/c/<id>/<topic>/<msg>` 链接，解析视频、音频、动画、图片及通用文档附件。
- **频道与已保存消息浏览（`browse`）**：支持按频道或「已保存的消息」筛选媒体类型与关键词、分页浏览，并将条目提交至 Solen 批量预览；浏览公开频道时按 Telegram API 条款如实展示官方赞助消息。
- **断点续传与动态限速（`download` / `cleanup`）**：经 TDLib 拉取文件，支持跨进程刷新句柄续传、单条协作取消、宿主动态限速与代理热切换，落盘完成后自动释放 TDLib 内部缓存避免双份占盘。

## 凭据配置

按 [Telegram API 条款](https://core.telegram.org/api/terms)，本插件源码与默认值不包含任何硬编码测试凭据。使用前请在插件设置中填写你通过 [my.telegram.org](https://my.telegram.org) 申请的 `Telegram API ID` 与 `Telegram API Hash`（本地开发联调亦可通过环境变量 `SOLEN_TELEGRAM_API_ID` 与 `SOLEN_TELEGRAM_API_HASH` 覆盖）。

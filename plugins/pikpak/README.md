# PikPak 云离线

纯 Python 标准库实现的 PikPak 云离线连接器（`protocol: 3` / `provides.cloud`），零第三方依赖，供 Solen `0.9.0` 及更高版本的通用云离线引擎调用。

**插件 0.1.0 需要 Solen 0.9.0 或更高版本。** 仅通过官方设备授权流程（RFC 8628）登录用户本人账号，不经手账号密码，不规避服务端配额或传输限速。

## 核心能力

- **官方设备授权登录（`login` / `logout`）**：生成一次性授权二维码与浏览器确认链接（`https://mypikpak.com/drive/qr-login`），支持邮箱、手机号与 Google 登录授权；单账号槽隔离存储单次轮换的 `refresh_token` 与 `device_id`，公开账号元信息零令牌暴露。
- **自动令牌轮换与盾牌签名**：在单账号常驻多路复用会话内串行维护单次有效的 `refresh_token` 原子落盘刷新与按动作缓存的 `x-captcha-token` 链式 MD5 签名。
- **磁力、eD2k 与种子全协议离线（`cloud.offload` / `cloud.poll`）**：原生支持 `magnet:`、`ed2k://` 及本地 `.torrent` 文件（纯标准库 Bencode 精确提取原始 `info` 字典 SHA-1 转换提交），实时同步云端排队、进行中、暂停、完成与失败状态。
- **递归目录列举与 `GCID` 完整性校验（`cloud.files`）**：自动分页递归展开多文件目录树并净化相对路径，提取 40 位小写十六进制分块 SHA-1 `GCID` 供宿主落盘核验，兼容历史未完成离线分片无缝续传。
- **纯净原文件直链与任务清理（`cloud.link` / `cloud.cleanup`）**：经 `usage=FETCH` 取回 `web_content_link` 原文件短期直链（剥离私有 API 鉴权头避免 OSS/CDN `406` 拒绝），自动识别已移入回收站或已删除文件；本地校验通过后自动清理远端离线任务记录（可选同步清理云端文件以释放空间）。

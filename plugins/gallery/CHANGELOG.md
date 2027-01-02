# 更新日志

## [0.2.2] - 2027-01-02

- 修复 TUN / 代理环境下的 IPv4 与 IPv6 Fake-IP 及多 DNS 记录兼容：公网域名解析放行 `198.18.0.0/15`、`fc00::/18`、`2001::/32`、`2001:2::/48` 等 TUN Fake-IP 并多记录择优建连（裸 IP 字面量及回环/RFC1918 私网/云元数据重绑定仍严格拦截）；兼容 `https://` 代理并在传入空壳代理串（如 `http://`、`http://:0`）时安全回退直连。

## [0.2.1] - 2026-12-28

- 修正 SSRF 安全拦截错误分类：当主机名或 DNS 解析结果命中本地回环、保留域名或非公网 IP 时返回 `"other"` 并保留拦截原因，避免协议第 3 版下被误当作「不支持该链接格式」而静默退回普通链接。
- 为 Wikimedia Commons 单文件解析补齐 `HTTP 429`（`rate_limited`）限流友好错误提示，与分类分页接口保持一致。
- 精确化中/英文插件简介为 Wikimedia Commons 分类与文件（`Wikimedia Commons categories and files`），与实际认领的 `Category:` / `File:` 边界一致。

## [0.2.0] - 2026-12-24

- 升级至插件协议第 3 版（`protocol: 3`，`min_solen_version: "0.7.12"`），收敛为纯解析层 `provides.claims`。
- 实现 `claims.resolve_url`：粘贴 Wikimedia Commons 分类/单文件或 Podcast RSS / Atom / JSON Feed 链接后直接返回去重后的 `download` 批次下载列表。
- 迁出旧版插件管理 `browse` 覆层，保留 `resolve` 兼容单条与合集解析。

## [0.1.1] - 2026-12-20

- 补齐简/繁/英三语译文并优化 RSS / JSON Feed 媒体提取与去重。

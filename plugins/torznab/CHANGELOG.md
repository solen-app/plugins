# Changelog

## [0.2.0] - 2027-01-02
- 平滑升级为一体化开箱即用「磁力聚合搜索」插件（保留插件 ID `torznab` 兼容旧实例），声明 `provides.torrent.instances.presets` 内置 10 个公开高速 JSON 与 BT RSS 搜索源（Knaben、Torrents-CSV、ApiBay、Nyaa、Sukebei、DMHY、Mikan、Bangumi.moe、AcgnX、YTS）。
- 增强纯标准库防 XXE XML/RSS 解析器与 JSON 多驱动引擎：支持 `<nyaa:infoHash>`、人类可读体积解析、URL 路径 40 位哈希提取、Base32 磁力链转 Hex、全 `0` 占位哈希过滤及 YTS 多画质展开。
- 打磨自定义源与 Jackett 体验：支持 `kind: "auto"` 自动识别、Jackett `:9117` 与 `/results/torznab` 路径自动规范化、粘贴含 `?apikey=` 完整 URL 全链路凭据脱敏，以及 RSS/JSON/Torznab 探活与错 Key `<error code="100"/>` 精准诊断。
- 升级传输层 TUN Fake-IP 与代理兼容：支持 IPv4 `198.18.0.0/15` 与 IPv6 `fc00::/18`、`2001::/32`、`2001:2::/48` Fake-IP 多记录择优拨号，避免显式代理被本机 Fake-IP DNS 误杀，并将空壳系统代理串安全视作无代理直连。

## [0.1.1] - 2026-12-31
- 升级为 `multiplex` 常驻多路复用会话，补齐 `api` 必填约束、UTF-8 字节边界与控制字符安全清洗、云元数据 SSRF 拦截及扩展凭据脱敏。

## [0.1.0] - 2026-12-29
- 首发零内置站点 Torznab 标准协议搜索连接器，支持 `?t=caps` 实例校验、防 XXE XML 解析、Base32/Hex `infohash` 规范化与 `offset` 分页。

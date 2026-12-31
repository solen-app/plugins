# Changelog

## [0.1.1] - 2026-12-31
- 升级为 `multiplex` 常驻多路复用会话，补齐 `api` 必填约束、UTF-8 字节边界与控制字符安全清洗、云元数据 SSRF 拦截及扩展凭据脱敏。

## [0.1.0] - 2026-12-29
- 首发零内置站点 Torznab 标准协议搜索连接器，支持 `?t=caps` 实例校验、防 XXE XML 解析、Base32/Hex `infohash` 规范化与 `offset` 分页。

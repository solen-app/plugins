# Torznab 协议连接器

100% 零内置第三方站点的标准 [Torznab XML](https://torznab.github.io/spec-1.3-draft/) 协议连接器（`protocol: 3` / `provides.torrent`）。纯 Python 标准库实现，不内置任何具体索引站点地址，完全由用户自行添加或批量导入自建的 Prowlarr、Jackett 或 Bitmagnet 等标准 Torznab 聚合索引接口。

**插件 0.1.0 需要 Solen 0.9.0 或更高版本。**

## 添加自建实例

在 Solen 的种子源管理中逐条添加或按行批量导入自建 Torznab 接口：

- **Torznab 接口地址**：例如 `http://127.0.0.1:9696/1/api`（本机 Prowlarr）、`http://127.0.0.1:9117/api/v2.0/indexers/all/results/torznab/`（本机 Jackett）或 `https://torznab.example/api`。
- **实例名称（可选）**：留空时自动从 `?t=caps` 返回的 `<server title="..."/>` 提取。
- **API Key（可选）**：按需填写对应自建实例的访问密钥（报错与日志全量自动脱敏）。

## 协议与安全特性

- **XML 防护**：纯标准库 Expat 解析 `<caps>` 与 RSS 2.0 响应，显式拦截 `<!DOCTYPE` / `<!ENTITY` 与超深嵌套，防范 XXE 与实体膨胀攻击。
- **`infohash` 规范化**：自动从 `torznab:attr` 或 `magnet:?xt=urn:btih:...` 提取并统一转为 40 位小写十六进制（支持 32 位 Base32 BTIH 自动转换），并按 `infohash` 去重。
- **同源保护**：拒绝跨源重定向以防止 `apikey` 泄露，并在错误消息中全量脱敏凭据。

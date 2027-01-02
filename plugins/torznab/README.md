# 磁力聚合搜索（Magnet & Torznab Search）

纯 Python 标准库实现的一体化多源磁力聚合搜索引擎（`protocol: 3` / `provides.torrent`）。开箱内置 10 个支持真实关键词查询的主流公开 JSON 与 BT RSS 索引源，并兼容用户自定义添加标准 BT RSS 订阅源、JSON 搜索接口及自建 [Torznab XML](https://torznab.github.io/spec-1.3-draft/)（Prowlarr、Jackett、Bitmagnet）实例。

**插件 0.2.0 需要 Solen 0.9.0 或更高版本。**

## 开箱预置公开源

安装后即自动启用以下公开索引源（可在种子源管理中逐条启停或测速探活）：

| 预置 ID | 名称 | 驱动类型 | 接口地址 |
| :--- | :--- | :--- | :--- |
| `knaben` | Knaben 综合聚合 | `knaben` (POST JSON) | `https://api.knaben.org/v1` |
| `torrents-csv` | Torrents-CSV 开源索引 | `torrents_csv` (GET JSON) | `https://torrents-csv.com/service/search` |
| `apibay` | ApiBay 综合磁力 | `apibay` (GET JSON) | `https://apibay.org/q.php` |
| `nyaa` | Nyaa 动漫综合 | `rss` (`?page=rss&q=`) | `https://nyaa.si/?page=rss` |
| `sukebei` | Sukebei Nyaa | `rss` (`?page=rss&q=`) | `https://sukebei.nyaa.si/?page=rss` |
| `dmhy` | 动漫花园 DMHY | `rss` (`?keyword=`) | `https://share.dmhy.org/topics/rss/rss.xml` |
| `mikan` | 蜜柑计划 Mikan | `rss` (`?searchstr=`) | `https://mikanani.me/RSS/Search` |
| `bangumi-moe` | 萌番组 Bangumi.moe | `bangumi_moe` (POST JSON) | `https://bangumi.moe/api/v2/torrent/search` |
| `acgnx` | 末日动漫库 AcgnX | `rss` (`?keyword=`) | `https://share.acgnx.se/rss.xml` |
| `yts` | YTS 高清电影 | `yts` (GET JSON) | `https://yts.mx/api/v2/list_movies.json` |

## 添加自定义 RSS 与自建 Torznab 实例

在 Solen 的种子源管理中可按行批量导入（包括直接粘贴带 `?apikey=...` 的完整链接）或单条添加：

- **源协议类型（`kind`）**：默认 `auto` 自动识别 RSS、Torznab 与内置 JSON 协议，也可显式指定。
- **搜索接口地址（`api`）**：
  - 本机 Prowlarr：`http://127.0.0.1:9696/1/api`
  - 本机 Jackett：支持直接填写 `http://127.0.0.1:9117` 或 `http://127.0.0.1:9117/api/v2.0/indexers/all/results/torznab`（自动规范化补齐 `/api`）
  - 自定义 BT RSS：例如 `https://rss.example/feed.xml` 或带占位符 `https://rss.example/search.xml?term={q}`
- **API Key（可选）**：私有 Torznab 实例访问密钥（无论是独立填写还是内嵌于 URL 查询参数中，报错与日志均全链路自动脱敏）。

## 协议与安全特性

- **防 XXE 与有界解析**：全部 XML/RSS 走纯标准库 Expat 解析器并显式拒绝 `<!DOCTYPE` / `<!ENTITY` 与超深嵌套；JSON 严格校验结构与 `<= 8 MiB` 体积上限。
- **`infohash` 规范化与去重**：自动识别 40 位十六进制、32 位 RFC 4648 Base32 BTIH、`<nyaa:infoHash>`、内嵌 `magnet:` 链接与 `.torrent` 哈希路径，统一转为 40 位小写十六进制，过滤全 `0` 无效占位哈希并按种数择优去重。
- **TUN Fake-IP 与代理兼容**：原生支持 IPv4 `198.18.0.0/15` 及 IPv6 `fc00::/18`、`2001::/32`、`2001:2::/48` TUN Fake-IP 双栈择优连接，兼容显式 HTTP/HTTPS/SOCKS5 代理与空壳系统代理串回退直连，同时保持严格的云元数据与跨源重定向防护。

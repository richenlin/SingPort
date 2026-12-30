# 规则集

这些文件**不随仓库分发**：体积大、更新频繁，而且需要和内核版本对齐。
自定义的 `geo-ip` / `geo-site` 规则按标签引用本目录下的 `<tag>.srs`（标签以 `geoip-` / `geosite-` 开头，例如填写 `cn` 会引用 `geoip-cn.srs` / `geosite-cn.srs`）：

| 示例文件 | tag | 作用 |
| --- | --- | --- |
| `geosite-cn.srs` | `geosite-cn` | 常用国内域名 → 直连 |
| `geoip-cn.srs` | `geoip-cn` | 国内 IP 段 → 直连 |
| `geosite-ads.srs` | `geosite-ads` | 广告域名 → 拒绝 |

放置位置是数据目录下的 `data/rules/`（Windows 为 `%APPDATA%\Singport\data\rules\`，macOS 为 `~/Library/Application Support/Singport/data/rules/`）。
格式为 sing-box 的 binary rule-set（`.srs`），可自行用 `sing-box rule-set compile` 从 JSON 源文件生成。

规则引用的 `.srs` 缺失时连接会报错（`config_invalid`，点名缺失的标签）；内置设置不再注入任何隐藏 Geo 或广告路由。参考 [接入与分流统一设计方案](../../docs/access-and-routing-design.md) §6.1。

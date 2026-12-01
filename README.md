# geo-rules

自建统一 Geodata 同源规则库：从上游与 `custom/` 拉取规则后，在一次构建中同步编译输出 **sing-box `.srs`**、**Xray `.dat`** 与 **Shadowrocket `.list` / `DOMAIN-SET` / `.conf`**，彻底消除三端规则不一致。

## 分支与产物目录规范

- **`main` 分支**：纯文本配置与编译器源码（`sources.yaml`、`custom/`、`templates/`、`cmd/geobuild/`）
- **`release` 分支**：GitHub Actions 每次以 orphan commit 覆盖发布的最终产物（不膨胀仓库历史）：

```text
release/
├── manifest.json                   # Lite-Plus 面板同步入口（版本号、sha256、三端路径与条目数）
├── dat/
│   ├── geosite.dat                 # Xray 域名规则库
│   └── geoip.dat                   # Xray IP 规则库
├── mmdb/
│   └── Country.mmdb                # Shadowrocket / Clash 同源 GeoLite2-Country 数据库
├── srs/
│   ├── geosite/<code>.srs          # sing-box 域名规则集
│   └── geoip/<code>.srs            # sing-box IP 规则集
└── shadowrocket/
    ├── geosite/<code>.list         # Shadowrocket RULE-SET（DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD）
    ├── geoip/<code>.list           # Shadowrocket RULE-SET（IP-CIDR / IP-CIDR6，带 no-resolve）
    ├── domainset/<code>.txt        # Shadowrocket DOMAIN-SET（纯域名大列表，大幅降低 iOS 内存占用）
    └── conf/shadowrocket.conf      # 自动生成的完整 Shadowrocket 配置文件
```

## 三端一致性特性

1. **严格三端一致（`strict_parity: true`）**：统一剔除 Shadowrocket `RULE-SET` 不支持的 `regexp:` 正则规则，保证 `.srs` / `.dat` / Shadowrocket `.list` 匹配结果 100% 等价。
2. **父子域名剪枝 & CIDR 聚合**：自动裁剪被父后缀覆盖的冗余子域名，合并相邻/重叠的 IPv4 与 IPv6 CIDR，降低内存占用且保持匹配 100% 等价。
3. **冲突剔除（`exclude`）**：如 `cn` 自动排除 `ai`/`youtube`/`google`/`telegram` 等代理规则域名，防止“客户端命中代理发出，服务端却命中 `cn` 拒绝”的死区。

## 使用方法

1. 在 GitHub 创建公开仓库 `xiaoyonghaoe/geo-rules`，将本仓库推送至 `main` 分支；
2. GitHub Actions 会自动触发编译并发布至 `release` 分支（也可在 Actions 页面手动点击 `Run workflow`）；
3. 在 Lite-Plus 面板 **路由规则 → Geodata** 填写 `xiaoyonghaoe/geo-rules`（分支 `release`），点击 **保存并同步**；
4. Shadowrocket 直接订阅 `https://cdn.jsdelivr.net/gh/xiaoyonghaoe/geo-rules@release/shadowrocket/conf/shadowrocket.conf`（或从面板复制单条 `RULE-SET` / `DOMAIN-SET`）。

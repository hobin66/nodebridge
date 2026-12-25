# NodeBridge 节点桥

把 [Komari](https://github.com/komari-monitor/komari) 探针面板里的机器变成代理订阅节点：
在 Komari 之上增加 **sing-box 部署、直连/落地节点分桶、Clash 分流规则、自定义节点与订阅分发**。

实现说明：核心逻辑移植自 [hobin66/nodectl](https://github.com/hobin66/nodectl) 的 Go 代码
（链接解析/生成、订阅渲染、机场解析、sing-box 配置生成、Clash 模板与模块表），在 Go 侧无法复用的部分
（进程托管、证书、密钥）按 Komari 的模型重新设计：密钥在插件服务端生成，sing-box 进程由目标机的
systemd/OpenRC 托管，管理动作全部下发为幂等 shell 脚本经 `admin:exec` 执行。

## 架构一览

```
Komari 面板（本插件运行于此）
├── 状态存储（__storageDir__/state.json）
│     节点角色(未纳管/直连/落地)+协议配置+密钥、机场订阅与节点、自定义节点、Clash 设置
├── 订阅端点（token 鉴权）
│     /nodebridge/sub/clash      完整 Clash Meta 配置（含分流）
│     /nodebridge/sub/raw/1      直连代理列表（proxy-provider）
│     /nodebridge/sub/raw/2      落地代理列表（经中转拨号）
│     /nodebridge/sub/v2ray      Base64 订阅（直连+落地）
│     /nodebridge/sub/rules/direct        自定义直连规则
│     /nodebridge/sub/rules/proxy/<id>    自定义分流组规则
└── 脚本编排：admin:fileWrite 写脚本/配置 → admin:exec 执行
        │                │
        ▼                ▼
   目标机器（systemd/OpenRC）        目标机器
   sing-box（可选安装）              Komari agent（探针本体，不动）
```

## 功能

- **节点角色**：未纳管（仅监控）/ 直连（中转）/ 落地。安装 sing-box 与部署配置是两个独立动作，
  只有被指定为直连/落地的节点才会被部署（ImmortalWrt 等 init 不支持的节点请保持未纳管）。
- **17 种 sing-box 协议变体**：SS、HY2、TUIC、VLESS Reality、SOCKS5、Trojan、AnyTLS、
  VMess 族（TCP/WS/HTTP/QUIC/WS+TLS/HU+TLS）、VLESS-TLS 族、Trojan-TLS 族，端口/开关/SNI 可配，
  密钥服务端生成、「重置链接」一键轮换。
- **接管 nodectl 节点**：读取旧 agent 的 `protocols.json` 复用端口与密钥（客户端链接不变），
  停掉旧 `nodectl-agent` 服务后，部署本插件的 unit 接管同一个 sing-box。
- **机场订阅**：Clash YAML / Base64 双格式导入，1 分钟级定时同步（每 30 分钟），
  按节点名保留直连/落地分配，可选剔除无效占位节点。
- **自定义节点**：粘贴分享链接，分配直连/落地/屏蔽。
- **Clash 分流**：nodectl 同款模板（双 provider 链式、GeoIP/Geosite .mrs 规则集、DNS 策略联动），
  内置模块（Telegram/YouTube/Netflix/OpenAI 等）+ 预设一键切换 + 自定义模块/代理组/直连规则可视化编辑。
- **订阅响应头**：`profile-title`、`Content-Disposition`、`Subscription-Userinfo`
  （流量汇总在 Komari 节点对象含流量字段时可用，否则为 0）。

## 安装与使用

1. 打包：`npm install && npm run pack`，得到 `dist/nodebridge-<version>.zip`；
   或在填好 `komari.local.json`（面板地址+管理员 API Key）后用 `npm run plugin:install` 热安装。
2. 面板「插件管理」上传 zip（或执行安装命令），批准 `node / allowRoutes / allowSystemRPC` 权限并启用。
3. 插件配置里填「订阅 Token」与「公开访问基址」（如 `https://komari.example.com`，留空则按请求 Host 推导）。
4. 打开插件管理页：给目标节点设置角色 →「探测」→（可选）「安装 sing-box」→「部署」→「状态」确认。
5. 把 `/nodebridge/sub/clash?token=<Token>` 导入 Clash 客户端；把 `/nodebridge/sub/v2ray?token=<Token>` 导入 v2ray 系客户端。

## 开发

```sh
npm install
npm run typecheck   # 类型检查
npm test            # 单元测试（链接互转、订阅渲染、Clash 模板、脚本语法）
npm run pack        # 打包 dist/nodebridge-<version>.zip
npm run dev         # 热更新（需 komari.local.json 填面板地址与管理员 API Key，该文件被 gitignore，勿提交）
```

代码结构：

| 文件 | 内容 | nodectl 出处 |
|---|---|---|
| `src/lib/links.ts` | 链接 ↔ Clash 节点、重命名、IP 替换 | `internal/service/links.go`, `subscription.go` |
| `src/lib/singbox.ts` | sing-box 服务端配置 + 分享链接生成 + 密钥生成 | `internal/agent/singbox/*`, `internal/agent/links/*` |
| `src/lib/subscription.ts` | 直连/落地分桶、IP 策略、V2Ray 聚合 | `internal/service/subscription.go` |
| `src/lib/airport.ts` | 机场订阅拉取/解析/过滤 | `internal/service/airport.go` |
| `src/lib/clash.ts` + `src/data/clash-modules.json` | Clash 模板渲染、模块表、自定义规则 | `clash.go`, `clash_meta.tpl`, `clash_modules.tpl` |
| `src/lib/scripts.ts` | probe/install/deploy/status/remove shell 脚本 | 按 Komari exec 模型新写 |
| `src/lib/state.ts` | 插件状态模型（对应 nodectl SQLite 子集） | `internal/database/database.go` |
| `src/plugin.ts` | 路由、管理 API、定时同步、状态持久化 | — |

## 客户端兼容性说明（实测）

用 sing-box 官方二进制对 17 种协议逐项做了 `check` 与回环实连，全部可用。注意 Mihomo 系客户端
**原生导入分享链接**时，其内置转换器会丢弃 TUIC / VMess+TLS / VLESS+TLS 链接的 insecure 类参数，
导致这几类自签节点在 Mihomo 里证书校验失败（链接参数怎么写都绕不过去，是转换器侧限制）。

- Clash/Mihomo 用户：请使用本插件生成的 **Clash YAML 订阅**（`/nodebridge/sub/clash`），
  其中 `skip-cert-verify` 已正确映射，不要用「原始链接导入」聚合自签节点。
- sing-box / v2rayN 系客户端：V2Ray Base64 订阅与原始链接均可直接使用。
- 落地节点经中转拨号（dialer-proxy）：UDP 系落地协议（HY2/TUIC/Reality 等）经 TCP 型中转时可用性不保证，落地优先选 SS/VMess/Trojan。

## 不做什么（与 nodectl 的差异）

- 机场批量测速（依赖 Mihomo 内核）、Cloudflare Tunnel/优选 IP、Telegram 机器人：不移植。
  在线状态、流量图、离线告警、探针类功能由 Komari 本体承担。
- 不再需要 nodectl-agent：没有常驻管理进程，配置变更通过脚本下发、由 init 系统托管 sing-box。
- ImmortalWrt（procd）等非 systemd/OpenRC 节点保持未纳管。

## 权限说明

manifest 声明 `node`（Node 兼容模块，用于 `__storageDir__` 文件存储）、
`allowRoutes`（订阅与管理路由）、`allowSystemRPC`（以管理员身份调 Komari RPC，
含在 agent 上 exec 与读写文件）。不申请在 Komari 服务器上执行子进程（`allowExec`）、
不监听额外端口、不对插件目录外文件开放访问。

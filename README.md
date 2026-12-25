# NodeBridge 节点桥

把 [Komari](https://github.com/komari-monitor/komari) 探针面板里的机器变成代理订阅节点：
在 Komari 之上增加 **sing-box 部署、直连/落地节点分桶、Clash 分流规则、自定义节点与订阅分发**。

设计取向是「轻托管」：插件不做常驻管理进程，只负责生成配置与下发脚本，
sing-box 的进程托管交给目标机器的 systemd / OpenRC。
节点是否安装 sing-box 完全可选——未纳管的节点只起探针作用。

## 架构一览

```
Komari 面板（本插件运行于此）
├── 状态存储：节点角色(未纳管/直连/落地)、协议与端口、密钥、机场订阅、自定义节点、分流规则
├── 订阅渲染：/nodebridge/sub/clash、/nodebridge/sub/v2ray（token 鉴权，客户端直连）
├── Clash 模板：proxy-providers 分直连/落地两组，落地组 dialer-proxy 中转实现链式
└── 脚本编排：admin:fileWrite 写脚本+配置 → admin:exec 执行 → 轮询结果
        │                │
        ▼                ▼
   目标机器（systemd/OpenRC）        目标机器
   sing-box（可选安装）              Komari agent（探针本体，不动）
```

## 当前状态：Spike（能力验证）

`src/plugin.ts` 目前是一个自检实现，验证三件后续开发依赖的能力：

1. 插件内 `server.call("admin:exec", { wait_seconds })` 能否同步在 agent 上跑命令
   （即是否绕过 HTTP 调用方的 Step-Up 校验）；
2. `admin:fileWrite` / `admin:fileRead` 往真实节点写读小文件；
3. 带 token 的公开路由 `/nodebridge/sub/clash` 能否被未登录的客户端（curl）访问。

验证方法：安装插件 → 在插件配置里填订阅 Token → 打开管理页填节点 UUID 运行自检；
或直接 `curl "https://<komari>/nodebridge/sub/clash?token=<token>"`。

## 开发

```sh
npm install
npm run typecheck   # 类型检查
npm run pack        # 打包 dist/nodebridge-<version>.zip，可在面板手动上传安装
npm run dev         # 热更新（需 komari.local.json 填面板地址与管理员 API Key，该文件被 gitignore，勿提交）
```

正式安装：面板「插件管理」上传 `dist/*.zip`，批准权限后启用。

## 路线图

- [x] 脚手架 + Spike 三项能力验证
- [ ] MVP：状态模型、自定义节点、机场订阅导入与直连/落地分配、Clash/V2Ray 订阅渲染
- [ ] Clash 分流：内置模块、自定义分流组、直连规则、规则集 endpoint
- [ ] 节点部署：probe → 安装 sing-box（可选）→ 部署/更新配置 → 状态回读；接管已有 nodectl 节点（读 `protocols.json` 复用端口与密钥）
- [ ] 流量阈值自动剔除（复用 Komari 节点流量数据）
- 不做：机场批量测速（用 Komari ping 近似）、Cloudflare Tunnel/优选、Telegram 机器人、ImmortalWrt 类节点部署

## 权限说明

插件在 manifest 中声明：`node`（Node 兼容模块，用于 `__storageDir__` 文件存储）、
`allowRoutes`（订阅与管理路由）、`allowSystemRPC`（以管理员身份调 Komari RPC，
含在 agent 上 exec 与读写文件）。不申请在 Komari 服务器上执行子进程（`allowExec`）、
不对插件目录外文件开放访问。

/**
 * Clash Meta config rendering, ported from nodectl:
 * - internal/service/clash.go        (module model, ParseCustomRules, emoji icons)
 * - internal/service/clash_meta.tpl  (the rendered template structure)
 * - internal/service/clash_modules.tpl -> src/data/clash-modules.json (verbatim copy)
 *
 * URL scheme changes /nodebridge/sub/... replace nodectl's /sub/... and the
 * relay/exit double-swap quirk in nodectl's handler is unwound (same result):
 * relay provider = raw/1 (direct), landing provider = raw/2 (dialed through
 * the relay group via override.dialer-proxy).
 */
import modulesJson from "../data/clash-modules.json" with { type: "json" };
import type { ClashModuleDef, CustomProxyRule, NodeBridgeState } from "./state.js";

export interface ClashModuleCatalog {
  modules: ClashModuleDef[];
  presets: { name: string; desc: string; modules: string[] }[];
}

export function loadModuleCatalog(): ClashModuleCatalog {
  const raw = modulesJson as unknown as ClashModuleCatalog;
  return {
    modules: Array.isArray(raw.modules) ? raw.modules : [],
    presets: Array.isArray(raw.presets) ? raw.presets : [],
  };
}

export function resolveActiveModules(state: NodeBridgeState): ClashModuleDef[] {
  const active = new Set(state.clash.activeModules);
  const all = [...loadModuleCatalog().modules, ...state.clash.customModules];
  return all.filter((m) => active.has(m.name));
}

// ---------------------------------------------------------------------------
// Custom rule parsing (clash.go ParseCustomRules / isIPOrCIDR)
// ---------------------------------------------------------------------------

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const CIDR_RE = /^[\da-fA-F:.]+\/\d{1,3}$/;

export function isIpOrCidr(s: string): boolean {
  const v = s.trim();
  if (CIDR_RE.test(v) && (v.includes(".") || v.includes(":"))) {
    const [ip, prefix] = v.split("/");
    const bits = parseInt(prefix, 10);
    if (Number.isNaN(bits)) return false;
    if (ip.includes(":")) return bits >= 0 && bits <= 128;
    return bits >= 0 && bits <= 32 && IPV4_RE.test(ip);
  }
  if (IPV4_RE.test(v)) return v.split(".").every((o) => parseInt(o, 10) <= 255);
  // Bare IPv6 literal heuristic (mirrors Go net.ParseIP acceptance).
  return v.includes(":") && /^[0-9a-fA-F:]+$/.test(v);
}

export function parseCustomRules(raw: string): string {
  const result: string[] = [];
  for (const rawLine of raw.split("\r\n").join("\n").split("\n")) {
    let line = rawLine.trim();
    if (line === "" || line.startsWith("#") || line.startsWith("//")) continue;
    if (line.includes(",")) {
      // Full classical rule written by the user: pass through untouched.
      result.push(line);
      continue;
    }
    const schemeIdx = line.indexOf("://");
    if (schemeIdx !== -1) line = line.slice(schemeIdx + 3);
    if (isIpOrCidr(line)) {
      if (!line.includes("/")) line += line.includes(":") ? "/128" : "/32";
      result.push(line.includes(":") ? `IP-CIDR6,${line}` : `IP-CIDR,${line}`);
      continue;
    }
    // Looks like an IP literal but is not a valid one (e.g. 999.1.1.1): drop
    // the line instead of emitting a never-matching DOMAIN-SUFFIX rule.
    if (/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(line)) continue;
    const slash = line.indexOf("/");
    if (slash !== -1) line = line.slice(0, slash);
    if (line.startsWith("*.")) line = line.slice(2);
    if (!/^[A-Za-z0-9_.\-]+$/.test(line) || line.startsWith(".") || line.endsWith(".")) continue;
    result.push(`DOMAIN-SUFFIX,${line}`);
  }
  return result.join("\n");
}

// ---------------------------------------------------------------------------
// Emoji icon URLs (clash.go getEmojiURL)
// ---------------------------------------------------------------------------

const EMOJI_URLS: Record<string, string> = {
  "🎯": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f3af.svg",
  "🤖": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f916.svg",
  "🍎": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f34e.svg",
  "📺": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f4fa.svg",
  "🎮": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f3ae.svg",
  "✈️": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/2708.svg",
  "🌍": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f30d.svg",
  "🏠": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f3e0.svg",
  "💬": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f4ac.svg",
  "🎬": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f3ac.svg",
  "📚": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f4da.svg",
  "💼": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f4bc.svg",
  "🛒": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f6d2.svg",
  "💳": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f4b3.svg",
  "🔒": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f512.svg",
  "☁️": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/2601.svg",
  "⚡": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/26a1.svg",
  "🔥": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f525.svg",
  "🚀": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f680.svg",
  "🐱": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f431.svg",
  "🐶": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f436.svg",
  "🐼": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f43c.svg",
  "🌐": "https://cdnjs.cloudflare.com/ajax/libs/twemoji/14.0.2/svg/1f310.svg",
};

export function getEmojiURL(icon: string): string {
  return EMOJI_URLS[icon] ?? icon;
}

// ---------------------------------------------------------------------------
// Full Clash config rendering (clash_meta.tpl)
// ---------------------------------------------------------------------------

export interface RenderOptions {
  baseUrl: string;
  token: string;
}

export function validCustomProxyRules(state: NodeBridgeState): CustomProxyRule[] {
  return state.clash.customProxyRules
    .filter((p) => parseCustomRules(p.content).trim() !== "")
    .map((p) => ({ ...p, icon: p.icon ? getEmojiURL(p.icon) : p.icon }));
}

/**
 * Group/module names flow into YAML keys, rule targets and file paths.
 * Strip every character that would corrupt one of those contexts
 * (commas split rules, ':'/'#' break YAML, quotes break scalars, '/'
 * escapes the rules directory). Applied consistently at render time so
 * group name, provider key and rule target always match.
 */
export function sanitizeGroupName(name: string): string {
  const cleaned = name
    .replace(/[,\:#[\]{}"'\\\u0000-\u001f]/g, "_")
    .replace(/\//g, "_")
    .trim()
    .replace(/^[-_ ]+/, "")
    .trim();
  return cleaned || "未命名组";
}

/** JSON string escaping is valid YAML double-quoted scalar syntax. */
function yamlDQ(s: string): string {
  return JSON.stringify(s);
}

export function renderClashConfig(state: NodeBridgeState, opts: RenderOptions): string {
  const { baseUrl, token } = opts;
  const relayUrl = `${baseUrl}/nodebridge/sub/raw/1?token=${token}`;
  const exitUrl = `${baseUrl}/nodebridge/sub/raw/2?token=${token}`;
  const activeModules = resolveActiveModules(state);
  const customProxies = validCustomProxyRules(state);

  const dnsPolicyList = ["CN_域"];
  for (const m of activeModules) {
    // Only reference rule-sets that will actually be generated below.
    if (m.name === "Apple" && m.domain_url) dnsPolicyList.push("Apple_域");
    if (m.name === "Microsoft" && m.domain_url) dnsPolicyList.push("Microsoft_域");
  }
  const dnsPolicyStr = dnsPolicyList.join(",");

  // fake-ip-filter may only reference defined rule-sets.
  const fakeIpFilterLines = [
    `    - "RULE-SET:CN_域"`,
    `    - "RULE-SET:Private_域"`,
    ...(activeModules.some((m) => m.name === "GoogleFCM" && m.domain_url)
      ? [`    - "RULE-SET:GoogleFCM_域"`]
      : []),
  ].join("\n");

  const proxiesInterval = state.settings.proxiesInterval || 3600;
  const rulesInterval = state.settings.rulesInterval || 300;
  const publicRulesInterval = Math.max(86400, state.settings.publicRulesInterval || 86400);

  const L: string[] = [];
  L.push(`mixed-port: 7890
redir-port: 7891
tproxy-port: 1536
ipv6: true
mode: Rule
allow-lan: true
disable-keep-alive: true
geodata-mode: true
geo-auto-update: true
geo-update-interval: 24
geox-url:
  asn: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb"
experimental:
  http-headers:
    request:
      - name: "User-Agent"
        value: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Mobile Safari/537.36"
      - name: "Accept-Language"
        value: "en-US,en;q=0.9"
unified-delay: true
tcp-concurrent: true
log-level: silent
find-process-mode: always

# NodeBridge 订阅 — 直连/落地双 provider；落地通过 dialer-proxy 走中转
proxy-providers:
  中转机场:
    type: http
    interval: ${proxiesInterval}
    url: "${relayUrl}"
    path: ./proxy_providers/clash-node.yaml
    health-check:
      enable: true
      url: https://www.gstatic.com/generate_204
      interval: 300
  落地机场:
    type: http
    interval: ${proxiesInterval}
    url: "${exitUrl}"
    path: ./proxy_providers/exit.yaml
    health-check:
      enable: true
      url: https://www.gstatic.com/generate_204
      interval: 300
    override:
      dialer-proxy: '💠 中转选择'
      skip-proxy: false

profile:
  store-selected: true
  store-fake-ip: true

sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
    TLS:
      ports: [443, 5228, 8443]
    QUIC:
      ports: [443, 8443]
  force-domain:
    - "+.v2ex.com"
  skip-domain:
    - "Mijia Cloud"

tun:
  enable: false
  device: Meta
  stack: mixed
  dns-hijack:
    - any:53
    - tcp://any:53
  udp-timeout: 300
  auto-route: true
  strict-route: true
  auto-redirect: false
  auto-detect-interface: true

dns:
  enable: true
  ipv6: true
  listen: 0.0.0.0:1053
  enhanced-mode: fake-ip
  fake-ip-range: 172.20.0.1/16
  fake-ip-filter:
${fakeIpFilterLines}
    - "+.3gppnetwork.org"
    - "+.xtracloud.net"
  direct-nameserver:
    - https://doh.pub/dns-query#🇨🇳 大陆&h3=false
    - https://dns.alidns.com/dns-query#🇨🇳 大陆&h3=true
  proxy-server-nameserver:
    - https://doh.pub/dns-query#🇨🇳 大陆&h3=false
    - https://dns.alidns.com/dns-query#🇨🇳 大陆&h3=true
  nameserver-policy:
    "RULE-SET:${dnsPolicyStr}":
       - https://doh.pub/dns-query#🇨🇳 大陆&h3=false
       - https://dns.alidns.com/dns-query#🇨🇳 大陆&h3=true
  nameserver:
    - https://dns.google/dns-query#DNS连接&h3=true
    - https://cloudflare-dns.com/dns-query#DNS连接&h3=true

proxies:
    - {name: 🇨🇳 大陆, type: direct, udp: true}
    - {name: ⛔️ 拒绝连接, type: reject}
    - {name: 🌐 DNS_Hijack, type: dns}

proxy_groups: &proxy_groups
  type: select
  proxies:
    - 总模式
    - 🇨🇳 大陆
    - ⛔️ 拒绝连接
  use:
    - 中转机场
    - 落地机场

proxy-groups:
  - name: 总模式
    icon: "https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/icon/All.svg"
    type: select
    proxies:
      - 🇨🇳 大陆
    use:
      - 中转机场
      - 落地机场

  - name: '💠 中转选择'
    type: select
    use:
      - 中转机场

  - name: 订阅更新
    icon: "https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/icon/Update.svg"
    type: select
    proxies:
      - 🇨🇳 大陆
      - 总模式
`);

  for (const m of activeModules) {
    if (m.type === "reject") continue;
    const mn = sanitizeGroupName(m.name);
    L.push(`  - name: ${yamlDQ(mn)}`);
    if (m.icon) L.push(`    icon: ${yamlDQ(getEmojiURL(m.icon))}`);
    L.push(`    <<: *proxy_groups`);
  }

  L.push(`  - name: DNS连接
    icon: "https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/icon/DNS.svg"
    <<: *proxy_groups

  - name: 漏网之鱼
    icon: "https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/icon/HBASE-copy.svg"
    <<: *proxy_groups
`);

  for (const p of customProxies) {
    const icon = p.icon || "https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/icon/User.svg";
    const pn = sanitizeGroupName(p.name);
    L.push(`  - name: ${yamlDQ(pn)}
    icon: ${yamlDQ(icon)}
    <<: *proxy_groups
`);
  }

  L.push(`rule-anchor:
  Local: &Local
    {type: file, behavior: classical, format: text}
  Classical: &Classical
    {type: http, behavior: classical, format: text, interval: ${publicRulesInterval}}
  IPCIDR: &IPCIDR
    {type: http, behavior: ipcidr, format: mrs, interval: ${publicRulesInterval}}
  Domain: &Domain
    {type: http, behavior: domain, format: mrs, interval: ${publicRulesInterval}}

rule-providers:
  我的直连规则:
    <<: *Classical
    interval: ${rulesInterval}
    url: "${baseUrl}/nodebridge/sub/rules/direct?token=${token}"
    path: ./rules/direct.list
`);

  for (const p of customProxies) {
    const pn = sanitizeGroupName(p.name);
    L.push(`  ${yamlDQ(`${pn}_自定义分流`)}:
    <<: *Classical
    interval: ${rulesInterval}
    url: "${baseUrl}/nodebridge/sub/rules/proxy?id=${p.id}&token=${token}"
    path: ./rules/${pn}_Custom.list
`);
  }

  L.push(`  WebRTC_端/域:
    <<: *Classical
    path: ./rules/WebRTC.list
    url: "https://cdn.jsdelivr.net/gh/GitMetaio/Surfing@rm/Home/rules/WebRTC.list"

  CN_IP:
    <<: *IPCIDR
    path: ./rules/CN_IP.mrs
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs"
  CN_域:
    <<: *Domain
    path: ./rules/CN_域.mrs
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs"

  Private_域:
    <<: *Domain
    path: ./rules/LAN.mrs
    url: "https://cdn.jsdelivr.net/gh/GitMetaio/rule@master/rule/Clash/Lan/Lan_OCD_Domain.mrs"
  Private_IP:
    <<: *IPCIDR
    path: ./rules/Private_IP.mrs
    url: "https://cdn.jsdelivr.net/gh/GitMetaio/rule@master/rule/Clash/Lan/Lan_OCD_IP.mrs"
`);

  for (const m of activeModules) {
    const mn = sanitizeGroupName(m.name);
    if (m.domain_url) {
      L.push(`  ${yamlDQ(`${mn}_域`)}:
    <<: *Domain
    path: ./rules/${mn}_Domain.mrs
    url: ${yamlDQ(m.domain_url)}
`);
    }
    if (m.ip_url) {
      L.push(`  ${yamlDQ(`${mn}_IP`)}:
    <<: *IPCIDR
    path: ./rules/${mn}_IP.mrs
    url: ${yamlDQ(m.ip_url)}
`);
    }
    if (m.url) {
      L.push(`  ${yamlDQ(`${mn}_用户自定义`)}:
    <<: *Classical
    interval: ${rulesInterval}
    path: ./rules/${mn}_User_Custom.yaml
    url: ${yamlDQ(m.url)}
`);
    }
  }

  L.push(`rules:
  - RULE-SET,我的直连规则,🇨🇳 大陆
  - RULE-SET,WebRTC_端/域,⛔️ 拒绝连接
`);

  for (const m of activeModules) {
    if (m.type !== "reject") continue;
    const mn = sanitizeGroupName(m.name);
    for (const rule of m.extra_rules ?? []) L.push(`  - ${rule},⛔️ 拒绝连接`);
    if (m.domain_url) L.push(`  - RULE-SET,${mn}_域,⛔️ 拒绝连接`);
    if (m.ip_url) L.push(`  - RULE-SET,${mn}_IP,⛔️ 拒绝连接`);
    if (m.url) L.push(`  - RULE-SET,${mn}_用户自定义,⛔️ 拒绝连接`);
  }

  for (const p of customProxies) {
    const pn = sanitizeGroupName(p.name);
    L.push(`  - RULE-SET,${pn}_自定义分流,${pn}`);
  }

  L.push(`  - DST-PORT,53,🌐 DNS_Hijack
  - DST-PORT,853,DNS连接
`);

  for (const m of activeModules) {
    if (m.type === "reject") continue;
    const mn = sanitizeGroupName(m.name);
    for (const rule of m.extra_rules ?? []) L.push(`  - ${rule},${mn}`);
    if (m.domain_url) L.push(`  - RULE-SET,${mn}_域,${mn}`);
    if (m.ip_url) L.push(`  - RULE-SET,${mn}_IP,${mn}`);
    if (m.url) L.push(`  - RULE-SET,${mn}_用户自定义,${mn}`);
  }

  L.push(`  - DOMAIN,browserleaks.com,漏网之鱼
  - RULE-SET,CN_域,🇨🇳 大陆
  - RULE-SET,CN_IP,🇨🇳 大陆
  - RULE-SET,Private_域,🇨🇳 大陆
  - RULE-SET,Private_IP,🇨🇳 大陆
  - MATCH,漏网之鱼
`);

  // Match nodectl's post-processing: strip trailing spaces, collapse 3+ newlines.
  return L.join("\n")
    .replace(/[ \t]+$/gm, "")
    .replace(/(\r?\n){3,}/g, "\n\n");
}

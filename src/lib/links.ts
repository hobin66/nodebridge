/**
 * Share-link <-> Clash node conversion, ported from nodectl
 * internal/service/links.go (ParseLinkToClashNode et al.) and
 * internal/service/custom_nodes.go (protocol/name detection),
 * internal/service/subscription.go (RenameNodeLink / ReplaceLinkIP).
 *
 * The TS ClashNode uses camelCase fields; clashNodeToYaml() maps them to the
 * YAML key names/order of the Go struct so rendered subscriptions match.
 */

export interface ClashNode {
  name: string;
  type: string;
  server: string;
  port: number;
  username?: string;
  password?: string;
  uuid?: string;
  cipher?: string;
  alterId?: number;
  network?: string;
  udp?: boolean;
  tls?: boolean;
  skipCertVerify?: boolean;
  servername?: string;
  sni?: string;
  alpn?: string[];
  flow?: string;
  packetEncoding?: string;
  clientFingerprint?: string;
  plugin?: string;
  pluginOpts?: Record<string, unknown>;
  wsOpts?: Record<string, unknown>;
  httpOpts?: Record<string, unknown>;
  grpcOpts?: Record<string, unknown>;
  realityOpts?: Record<string, unknown>;
  up?: number;
  down?: number;
  obfs?: string;
  obfsPassword?: string;
  congestionController?: string;
  udpRelayMode?: string;
  reduceRtt?: boolean;
  protocol?: string;
  protocolParam?: string;
  obfsParam?: string;
  authStr?: string;
}

type YamlMap = Record<string, unknown>;

/** Ordered YAML mapping mirroring the Go ClashNode struct (omitempty semantics). */
export function clashNodeToYaml(node: ClashNode): YamlMap {
  const out: YamlMap = {};
  const put = (key: string, value: unknown) => {
    if (value === undefined || value === "" || value === false) return;
    if (Array.isArray(value) && value.length === 0) return;
    out[key] = value;
  };
  out.name = node.name;
  out.type = node.type;
  out.server = node.server;
  out.port = node.port;
  put("username", node.username);
  put("password", node.password);
  put("uuid", node.uuid);
  put("cipher", node.cipher);
  if (node.alterId !== undefined) out.alterId = node.alterId;
  put("network", node.network);
  put("udp", node.udp);
  put("tls", node.tls);
  put("skip-cert-verify", node.skipCertVerify);
  put("servername", node.servername);
  put("sni", node.sni);
  put("alpn", node.alpn);
  put("flow", node.flow);
  put("packet-encoding", node.packetEncoding);
  put("client-fingerprint", node.clientFingerprint);
  put("plugin", node.plugin);
  put("plugin-opts", node.pluginOpts);
  put("ws-opts", node.wsOpts);
  put("http-opts", node.httpOpts);
  put("grpc-opts", node.grpcOpts);
  put("reality-opts", node.realityOpts);
  if (node.up) out.up = node.up;
  if (node.down) out.down = node.down;
  put("obfs", node.obfs);
  put("obfs-password", node.obfsPassword);
  put("congestion-controller", node.congestionController);
  put("udp-relay-mode", node.udpRelayMode);
  put("reduce-rtt", node.reduceRtt);
  put("protocol", node.protocol);
  put("protocol-param", node.protocolParam);
  put("obfs-param", node.obfsParam);
  put("auth-str", node.authStr);
  return out;
}

// ---------------------------------------------------------------------------
// Helpers (links.go §2)
// ---------------------------------------------------------------------------

export function parseBool(v: string | null | undefined): boolean {
  const s = (v ?? "").trim().toLowerCase();
  return s === "1" || s === "true" || s === "yes" || s === "on";
}

export function parsePortInt(v: unknown): number {
  if (typeof v === "number") return Math.trunc(v);
  if (typeof v === "string") return parseInt(v, 10) || 0;
  return 0;
}

const B64_REVERSE = new Map<string, number>();
"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".split("").forEach((c, i) => B64_REVERSE.set(c, i));
"-_".split("").forEach((c, i) => B64_REVERSE.set(c, 62 + i));

/** Tolerant base64 decode (url-safe or std, missing padding) -> utf8 string. */
export function safeBase64Decode(str: string): string {
  const clean = str.replace(/[^A-Za-z0-9+/=_-]/g, "");
  if (!clean) return "";
  let acc = 0;
  let bits = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    if (ch === "=") break;
    const val = B64_REVERSE.get(ch);
    if (val === undefined) return "";
    acc = (acc << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
    }
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(bytes));
  } catch {
    return "";
  }
}

export function detectLinkNodeName(link: string): string {
  const trimmed = link.trim();
  if (!trimmed) return "unknown";
  try {
    const u = new URL(trimmed);
    const name = decodeURIComponent(u.hash.replace(/^#/, "")).trim();
    if (name) return name;
  } catch {
    /* fall through */
  }
  return "unknown";
}

/** custom_nodes.go DetectProtocolFromLink */
export function detectProtocolFromLink(link: string): string {
  const lower = link.trim().toLowerCase();
  if (lower.startsWith("vmess://")) return "vmess";
  if (lower.startsWith("vless://")) return "vless";
  if (lower.startsWith("trojan://")) return "trojan";
  if (lower.startsWith("ss://")) return "ss";
  if (lower.startsWith("ssr://")) return "ssr";
  if (lower.startsWith("hy2://") || lower.startsWith("hysteria2://")) return "hysteria2";
  if (lower.startsWith("hy://") || lower.startsWith("hysteria://")) return "hysteria";
  if (lower.startsWith("tuic://")) return "tuic";
  if (lower.startsWith("socks5://")) return "socks5";
  if (lower.startsWith("anytls://")) return "anytls";
  if (lower.startsWith("https://") || lower.startsWith("http://")) return "http";
  return "unknown";
}

export function detectNameFromLink(link: string): string {
  const name = detectLinkNodeName(link);
  return name === "" || name === "unknown" ? "自定义节点" : name;
}

function tryUrl(link: string): URL | null {
  try {
    return new URL(link);
  } catch {
    return null;
  }
}

function q(u: URL, key: string): string {
  return u.searchParams.get(key) ?? "";
}

function fragName(u: URL, suffix: string): string {
  let name = "";
  try {
    name = decodeURIComponent(u.hash.replace(/^#/, ""));
  } catch {
    name = u.hash.replace(/^#/, "");
  }
  return name + suffix;
}

// ---------------------------------------------------------------------------
// ParseLinkToClashNode (links.go §3, branches [1]-[10])
// ---------------------------------------------------------------------------

export function parseLinkToClashNode(link: string, nameSuffix = ""): ClashNode | null {
  const trimmed = link.trim();
  if (!trimmed) return null;
  const lower = trimmed.toLowerCase();

  // [1] VMess (base64 JSON)
  if (lower.startsWith("vmess://")) {
    const body = safeBase64Decode(trimmed.slice(8));
    if (!body) return null;
    let vj: Record<string, unknown>;
    try {
      vj = JSON.parse(body) as Record<string, unknown>;
    } catch {
      return null;
    }
    const str = (k: string) => (typeof vj[k] === "string" ? (vj[k] as string) : "");
    const hostRaw = vj.host;
    const hostStr = Array.isArray(hostRaw) ? String(hostRaw[0] ?? "") : typeof hostRaw === "string" ? hostRaw : "";
    const net = str("net") || "tcp";
    const node: ClashNode = {
      name: str("ps") + nameSuffix,
      type: "vmess",
      server: str("add"),
      port: parsePortInt(vj.port),
      uuid: str("id"),
      alterId: parsePortInt(vj.aid),
      cipher: str("scy") || "auto",
      network: net,
      servername: str("sni") || undefined,
      clientFingerprint: str("fp") || undefined,
      udp: true,
    };
    if (str("tls") === "tls") node.tls = true;
    if (vj.allowInsecure === true) node.skipCertVerify = true;
    if (str("alpn")) node.alpn = str("alpn").split(",");
    if (net === "quic" && node.tls && !node.alpn) node.alpn = ["h3"];
    if (net === "ws") {
      node.wsOpts = { path: str("path") };
      if (hostStr) node.wsOpts.headers = { Host: hostStr };
    } else if (net === "grpc") {
      node.grpcOpts = { "grpc-service-name": str("path") };
    } else if (net === "httpupgrade") {
      node.network = "ws";
      node.wsOpts = { path: str("path"), "v2ray-http-upgrade": true };
      if (hostStr) node.wsOpts.headers = { Host: hostStr };
    } else if (net === "http") {
      node.httpOpts = { path: [str("path")] };
      if (hostStr) node.httpOpts.headers = { Host: [hostStr] };
    }
    return node;
  }

  // [2] Trojan
  if (lower.startsWith("trojan://")) {
    const u = tryUrl(trimmed);
    if (!u) return null;
    const pass = u.password || u.username;
    const node: ClashNode = {
      name: fragName(u, nameSuffix),
      type: "trojan",
      server: u.hostname,
      port: parsePortInt(u.port),
      password: decodeURIComponentSafe(pass),
      udp: true,
      sni: q(u, "sni") || q(u, "peer") || undefined,
      clientFingerprint: q(u, "fp") || undefined,
      network: q(u, "type") || undefined,
    };
    if (parseBool(q(u, "allowInsecure"))) node.skipCertVerify = true;
    if (q(u, "alpn")) node.alpn = q(u, "alpn").split(",");
    if (node.network === "ws") {
      node.wsOpts = { path: q(u, "path") };
      if (q(u, "host")) node.wsOpts.headers = { Host: q(u, "host") };
    } else if (node.network === "grpc") {
      node.grpcOpts = { "grpc-service-name": q(u, "serviceName") };
    } else if (node.network === "httpupgrade") {
      node.network = "ws";
      node.wsOpts = { path: q(u, "path"), "v2ray-http-upgrade": true };
      if (q(u, "host")) node.wsOpts.headers = { Host: q(u, "host") };
    }
    return node;
  }

  // [3] SSR
  if (lower.startsWith("ssr://")) {
    const decoded = safeBase64Decode(trimmed.slice(6));
    if (!decoded) return null;
    const [mainPart, queryPart = ""] = decoded.split("/?", 2);
    const params = mainPart.split(":");
    if (params.length < 6) return null;
    const port = parsePortInt(params[1]);
    const query = new URLSearchParams(queryPart);
    const node: ClashNode = {
      name: "",
      type: "ssr",
      server: params[0],
      port,
      protocol: params[2],
      cipher: params[3],
      obfs: params[4],
      password: safeBase64Decode(params[5]),
      udp: true,
    };
    if (query.get("obfsparam")) node.obfsParam = safeBase64Decode(query.get("obfsparam")!);
    if (query.get("protoparam")) node.protocolParam = safeBase64Decode(query.get("protoparam")!);
    if (query.get("remarks")) node.name = safeBase64Decode(query.get("remarks")!) + nameSuffix;
    if (!node.name) node.name = `${node.server}:${port}${nameSuffix}`;
    return node;
  }

  // [4] VLESS
  if (lower.startsWith("vless://")) {
    const u = tryUrl(trimmed);
    if (!u) return null;
    const security = q(u, "security");
    const node: ClashNode = {
      name: fragName(u, nameSuffix),
      type: "vless",
      server: u.hostname,
      port: parsePortInt(u.port),
      uuid: decodeURIComponentSafe(u.username),
      udp: true,
      network: q(u, "type") || undefined,
      servername: q(u, "sni") || undefined,
    };
    if (q(u, "flow")) node.flow = q(u, "flow");
    if (q(u, "packetEncoding")) node.packetEncoding = q(u, "packetEncoding");
    if (q(u, "alpn")) node.alpn = q(u, "alpn").split(",");
    if (security === "tls" || security === "reality") node.tls = true;
    if (parseBool(q(u, "allowInsecure"))) node.skipCertVerify = true;
    if (security === "reality") {
      node.realityOpts = { "public-key": q(u, "pbk"), "short-id": q(u, "sid") };
    }
    if (q(u, "fp")) node.clientFingerprint = q(u, "fp");
    if (node.network === "ws") {
      node.wsOpts = { path: q(u, "path"), headers: { Host: q(u, "host") } };
    } else if (node.network === "grpc") {
      node.grpcOpts = { "grpc-service-name": q(u, "serviceName") };
    } else if (node.network === "httpupgrade") {
      node.network = "ws";
      node.wsOpts = { path: q(u, "path"), "v2ray-http-upgrade": true };
      if (q(u, "host")) node.wsOpts.headers = { Host: q(u, "host") };
    }
    return node;
  }

  // [5] Hysteria2 / Hysteria v1
  if (lower.startsWith("hy2://") || lower.startsWith("hysteria2://")) {
    const u = tryUrl(trimmed);
    if (!u) return null;
    const pass = u.password || u.username;
    const node: ClashNode = {
      name: fragName(u, nameSuffix),
      type: "hysteria2",
      server: u.hostname,
      port: parsePortInt(u.port),
      password: decodeURIComponentSafe(pass),
      sni: q(u, "sni") || q(u, "peer") || undefined,
    };
    if (q(u, "alpn")) node.alpn = q(u, "alpn").split(",");
    if (parseBool(q(u, "insecure"))) node.skipCertVerify = true;
    const obfs = q(u, "obfs");
    if (obfs && obfs !== "none") {
      node.obfs = obfs;
      node.obfsPassword = q(u, "obfs-password") || undefined;
    }
    return node;
  }
  if (lower.startsWith("hy://") || lower.startsWith("hysteria://")) {
    const u = tryUrl(trimmed);
    if (!u) return null;
    const node: ClashNode = {
      name: fragName(u, nameSuffix),
      type: "hysteria",
      server: u.hostname,
      port: parsePortInt(u.port),
      sni: q(u, "peer") || undefined,
      authStr: q(u, "auth") || undefined,
      up: parsePortInt(q(u, "upmbps")),
      down: parsePortInt(q(u, "downmbps")),
    };
    if (parseBool(q(u, "insecure"))) node.skipCertVerify = true;
    if (q(u, "alpn")) node.alpn = q(u, "alpn").split(",");
    return node;
  }

  // [6] TUIC
  if (lower.startsWith("tuic://")) {
    const u = tryUrl(trimmed);
    if (!u) return null;
    const node: ClashNode = {
      name: fragName(u, nameSuffix),
      type: "tuic",
      server: u.hostname,
      port: parsePortInt(u.port),
      uuid: decodeURIComponentSafe(u.username),
      password: decodeURIComponentSafe(u.password),
      sni: q(u, "sni") || undefined,
      congestionController: q(u, "congestion_control") || undefined,
      udpRelayMode: q(u, "udp_relay_mode") || undefined,
    };
    if (q(u, "alpn")) node.alpn = q(u, "alpn").split(",");
    if (["1", "true"].includes(q(u, "allow_insecure")) || ["1", "true"].includes(q(u, "insecure"))) {
      node.skipCertVerify = true;
    }
    return node;
  }

  // [7] Shadowsocks (port of the forgiving Go parser)
  if (lower.startsWith("ss://")) {
    return parseSSLink(trimmed, nameSuffix);
  }

  // [8] SOCKS5
  if (lower.startsWith("socks5://")) {
    let body = trimmed.slice(9);
    if (!body.includes("@")) {
      const decoded = safeBase64Decode(body);
      if (decoded) body = decoded;
    }
    const u = tryUrl(`socks5://${body}`);
    if (!u) return null;
    return {
      name: fragName(u, nameSuffix),
      type: "socks5",
      server: u.hostname,
      port: parsePortInt(u.port) || 1080,
      username: decodeURIComponentSafe(u.username),
      password: decodeURIComponentSafe(u.password),
      udp: true,
    };
  }

  // [9] AnyTLS
  if (lower.startsWith("anytls://")) {
    const u = tryUrl(trimmed);
    if (!u) return null;
    const pass = u.password || u.username;
    const node: ClashNode = {
      name: fragName(u, nameSuffix),
      type: "anytls",
      server: u.hostname,
      port: parsePortInt(u.port) || 443,
      password: decodeURIComponentSafe(pass),
      sni: q(u, "sni") || undefined,
      clientFingerprint: q(u, "fp") || undefined,
    };
    if (["1", "true"].includes(q(u, "insecure"))) node.skipCertVerify = true;
    return node;
  }

  // [10] HTTP / HTTPS proxy
  if (lower.startsWith("http://") || lower.startsWith("https://")) {
    const u = tryUrl(trimmed);
    if (!u) return null;
    const node: ClashNode = {
      name: fragName(u, nameSuffix),
      type: "http",
      server: u.hostname,
      port: parsePortInt(u.port) || (lower.startsWith("https") ? 443 : 80),
      username: decodeURIComponentSafe(u.username),
      password: decodeURIComponentSafe(u.password),
    };
    if (lower.startsWith("https")) {
      node.tls = true;
      if (["true", "1"].includes(q(u, "skip-cert-verify"))) node.skipCertVerify = true;
      if (q(u, "sni")) node.sni = q(u, "sni");
    }
    return node;
  }

  return null;
}

function decodeURIComponentSafe(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function parseSSLink(link: string, nameSuffix: string): ClashNode | null {
  let body = link.slice(5);
  // Strip fragment early for the base64 forms; Go keeps it in the port segment.
  if (!body.includes("@")) {
    const decoded = safeBase64Decode(body.split("#")[0]);
    if (!decoded) return null;
    body = decoded;
  }
  const lastColon = body.lastIndexOf(":");
  if (lastColon === -1) return null;
  const atIndex = body.lastIndexOf("@", lastColon);
  if (atIndex === -1) return null;

  const userInfoRaw = body.slice(0, atIndex);
  let portInfo = body.slice(lastColon + 1);
  let name = "";
  const queryIdx = portInfo.indexOf("/?");
  if (queryIdx !== -1) {
    const hashIdx = portInfo.indexOf("#", queryIdx);
    portInfo = portInfo.slice(0, queryIdx) + (hashIdx === -1 ? "" : portInfo.slice(hashIdx));
  }
  const hashIdx = portInfo.indexOf("#");
  let portStr = portInfo;
  if (hashIdx !== -1) {
    portStr = portInfo.slice(0, hashIdx);
    name = decodeURIComponentSafe(portInfo.slice(hashIdx + 1));
  }
  portStr = portStr.replace(/\//g, "");

  let userInfo = decodeURIComponentSafe(userInfoRaw);
  if (!userInfo.includes(":")) {
    const decoded = safeBase64Decode(userInfo);
    if (decoded) userInfo = decoded;
  }
  if (!userInfo.includes(":")) {
    const decoded = safeBase64Decode(userInfoRaw);
    if (decoded) userInfo = decoded;
  }
  const sep = userInfo.indexOf(":");
  if (sep === -1) return null;
  return {
    name: name + nameSuffix,
    type: "ss",
    server: body.slice(atIndex + 1, lastColon),
    port: parsePortInt(portStr),
    cipher: userInfo.slice(0, sep),
    password: userInfo.slice(sep + 1),
    udp: true,
  };
}

// ---------------------------------------------------------------------------
// Renaming / host replacement (subscription.go)
// ---------------------------------------------------------------------------

function b64EncodeTextStd(text: string): string {
  const bytes = new TextEncoder().encode(text);
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += alphabet[b0 >> 2] + alphabet[((b0 & 0x03) << 4) | (b1 >> 4)];
    out += i + 1 < bytes.length ? alphabet[((b1 & 0x0f) << 2) | (b2 >> 6)] : "=";
    out += i + 2 < bytes.length ? alphabet[b2 & 0x3f] : "=";
  }
  return out;
}

/** RenameNodeLink: rewrite the display name inside a share link. */
export function renameNodeLink(link: string, newName: string): string {
  const lower = link.toLowerCase();
  if (lower.startsWith("vmess://")) {
    const body = safeBase64Decode(link.slice(8));
    if (!body) return link;
    try {
      const vj = JSON.parse(body) as Record<string, unknown>;
      vj.ps = newName;
      return "vmess://" + b64EncodeTextStd(JSON.stringify(vj));
    } catch {
      return link;
    }
  }
  if (lower.startsWith("ssr://")) {
    const decoded = safeBase64Decode(link.slice(6));
    if (!decoded) return link;
    const remarksB64 = b64EncodeTextStd(newName).replace(/=+$/, "").split("+").join("-").split("/").join("_");
    if (decoded.includes("remarks=")) {
      const [prefix, rest] = decoded.split("remarks=");
      const amp = rest.indexOf("&");
      const suffix = amp === -1 ? "" : rest.slice(amp);
      const rebuilt = `${prefix}remarks=${remarksB64}${suffix}`;
      return "ssr://" + b64EncodeTextStd(rebuilt);
    }
    const sep = decoded.includes("/?") ? "&" : "/?";
    return "ssr://" + b64EncodeTextStd(`${decoded}${sep}remarks=${remarksB64}`);
  }
  const u = tryUrl(link);
  if (u && u.host) {
    u.hash = newName;
    return u.toString();
  }
  const hashIdx = link.lastIndexOf("#");
  if (hashIdx !== -1) return `${link.slice(0, hashIdx)}#${encodeURIComponent(newName)}`;
  return link;
}

/** ReplaceLinkIP: swap the server host inside a share link (vmess-aware). */
export function replaceLinkIP(link: string, newIP: string): string {
  if (!newIP) return link;
  const lower = link.toLowerCase();
  if (lower.startsWith("vmess://")) {
    const body = safeBase64Decode(link.slice(8));
    if (!body) return link;
    try {
      const vj = JSON.parse(body) as Record<string, unknown>;
      const oldAdd = typeof vj.add === "string" ? vj.add : "";
      const rawIP = newIP.replace(/^\[|\]$/g, "");
      vj.add = rawIP;
      if (typeof vj.host === "string" && (vj.host === "" || vj.host === oldAdd)) vj.host = rawIP;
      if (typeof vj.sni === "string" && (vj.sni === "" || vj.sni === oldAdd)) vj.sni = rawIP;
      return "vmess://" + b64EncodeTextStd(JSON.stringify(vj));
    } catch {
      return link;
    }
  }
  const u = tryUrl(link);
  if (!u || !u.hostname) return link;
  const port = u.port;
  u.hostname = newIP;
  if (port) u.port = port;
  return u.toString();
}

/** Country/region code -> flag emoji (subscription.go getEmojiFlag). */
export function getEmojiFlag(region: string): string {
  const r = (region ?? "").trim();
  if (/^[A-Za-z]{2}$/.test(r)) {
    let flag = "";
    for (const ch of r.toUpperCase()) flag += String.fromCodePoint(ch.codePointAt(0)! + 127397);
    return flag;
  }
  // Komari already stores an emoji region such as "🇨🇳".
  return r;
}

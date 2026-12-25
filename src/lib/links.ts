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
  h2Opts?: Record<string, unknown>;
  xhttpOpts?: Record<string, unknown>;
  mkcpOpts?: Record<string, unknown>;
  realityOpts?: Record<string, unknown>;
  ports?: string;
  hopInterval?: number;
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
  // Mihomo's direct outbound ignores server/port; omit them to match the
  // documented DIRECT shape instead of emitting server: "" / port: 0.
  if (node.type !== "direct") {
    out.server = node.server;
    out.port = node.port;
  }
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
  put("h2-opts", node.h2Opts);
  put("xhttp-opts", node.xhttpOpts);
  put("mkcp-opts", node.mkcpOpts);
  put("reality-opts", node.realityOpts);
  put("ports", node.ports);
  if (node.hopInterval) out["hop-interval"] = node.hopInterval;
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
  let n: number;
  if (typeof v === "number") n = Math.trunc(v);
  else if (typeof v === "string" && /^\d+$/.test(v.trim())) n = parseInt(v.trim(), 10);
  else return 0;
  return n >= 0 && n <= 65535 ? n : 0;
}

const B64_REVERSE = new Map<string, number>();
"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".split("").forEach((c, i) => B64_REVERSE.set(c, i));
"-_".split("").forEach((c, i) => B64_REVERSE.set(c, 62 + i));

function base64DecodeBytes(str: string): Uint8Array | null {
  // Strip whitespace only; reject anything else outside the alphabet so
  // garbage input fails closed instead of being silently "cleaned".
  const clean = str.replace(/\s/g, "");
  if (!clean) return null;
  const padIdx = clean.indexOf("=");
  const core = padIdx === -1 ? clean : clean.slice(0, padIdx);
  if (padIdx !== -1 && !/^=+$/.test(clean.slice(padIdx))) return null;
  if (core.length % 4 === 1) return null;
  let acc = 0;
  let bits = 0;
  const bytes: number[] = [];
  for (const ch of core) {
    const val = B64_REVERSE.get(ch);
    if (val === undefined) return null;
    acc = (acc << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

/** Tolerant base64 decode (url-safe or std, missing padding) -> utf8 string. */
export function safeBase64Decode(str: string): string {
  const bytes = base64DecodeBytes(str);
  if (!bytes) return "";
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return "";
  }
}

/** Byte-faithful decode for password material (Go strings are byte strings;
 *  a non-UTF8 password must not collapse the whole node). Maps bytes 1:1. */
export function safeBase64DecodeLatin1(str: string): string {
  const bytes = base64DecodeBytes(str);
  if (!bytes) return "";
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    let out = "";
    for (let i = 0; i < bytes.length; i += 4096) {
      out += String.fromCharCode(...bytes.subarray(i, i + 4096));
    }
    return out;
  }
}

export function detectLinkNodeName(link: string): string {
  const trimmed = link.trim();
  if (!trimmed) return "unknown";
  try {
    const u = new URL(trimmed);
    const rawFrag = u.hash.replace(/^#/, "");
    let name = "";
    try {
      name = decodeURIComponent(rawFrag).trim();
    } catch {
      name = rawFrag.trim();
    }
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

/** JS URL.hostname keeps IPv6 brackets ("[2001:db8::5]"); Mihomo expects the
 *  bare address (it applies JoinHostPort itself). Strip surrounding []. */
export function stripBrackets(host: string): string {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

function hostOf(u: URL): string {
  return stripBrackets(u.hostname);
}

function parseAlpn(value: string): string[] | undefined {
  const parts = value.split(",").map((s) => s.trim()).filter(Boolean);
  return parts.length ? parts : undefined;
}

/** skip-cert-verify aliases seen across generators/clients. */
function hasInsecureFlag(u: URL): boolean {
  return ["insecure", "allowInsecure", "allow_insecure", "allowinsecure", "skip-cert-verify"]
    .some((k) => parseBool(q(u, k)));
}

/** Shared transport mapping for vless/trojan/vmess-style links. */
function applyTransport(node: ClashNode, u: URL | null, legacyVmess?: { net: string; path: string; host: string }): void {
  const network = legacyVmess ? legacyVmess.net : (node.network ?? "");
  const path = legacyVmess ? legacyVmess.path : u ? q(u, "path") : "";
  const host = legacyVmess ? legacyVmess.host : u ? q(u, "host") : "";
  const grpcService = u ? q(u, "serviceName") || (network === "grpc" ? q(u, "path") : "") : path;
  switch (network) {
    case "ws":
      node.network = "ws";
      node.wsOpts = { path };
      if (host) node.wsOpts.headers = { Host: host };
      break;
    case "httpupgrade":
      node.network = "ws";
      node.wsOpts = { path, "v2ray-http-upgrade": true };
      if (host) node.wsOpts.headers = { Host: host };
      break;
    case "grpc":
      node.network = "grpc";
      node.grpcOpts = { "grpc-service-name": grpcService };
      break;
    case "http":
      node.network = "http";
      node.httpOpts = { path: [path] };
      if (host) node.httpOpts.headers = { Host: [host] };
      break;
    case "h2":
      node.network = "h2";
      node.h2Opts = {
        ...(host ? { host: [host] } : {}),
        ...(path ? { path } : {}),
      };
      break;
    case "xhttp":
    case "splithttp":
      node.network = "xhttp";
      node.xhttpOpts = {
        ...(path ? { path } : {}),
        ...(host ? { host } : {}),
        ...(u && q(u, "mode") ? { mode: q(u, "mode") } : {}),
      };
      break;
    case "kcp":
      node.network = "mkcp";
      node.mkcpOpts = {};
      break;
    default:
      break;
  }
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
    // Accept the non-canonical variants seen in the wild (tls: true,
    // allowInsecure: "true", alpn as array) instead of silently dropping them.
    if (str("tls") === "tls" || vj.tls === true) node.tls = true;
    if (vj.allowInsecure === true || vj.allowInsecure === "true") node.skipCertVerify = true;
    if (typeof vj.alpn === "string" && vj.alpn) node.alpn = parseAlpn(vj.alpn);
    else if (Array.isArray(vj.alpn)) node.alpn = vj.alpn.map(String).map((s) => s.trim()).filter(Boolean);
    if (net === "quic" && node.tls && !node.alpn) node.alpn = ["h3"];
    applyTransport(node, null, { net, path: str("path"), host: hostStr });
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
      server: hostOf(u),
      port: parsePortInt(u.port) || 443,
      password: decodeURIComponentSafe(pass),
      udp: true,
      sni: q(u, "sni") || q(u, "peer") || undefined,
      clientFingerprint: q(u, "fp") || undefined,
      network: q(u, "type") || undefined,
    };
    if (hasInsecureFlag(u)) node.skipCertVerify = true;
    if (q(u, "alpn")) node.alpn = parseAlpn(q(u, "alpn"));
    applyTransport(node, u);
    return node;
  }

  // [3] SSR
  if (lower.startsWith("ssr://")) {
    const decoded = safeBase64Decode(trimmed.slice(6));
    if (!decoded) return null;
    const [mainPart, queryPart = ""] = decoded.split("/?", 2);
    // host:port:protocol:cipher:obfs:base64url(password) — the password
    // segment is base64url (no ':'), so split the last five segments off
    // from the right and treat the remainder as the host (may be an IPv6
    // literal containing colons).
    const segments = mainPart.split(":");
    if (segments.length < 6) return null;
    const [passwordSeg, obfs, cipher, protocol, portSeg] = [
      segments[segments.length - 1],
      segments[segments.length - 2],
      segments[segments.length - 3],
      segments[segments.length - 4],
      segments[segments.length - 5],
    ];
    const hostRaw = segments.slice(0, segments.length - 5).join(":");
    const port = parsePortInt(portSeg);
    const query = new URLSearchParams(queryPart);
    const node: ClashNode = {
      name: "",
      type: "ssr",
      server: stripBrackets(hostRaw),
      port,
      protocol,
      cipher,
      obfs,
      password: safeBase64DecodeLatin1(passwordSeg),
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
      server: hostOf(u),
      port: parsePortInt(u.port) || 443,
      uuid: decodeURIComponentSafe(u.username),
      udp: true,
      network: q(u, "type") || undefined,
      servername: q(u, "sni") || q(u, "peer") || undefined,
    };
    if (q(u, "flow")) node.flow = q(u, "flow");
    if (q(u, "packetEncoding")) node.packetEncoding = q(u, "packetEncoding");
    else if (q(u, "packetencoding")) node.packetEncoding = q(u, "packetencoding");
    if (q(u, "alpn")) node.alpn = parseAlpn(q(u, "alpn"));
    if (security === "tls" || security === "reality") node.tls = true;
    if (hasInsecureFlag(u)) node.skipCertVerify = true;
    if (security === "reality") {
      node.realityOpts = { "public-key": q(u, "pbk"), "short-id": q(u, "sid") };
    }
    if (q(u, "fp")) node.clientFingerprint = q(u, "fp");
    applyTransport(node, u);
    return node;
  }

  // [5] Hysteria2 / Hysteria v1
  if (lower.startsWith("hy2://") || lower.startsWith("hysteria2://")) {
    // Official HY2 URIs may carry a port range for hopping
    // (host:123,5000-6000) which JS URL rejects; rewrite the range to the
    // first port for parsing and keep the range in `ports`.
    let portsRange = "";
    let effective = trimmed;
    const rangeMatch = /^([a-z][a-z0-9+.-]*:\/\/[^/?#]*):(\d+(?:-\d+)?(?:,\d+(?:-\d+)?)+)([/?#]|$)/i.exec(trimmed);
    if (rangeMatch) {
      portsRange = rangeMatch[2];
      effective = trimmed.replace(rangeMatch[2], rangeMatch[2].split(",")[0].split("-")[0]);
    }
    const u = tryUrl(effective);
    if (!u) return null;
    const pass = u.password || u.username;
    const node: ClashNode = {
      name: fragName(u, nameSuffix),
      type: "hysteria2",
      server: hostOf(u),
      port: parsePortInt(u.port),
      password: decodeURIComponentSafe(pass),
      sni: q(u, "sni") || q(u, "peer") || undefined,
    };
    if (portsRange) {
      node.ports = portsRange;
      node.port = parsePortInt(portsRange.split(",")[0].split("-")[0]);
    } else {
      node.port = parsePortInt(u.port) || 443;
    }
    if (q(u, "alpn")) node.alpn = parseAlpn(q(u, "alpn"));
    if (hasInsecureFlag(u)) node.skipCertVerify = true;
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
      server: hostOf(u),
      port: parsePortInt(u.port) || 443,
      sni: q(u, "peer") || undefined,
      authStr: q(u, "auth") || undefined,
      up: parsePortInt(q(u, "upmbps")),
      down: parsePortInt(q(u, "downmbps")),
    };
    if (hasInsecureFlag(u)) node.skipCertVerify = true;
    if (q(u, "alpn")) node.alpn = parseAlpn(q(u, "alpn"));
    return node;
  }

  // [6] TUIC
  if (lower.startsWith("tuic://")) {
    const u = tryUrl(trimmed);
    if (!u) return null;
    const node: ClashNode = {
      name: fragName(u, nameSuffix),
      type: "tuic",
      server: hostOf(u),
      port: parsePortInt(u.port) || 443,
      uuid: decodeURIComponentSafe(u.username),
      password: decodeURIComponentSafe(u.password),
      sni: q(u, "sni") || undefined,
      congestionController: q(u, "congestion_control") || q(u, "congestion-controller") || undefined,
      udpRelayMode: q(u, "udp_relay_mode") || q(u, "udp-relay-mode") || undefined,
    };
    if (q(u, "alpn")) node.alpn = parseAlpn(q(u, "alpn"));
    if (hasInsecureFlag(u)) node.skipCertVerify = true;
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
      // Legacy whole-blob form may carry a trailing "#name"; strip it before
      // decoding so fragment letters don't corrupt the base64 stream.
      const hashIdx = body.indexOf("#");
      const raw = hashIdx === -1 ? body : body.slice(0, hashIdx);
      const decoded = safeBase64Decode(raw);
      if (decoded) body = decoded + (hashIdx === -1 ? "" : body.slice(hashIdx));
    }
    const u = tryUrl(`socks5://${body}`);
    if (!u) return null;
    return {
      name: fragName(u, nameSuffix),
      type: "socks5",
      server: hostOf(u),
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
      server: hostOf(u),
      port: parsePortInt(u.port) || 443,
      password: decodeURIComponentSafe(pass),
      sni: q(u, "sni") || undefined,
      clientFingerprint: q(u, "fp") || undefined,
    };
    if (hasInsecureFlag(u)) node.skipCertVerify = true;
    if (q(u, "alpn")) node.alpn = parseAlpn(q(u, "alpn"));
    return node;
  }

  // [10] HTTP / HTTPS proxy
  if (lower.startsWith("http://") || lower.startsWith("https://")) {
    const u = tryUrl(trimmed);
    if (!u) return null;
    const node: ClashNode = {
      name: fragName(u, nameSuffix),
      type: "http",
      server: hostOf(u),
      port: parsePortInt(u.port) || (lower.startsWith("https") ? 443 : 80),
      username: decodeURIComponentSafe(u.username),
      password: decodeURIComponentSafe(u.password),
    };
    if (lower.startsWith("https")) {
      node.tls = true;
      if (hasInsecureFlag(u)) node.skipCertVerify = true;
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
  // Split fragment (#name) and query (?plugin=...) before locating the
  // host:port segment, so plugin values (which may contain ':' or ';')
  // cannot corrupt the port/server parse.
  const splitParts = (s: string): { main: string; frag: string; plugin: string } => {
    let main = s;
    let frag = "";
    const hashIdx = main.indexOf("#");
    if (hashIdx !== -1) {
      frag = decodeURIComponentSafe(main.slice(hashIdx + 1));
      main = main.slice(0, hashIdx);
    }
    let plugin = "";
    const qIdx = main.indexOf("?");
    if (qIdx !== -1) {
      plugin = new URLSearchParams(main.slice(qIdx + 1)).get("plugin") ?? "";
      main = main.slice(0, qIdx);
    }
    return { main, frag, plugin };
  };

  let { main, frag: name, plugin: pluginParam } = splitParts(body);
  if (!main.includes("@")) {
    const decoded = safeBase64Decode(main);
    if (!decoded) return null;
    const inner = splitParts(decoded);
    if (inner.main.includes("@")) {
      main = inner.main;
      if (!name) name = inner.frag;
      if (!pluginParam) pluginParam = inner.plugin;
    } else {
      main = decoded;
    }
  }
  if (name === "" && body.includes("#")) {
    // Fully-base64 legacy form carried the name after the encoded blob.
    const rawFrag = decodeURIComponentSafe(body.slice(body.indexOf("#") + 1));
    if (rawFrag && !/^[A-Za-z0-9+/=_-]+$/.test(rawFrag)) name = rawFrag;
  }

  const lastColon = main.lastIndexOf(":");
  if (lastColon === -1) return null;
  const atIndex = main.lastIndexOf("@", lastColon);
  if (atIndex === -1) return null;

  const userInfoRaw = main.slice(0, atIndex);
  const portStr = main.slice(lastColon + 1).replace(/\//g, "");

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

  const node: ClashNode = {
    name: name + nameSuffix,
    type: "ss",
    server: stripBrackets(main.slice(atIndex + 1, lastColon)),
    port: parsePortInt(portStr),
    cipher: userInfo.slice(0, sep),
    password: userInfo.slice(sep + 1),
    udp: true,
  };
  applySSPluginParam(node, pluginParam);
  return node;
}

/** Parse SIP002 plugin param (e.g. "obfs-local;obfs=http;obfs-host=x",
 *  "v2ray-plugin;mode=websocket;host=x;path=/y;tls") onto a Clash ss node. */
function applySSPluginParam(node: ClashNode, pluginParam: string): void {
  if (!pluginParam) return;
  const parts = pluginParam.split(";").map((s) => s.trim()).filter(Boolean);
  const name = (parts[0] ?? "").toLowerCase();
  const opts: Record<string, string> = {};
  let tlsFlag = false;
  for (const part of parts.slice(1)) {
    const eq = part.indexOf("=");
    if (eq === -1) {
      if (part.toLowerCase() === "tls") tlsFlag = true;
      continue;
    }
    opts[part.slice(0, eq).trim().toLowerCase()] = part.slice(eq + 1).trim();
  }
  if (name === "obfs-local" || name === "obfs") {
    node.plugin = "obfs";
    node.pluginOpts = {
      mode: opts.obfs || "http",
      ...(opts["obfs-host"] ? { host: opts["obfs-host"] } : {}),
    };
  } else if (name === "v2ray-plugin") {
    node.plugin = "v2ray-plugin";
    node.pluginOpts = {
      mode: opts.mode || "websocket",
      ...(opts.host ? { host: opts.host } : {}),
      ...(opts.path ? { path: opts.path } : {}),
      ...(tlsFlag ? { tls: true } : {}),
    };
  }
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
    // SSR links are base64url without padding end-to-end (Go used
    // RawURLEncoding); standard-alphabet output with '+'/'/' breaks
    // strict decoders and URL-path parsing.
    const toRawUrl = (s: string) => b64EncodeTextStd(s).replace(/=+$/, "").split("+").join("-").split("/").join("_");
    if (decoded.includes("remarks=")) {
      const [prefix, rest] = decoded.split("remarks=");
      const amp = rest.indexOf("&");
      const suffix = amp === -1 ? "" : rest.slice(amp);
      const rebuilt = `${prefix}remarks=${remarksB64}${suffix}`;
      return "ssr://" + toRawUrl(rebuilt);
    }
    const sep = decoded.includes("/?") ? "&" : "/?";
    return "ssr://" + toRawUrl(`${decoded}${sep}remarks=${remarksB64}`);
  }
  if (lower.startsWith("ss://")) {
    // Preserve the original bytes (incl. base64 padding '=' in userinfo);
    // URL serialization would percent-encode '=' and may break strict parsers.
    const hashIdx = link.indexOf("#", 5);
    const head = hashIdx === -1 ? link : link.slice(0, hashIdx);
    return `${head}#${encodeURIComponent(newName)}`;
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
  const bareIP = stripBrackets(newIP.trim());
  const urlHost = bareIP.includes(":") ? `[${bareIP}]` : bareIP;
  if (lower.startsWith("vmess://")) {
    const body = safeBase64Decode(link.slice(8));
    if (!body) return link;
    try {
      const vj = JSON.parse(body) as Record<string, unknown>;
      const oldAdd = typeof vj.add === "string" ? vj.add : "";
      const rawIP = bareIP;
      vj.add = rawIP;
      if (typeof vj.host === "string" && (vj.host === "" || vj.host === oldAdd)) vj.host = rawIP;
      if (typeof vj.sni === "string" && (vj.sni === "" || vj.sni === oldAdd)) vj.sni = rawIP;
      return "vmess://" + b64EncodeTextStd(JSON.stringify(vj));
    } catch {
      return link;
    }
  }
  if (lower.startsWith("ssr://")) {
    // SSR packs host:port inside the base64 body; rewriting it half-way
    // would destroy the link. Leave untouched rather than corrupt.
    return link;
  }
  if (lower.startsWith("ss://")) {
    const body = link.slice(5);
    const hashIdx = body.indexOf("#");
    const core = hashIdx === -1 ? body : body.slice(0, hashIdx);
    const fragSuffix = hashIdx === -1 ? "" : body.slice(hashIdx);
    if (!core.includes("@")) {
      // Legacy whole-blob form: decode, swap host, re-encode.
      const decoded = safeBase64Decode(core.split("?")[0]);
      if (!decoded || !decoded.includes("@")) return link;
      const at = decoded.lastIndexOf("@");
      const afterAt = decoded.slice(at + 1);
      const colon = afterAt.lastIndexOf(":");
      if (colon === -1) return link;
      const rebuilt = decoded.slice(0, at + 1) + urlHost + afterAt.slice(colon);
      return `ss://${b64EncodeTextStd(rebuilt)}${fragSuffix}`;
    }
  }
  const u = tryUrl(link);
  if (!u || !u.hostname) return link;
  const port = u.port;
  // JS URL silently ignores a bare IPv6 assignment; bracket it explicitly
  // and verify the assignment took effect.
  u.hostname = urlHost;
  if (stripBrackets(u.hostname) !== bareIP) return link;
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

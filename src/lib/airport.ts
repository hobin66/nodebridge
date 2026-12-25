/**
 * Airport subscription import, ported from nodectl internal/service/airport.go
 * and hardened after independent audit:
 * - two-request sync (Clash UA for Subscription-Userinfo, v2rayN UA for body).
 *   The first response body is retained as fallback when the second request
 *   fails or yields no nodes (one-time-token subscriptions), instead of being
 *   discarded. Traffic fields merge by *presence* — a missing header never
 *   zeroes previously known values.
 * - parseBase64Sub / parseClashYAML / convertClashProxyToLink with field
 *   coverage for ss(plugin)/trojan/vmess/vless/hy2/tuic/anytls/socks5/http/ssr/
 *   hysteria. Known-unconvertible combinations (e.g. socks5-over-TLS) return
 *   "" and are dropped visibly rather than imported as dead nodes.
 * - isInvalidNode filtering engine (tightened after audit: TLD word boundary,
 *   no single-char keyword误杀).
 */
import { load as yamlLoad } from "js-yaml";
import { parseLinkToClashNode, safeBase64Decode } from "./links.js";
import { b64EncodeText } from "./singbox.js";

export interface AirportTraffic {
  upload?: number;
  download?: number;
  total?: number;
  expire?: number;
}

export interface AirportNodeItem {
  name: string;
  protocol: string;
  link: string;
  server: string;
  port: number;
}

/** Parse Subscription-Userinfo; only fields actually present are returned. */
export function parseSubscriptionUserinfo(header: string | null | undefined): AirportTraffic {
  const traffic: AirportTraffic = {};
  if (!header) return traffic;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    const raw = part.slice(eq + 1).trim();
    const val = parseInt(raw, 10);
    if (Number.isNaN(val)) continue;
    if (key === "upload") traffic.upload = val;
    else if (key === "download") traffic.download = val;
    else if (key === "total") traffic.total = val;
    else if (key === "expire") traffic.expire = val;
  }
  return traffic;
}

function mergeTraffic(into: AirportTraffic, from: AirportTraffic): void {
  if (from.upload !== undefined) into.upload = from.upload;
  if (from.download !== undefined) into.download = from.download;
  if (from.total !== undefined) into.total = from.total;
  if (from.expire !== undefined) into.expire = from.expire;
}

// ---------------------------------------------------------------------------
// Invalid-node filter (airport.go isInvalidNode, tightened)
// ---------------------------------------------------------------------------

const DUMMY_SERVERS = new Set(["127.0.0.1", "0.0.0.0", "localhost", "1.1.1.1", "8.8.8.8", "1.0.0.1", "114.114.114.114"]);
const DATE_RANGE = /\d{1,4}[-./]\d{1,2}\s*[-~至]\s*\d{1,4}[-./]\d{1,2}/;
const IP_IN_NAME = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/;
// Require a word boundary after the TLD so "node.company01"/"v2.cool" survive.
const DOMAIN_IN_NAME = /[a-zA-Z0-9-]+\.(com|cn|net|org|xyz|io|me|top|pw|cc|info|biz|tv|ws|co|uk)(?![a-zA-Z0-9])/i;
const INVALID_KEYWORDS = [
  "到期", "剩余", "流量剩余", "过期", "官网", "套餐", "重置",
  "更新", "广告", "优惠", "福利", "公告",
  "时间", "频道", "失联", "防联",
];

export function isInvalidNode(name: string, server: string, port: number): boolean {
  if (!port || port <= 0 || port > 65535) return true;
  if (DUMMY_SERVERS.has(server.toLowerCase())) return true;
  if (DATE_RANGE.test(name)) return true;
  if (IP_IN_NAME.test(name)) return true;
  if (DOMAIN_IN_NAME.test(name)) return true;
  return INVALID_KEYWORDS.some((kw) => name.includes(kw));
}

export function cleanNodeName(name: string): string {
  const cleaned = name.trim().replace(/^[-_|=+* \t　]+/, "").trim();
  return cleaned === "" ? "未命名节点" : cleaned;
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

export function isClashYAML(content: string): boolean {
  return content.includes("proxies:");
}

export function parseBase64Sub(content: string): AirportNodeItem[] {
  const decoded = safeBase64Decode(content);
  if (!decoded) return [];
  const result: AirportNodeItem[] = [];
  for (const rawLine of decoded.split("\r\n").join("\n").split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;
    const node = parseLinkToClashNode(line, "");
    if (!node) continue;
    result.push({
      name: cleanNodeName(node.name),
      protocol: node.type,
      link: line,
      server: node.server,
      port: node.port,
    });
  }
  return result;
}

type YamlMap = Record<string, unknown>;

const getString = (v: unknown): string => (typeof v === "string" ? v : "");
const getInt = (v: unknown): number => {
  if (typeof v === "number") return Math.trunc(v);
  if (typeof v === "string") return parseInt(v, 10) || 0;
  return 0;
};
const getBool = (v: unknown): boolean => v === true;
const getMap = (v: unknown): YamlMap => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as YamlMap) : {});
/** Case-insensitive header lookup (Mihomo emits "Host", some producers "host"). */
const getHeaderCI = (map: YamlMap, key: string): string => {
  if (typeof map[key] === "string") return map[key] as string;
  const wanted = key.toLowerCase();
  for (const k of Object.keys(map)) {
    if (k.toLowerCase() === wanted && typeof map[k] === "string") return map[k] as string;
  }
  return "";
};
/** Header/host fields may be string or string[] depending on the producer. */
const getHeaderFlex = (map: YamlMap, key: string): string => {
  const direct = getHeaderCI(map, key);
  if (direct) return direct;
  const wanted = key.toLowerCase();
  for (const k of Object.keys(map)) {
    if (k.toLowerCase() !== wanted) continue;
    const v = map[k];
    if (Array.isArray(v) && typeof v[0] === "string") return v[0];
    if (typeof v === "string") return v;
  }
  return "";
};

export function parseClashYAML(content: string): AirportNodeItem[] {
  let parsed: unknown;
  try {
    parsed = yamlLoad(content);
  } catch {
    return [];
  }
  const proxies = getMap(parsed).proxies;
  if (!Array.isArray(proxies)) return [];
  const result: AirportNodeItem[] = [];
  for (const raw of proxies) {
    const p = getMap(raw);
    const name = getString(p.name);
    const server = getString(p.server);
    if (!name || !server) continue;
    const cleanName = cleanNodeName(name);
    const link = convertClashProxyToLink(p, cleanName);
    if (!link) continue;
    result.push({
      name: cleanName,
      protocol: getString(p.type),
      link,
      server,
      port: getInt(p.port),
    });
  }
  return result;
}

const esc = encodeURIComponent;

function b64urlRaw(text: string): string {
  return b64EncodeText(text).replace(/=+$/, "").split("+").join("-").split("/").join("_");
}

function buildSSPluginParam(p: YamlMap): string {
  const plugin = getString(p.plugin);
  if (!plugin) return "";
  const opts = getMap(p["plugin-opts"]);
  if (plugin === "obfs") {
    const mode = getString(opts.mode) || "http";
    const host = getString(opts.host);
    return `obfs-local;obfs=${mode}` + (host ? `;obfs-host=${host}` : "");
  }
  if (plugin === "v2ray-plugin") {
    let out = "v2ray-plugin";
    const mode = getString(opts.mode) || "websocket";
    out += `;mode=${mode}`;
    if (getString(opts.host)) out += `;host=${getString(opts.host)}`;
    if (getString(opts.path)) out += `;path=${getString(opts.path)}`;
    if (opts.tls === true) out += ";tls";
    return out;
  }
  return "";
}

export function convertClashProxyToLink(p: YamlMap, cleanName: string): string {
  const protoType = getString(p.type);
  const server = getString(p.server);
  const port = getInt(p.port);
  if (!server || port === 0) return "";
  const suffix = `#${esc(cleanName)}`;
  const hostPort = server.includes(":") && !server.startsWith("[") ? `[${server}]:${port}` : `${server}:${port}`;

  switch (protoType) {
    case "ss": {
      const auth = b64EncodeText(`${getString(p.cipher)}:${getString(p.password)}`);
      const pluginParam = buildSSPluginParam(p);
      return `ss://${auth}@${hostPort}${pluginParam ? `?plugin=${esc(pluginParam)}` : ""}${suffix}`;
    }
    case "trojan": {
      const params = new URLSearchParams();
      if (getString(p.sni)) params.set("sni", getString(p.sni));
      if (getString(p["client-fingerprint"])) params.set("fp", getString(p["client-fingerprint"]));
      if (Array.isArray(p.alpn) && p.alpn.length) params.set("alpn", p.alpn.map(String).join(","));
      if (getBool(p["skip-cert-verify"])) params.set("allowInsecure", "1");
      const network = getString(p.network);
      if (network) {
        params.set("type", network);
        if (network === "ws" || network === "httpupgrade") {
          const wsOpts = getMap(p["ws-opts"]);
          if (getString(wsOpts.path)) params.set("path", getString(wsOpts.path));
          const host = getHeaderCI(getMap(wsOpts.headers), "Host");
          if (host) params.set("host", host);
        } else if (network === "grpc") {
          const svc = getString(getMap(p["grpc-opts"])["grpc-service-name"]);
          if (svc) params.set("serviceName", svc);
        } else if (network === "http") {
          const httpOpts = getMap(p["http-opts"]);
          const pathArr = httpOpts.path;
          const pathVal = Array.isArray(pathArr) ? getString(pathArr[0]) : getString(pathArr);
          if (pathVal) params.set("path", pathVal);
          const host = getHeaderFlex(getMap(httpOpts.headers), "Host");
          if (host) params.set("host", host);
        } else if (network === "h2") {
          const h2Opts = getMap(p["h2-opts"]);
          if (getString(h2Opts.path)) params.set("path", getString(h2Opts.path));
          const host = getHeaderFlex(h2Opts, "host");
          if (host) params.set("host", host);
        } else if (network === "xhttp") {
          const xOpts = getMap(p["xhttp-opts"]);
          if (getString(xOpts.path)) params.set("path", getString(xOpts.path));
          const host = getHeaderFlex(xOpts, "host");
          if (host) params.set("host", host);
          if (getString(xOpts.mode)) params.set("mode", getString(xOpts.mode));
        }
      }
      const qs = params.toString();
      return `trojan://${esc(getString(p.password))}@${hostPort}${qs ? `?${qs}` : ""}${suffix}`;
    }
    case "vmess": {
      const network0 = getString(p.network) || "tcp";
      const vj: Record<string, unknown> = {
        v: "2", ps: cleanName, add: server, port,
        id: getString(p.uuid), aid: getInt(p.alterId),
        scy: getString(p.cipher) || "auto", net: network0,
        type: "none", host: "", path: "", tls: "", sni: "",
      };
      if (getBool(p.tls)) vj.tls = "tls";
      if (getString(p.servername)) vj.sni = getString(p.servername);
      if (getString(p["client-fingerprint"])) vj.fp = getString(p["client-fingerprint"]);
      if (Array.isArray(p.alpn) && p.alpn.length) vj.alpn = p.alpn.map(String).join(",");
      if (getBool(p["skip-cert-verify"])) vj.allowInsecure = true;
      if (network0 === "ws" || network0 === "httpupgrade") {
        const wsOpts = getMap(p["ws-opts"]);
        if (wsOpts["v2ray-http-upgrade"] === true) vj.net = "httpupgrade";
        if (getString(wsOpts.path)) vj.path = getString(wsOpts.path);
        const host = getHeaderCI(getMap(wsOpts.headers), "Host");
        if (host) vj.host = host;
      } else if (network0 === "http") {
        const httpOpts = getMap(p["http-opts"]);
        const pathArr = httpOpts.path;
        if (Array.isArray(pathArr) && typeof pathArr[0] === "string") vj.path = pathArr[0];
        else if (typeof pathArr === "string") vj.path = pathArr;
        const host = getHeaderCI(getMap(httpOpts.headers), "Host");
        if (host) vj.host = host;
      } else if (network0 === "grpc") {
        const svc = getString(getMap(p["grpc-opts"])["grpc-service-name"]);
        if (svc) vj.path = svc;
      } else if (network0 === "h2") {
        vj.net = "h2";
        const h2Opts = getMap(p["h2-opts"]);
        if (getString(h2Opts.path)) vj.path = getString(h2Opts.path);
        const host = getHeaderFlex(h2Opts, "host");
        if (host) vj.host = host;
      } else if (network0 === "mkcp") {
        vj.net = "kcp";
        const mkcpOpts = getMap(p["mkcp-opts"]);
        if (getString(mkcpOpts.path)) vj.path = getString(mkcpOpts.path);
      }
      return `vmess://${b64EncodeText(JSON.stringify(vj))}`;
    }
    case "vless": {
      const params = new URLSearchParams({ encryption: "none" });
      const network = getString(p.network);
      if (network) params.set("type", network);
      if (getString(p.flow)) params.set("flow", getString(p.flow));
      if (getString(p["packet-encoding"])) params.set("packetEncoding", getString(p["packet-encoding"]));
      if (Array.isArray(p.alpn) && p.alpn.length) params.set("alpn", p.alpn.map(String).join(","));
      if (getBool(p["skip-cert-verify"])) params.set("allowInsecure", "1");
      if (getString(p["client-fingerprint"])) params.set("fp", getString(p["client-fingerprint"]));
      const realityOpts = getMap(p["reality-opts"]);
      const isReality = Object.keys(realityOpts).length > 0;
      if (isReality) {
        params.set("security", "reality");
        if (getString(p.servername)) params.set("sni", getString(p.servername));
        if (getString(realityOpts["public-key"])) params.set("pbk", getString(realityOpts["public-key"]));
        if (getString(realityOpts["short-id"])) params.set("sid", getString(realityOpts["short-id"]));
      } else if (getBool(p.tls)) {
        params.set("security", "tls");
        if (getString(p.servername)) params.set("sni", getString(p.servername));
      } else if (getString(p.servername)) {
        params.set("sni", getString(p.servername));
      }
      if (network === "ws" || network === "httpupgrade") {
        const wsOpts = getMap(p["ws-opts"]);
        if (getString(wsOpts.path)) params.set("path", getString(wsOpts.path));
        const host = getHeaderCI(getMap(wsOpts.headers), "Host");
        if (host) params.set("host", host);
      } else if (network === "grpc") {
        const svc = getString(getMap(p["grpc-opts"])["grpc-service-name"]);
        if (svc) params.set("serviceName", svc);
      }
      return `vless://${getString(p.uuid)}@${hostPort}?${params.toString()}${suffix}`;
    }
    case "hysteria2": {
      const params = new URLSearchParams();
      if (getString(p.sni)) params.set("sni", getString(p.sni));
      if (Array.isArray(p.alpn) && p.alpn.length) params.set("alpn", p.alpn.map(String).join(","));
      if (p["skip-cert-verify"] === true) params.set("insecure", "1");
      if (getString(p.obfs)) {
        params.set("obfs", getString(p.obfs));
        if (getString(p["obfs-password"])) params.set("obfs-password", getString(p["obfs-password"]));
      }
      const qs = params.toString();
      return `hy2://${esc(getString(p.password))}@${hostPort}${qs ? `?${qs}` : ""}${suffix}`;
    }
    case "hysteria": {
      const params = new URLSearchParams();
      if (getString(p.sni)) params.set("peer", getString(p.sni));
      if (getString(p["auth-str"])) params.set("auth", getString(p["auth-str"]));
      if (getInt(p.up)) params.set("upmbps", String(getInt(p.up)));
      if (getInt(p.down)) params.set("downmbps", String(getInt(p.down)));
      if (p["skip-cert-verify"] === true) params.set("insecure", "1");
      const qs = params.toString();
      return `hy://${hostPort}${qs ? `?${qs}` : ""}${suffix}`;
    }
    case "tuic": {
      const params = new URLSearchParams();
      if (getString(p["congestion-controller"])) params.set("congestion_control", getString(p["congestion-controller"]));
      if (getString(p["udp-relay-mode"])) params.set("udp_relay_mode", getString(p["udp-relay-mode"]));
      if (Array.isArray(p.alpn) && p.alpn.length) params.set("alpn", p.alpn.map(String).join(","));
      if (getString(p.sni)) params.set("sni", getString(p.sni));
      if (p["skip-cert-verify"] === true) params.set("allow_insecure", "1");
      const qs = params.toString();
      return `tuic://${getString(p.uuid)}:${esc(getString(p.password))}@${hostPort}${qs ? `?${qs}` : ""}${suffix}`;
    }
    case "anytls": {
      const params = new URLSearchParams();
      if (getString(p.sni)) params.set("sni", getString(p.sni));
      if (getString(p["client-fingerprint"])) params.set("fp", getString(p["client-fingerprint"]));
      if (Array.isArray(p.alpn) && p.alpn.length) params.set("alpn", p.alpn.map(String).join(","));
      if (p["skip-cert-verify"] === true) params.set("insecure", "1");
      const qs = params.toString();
      return `anytls://${esc(getString(p.password))}@${hostPort}${qs ? `?${qs}` : ""}${suffix}`;
    }
    case "ssr": {
      const serverForSSR = server.includes(":") && !server.startsWith("[") ? server : server;
      const main = [
        serverForSSR, String(port), getString(p.protocol) || "origin",
        getString(p.cipher) || "aes-256-cfb", getString(p.obfs) || "plain",
        b64urlRaw(getString(p.password)),
      ].join(":");
      const query = new URLSearchParams();
      if (getString(p["obfs-param"])) query.set("obfsparam", b64urlRaw(getString(p["obfs-param"])));
      if (getString(p["protocol-param"])) query.set("protoparam", b64urlRaw(getString(p["protocol-param"])));
      query.set("remarks", b64urlRaw(cleanName));
      return `ssr://${b64urlRaw(`${main}/?${query.toString()}`)}`;
    }
    case "socks5": {
      // A share link cannot express socks5-over-TLS; drop rather than import a dead node.
      if (getBool(p.tls)) return "";
      return `socks5://${esc(getString(p.username))}:${esc(getString(p.password))}@${hostPort}${suffix}`;
    }
    case "http": {
      const scheme = getBool(p.tls) ? "https" : "http";
      const params = new URLSearchParams();
      if (getString(p.sni)) params.set("sni", getString(p.sni));
      if (getBool(p.tls) && getBool(p["skip-cert-verify"])) params.set("skip-cert-verify", "true");
      const qs = params.toString();
      return `${scheme}://${esc(getString(p.username))}:${esc(getString(p.password))}@${hostPort}${qs ? `?${qs}` : ""}${suffix}`;
    }
    default:
      return "";
  }
}

// ---------------------------------------------------------------------------
// Sync (airport.go SyncAirportSubscription, fetch injected for testability)
// ---------------------------------------------------------------------------

export interface SyncedAirport {
  traffic: AirportTraffic;
  items: AirportNodeItem[];
  title: string;
}

function timeoutSignal(ms: number): AbortSignal | undefined {
  const holder = AbortSignal as unknown as { timeout?: (ms: number) => AbortSignal; new (): AbortSignal };
  if (typeof holder.timeout === "function") return holder.timeout(ms);
  try {
    const controller = new AbortController();
    setTimeout(() => controller.abort(), ms);
    return controller.signal;
  } catch {
    return undefined;
  }
}

function titleFromHeaders(headers: { get(name: string): string | null }): string {
  const title = headers.get("Profile-Title");
  if (title) {
    try { return decodeURIComponent(title); } catch { return title; }
  }
  const cd = headers.get("Content-Disposition") ?? "";
  const star = cd.match(/filename\*=(?:utf-8'')?([^;]+)/i);
  if (star) {
    try { return decodeURIComponent(star[1].trim()).replace(/\.yaml$/i, ""); } catch { /* ignore */ }
  }
  const plain = cd.match(/filename="?([^";]+)"?/i);
  if (plain) return plain[1].trim().replace(/\.yaml$/i, "");
  return "";
}

function parseBodyItems(content: string): AirportNodeItem[] {
  return isClashYAML(content) ? parseClashYAML(content) : parseBase64Sub(content);
}

export async function syncAirportSubscription(
  url: string,
  fetchFn: typeof fetch = fetch,
  timeoutMs = 15_000,
): Promise<SyncedAirport> {
  const traffic: AirportTraffic = {};
  let title = "";
  let fallbackBody: string | null = null;

  // 1) Clash UA: harvest Subscription-Userinfo; retain body as fallback for
  //    one-time/count-limited subscription URLs.
  try {
    const resp = await fetchFn(url, {
      headers: { "User-Agent": "Clash/1.18.0" },
      signal: timeoutSignal(timeoutMs),
    });
    mergeTraffic(traffic, parseSubscriptionUserinfo(resp.headers.get("Subscription-Userinfo")));
    if (!title) title = titleFromHeaders(resp.headers);
    if (resp.ok) {
      fallbackBody = await resp.text().catch(() => null);
    }
  } catch { /* fall through to the body fetch */ }

  // 2) v2rayN UA: stable base64 body.
  let items: AirportNodeItem[] = [];
  let secondError: unknown = null;
  try {
    const resp = await fetchFn(url, {
      headers: { "User-Agent": "v2rayN/6.31" },
      signal: timeoutSignal(timeoutMs),
    });
    mergeTraffic(traffic, parseSubscriptionUserinfo(resp.headers.get("Subscription-Userinfo")));
    if (!title) title = titleFromHeaders(resp.headers);
    if (!resp.ok) throw new Error(`subscription request failed with HTTP ${resp.status}`);
    const content = await resp.text();
    items = parseBodyItems(content);
    if (items.length === 0 && fallbackBody && fallbackBody !== content) {
      const fallbackItems = parseBodyItems(fallbackBody);
      if (fallbackItems.length > 0) items = fallbackItems;
    }
  } catch (error) {
    secondError = error;
  }
  if (items.length === 0) {
    if (fallbackBody) {
      const fallbackItems = parseBodyItems(fallbackBody);
      if (fallbackItems.length > 0) items = fallbackItems;
    }
  }
  if (items.length === 0 && secondError) {
    throw secondError instanceof Error ? secondError : new Error(String(secondError));
  }
  return { traffic, items, title };
}

/** Try to discover a subscription display name from response headers. */
export async function fetchSubscriptionName(
  url: string,
  fetchFn: typeof fetch = fetch,
): Promise<string> {
  try {
    const resp = await fetchFn(url, {
      headers: { "User-Agent": "Clash/1.18.0" },
      signal: timeoutSignal(8_000),
    });
    const title = titleFromHeaders(resp.headers);
    if (title) {
      void resp.body?.cancel().catch(() => undefined);
      return title;
    }
    await resp.body?.cancel().catch(() => undefined);
  } catch { /* ignore */ }
  return "";
}

/**
 * Airport subscription import, ported from nodectl internal/service/airport.go:
 * - two-request sync (Clash UA for Subscription-Userinfo, v2rayN UA for body)
 * - parseBase64Sub / parseClashYAML / convertClashProxyToLink
 * - isInvalidNode filtering engine
 *
 * Deviation: also converts hysteria2/tuic/anytls/socks5 Clash proxies back to
 * share links (nodectl drops them); everything else mirrors the Go behavior.
 */
import { load as yamlLoad } from "js-yaml";
import { parseLinkToClashNode, safeBase64Decode } from "./links.js";
import { b64EncodeText } from "./singbox.js";

export interface AirportTraffic {
  upload: number;
  download: number;
  total: number;
  expire: number;
}

export interface AirportNodeItem {
  name: string;
  protocol: string;
  link: string;
  server: string;
  port: number;
}

export function parseSubscriptionUserinfo(header: string | null | undefined): AirportTraffic {
  const traffic: AirportTraffic = { upload: 0, download: 0, total: 0, expire: 0 };
  if (!header) return traffic;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    const val = parseInt(part.slice(eq + 1).trim(), 10) || 0;
    if (key === "upload") traffic.upload = val;
    else if (key === "download") traffic.download = val;
    else if (key === "total") traffic.total = val;
    else if (key === "expire") traffic.expire = val;
  }
  return traffic;
}

// ---------------------------------------------------------------------------
// Invalid-node filter (airport.go isInvalidNode)
// ---------------------------------------------------------------------------

const DUMMY_SERVERS = new Set(["127.0.0.1", "0.0.0.0", "localhost", "1.1.1.1", "8.8.8.8", "1.0.0.1", "114.114.114.114"]);
const DATE_RANGE = /\d{1,4}[-./]\d{1,2}\s*[-~至]\s*\d{1,4}[-./]\d{1,2}/;
const IP_IN_NAME = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/;
const DOMAIN_IN_NAME = /[a-zA-Z0-9-]+\.(com|cn|net|org|xyz|io|me|top|pw|cc|info|biz|tv|ws|co|uk)/i;
const INVALID_KEYWORDS = [
  "到期", "剩余", "流量", "过期", "官网", "套餐", "重置",
  "更新", "群", "广告", "折", "优惠", "福利", "公告",
  "时间", "地址", "频道", "失联", "防联",
];

export function isInvalidNode(name: string, server: string, port: number): boolean {
  if (!port || port <= 0 || port > 65535) return true;
  if (DUMMY_SERVERS.has(server)) return true;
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
const getInt = (v: unknown): number => (typeof v === "number" ? Math.trunc(v) : 0);
const getBool = (v: unknown): boolean => v === true;
const getMap = (v: unknown): YamlMap => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as YamlMap) : {});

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
      return `ss://${auth}@${hostPort}${suffix}`;
    }
    case "trojan": {
      const params = new URLSearchParams();
      if (getString(p.sni)) params.set("sni", getString(p.sni));
      const network = getString(p.network);
      if (network) {
        params.set("type", network);
        const wsOpts = getMap(p["ws-opts"]);
        if (getString(wsOpts.path)) params.set("path", getString(wsOpts.path));
        const host = getString(getMap(wsOpts.headers).Host);
        if (host) params.set("host", host);
      }
      const qs = params.toString();
      return `trojan://${esc(getString(p.password))}@${hostPort}${qs ? `?${qs}` : ""}${suffix}`;
    }
    case "vmess": {
      const network0 = getString(p.network) || "tcp";
      const vj: Record<string, unknown> = {
        v: "2", ps: cleanName, add: server, port, id: getString(p.uuid),
        aid: getInt(p.alterId), scy: getString(p.cipher) || "auto", net: network0,
        type: "none", host: "", path: "", tls: "", sni: "",
      };
      if (getBool(p.tls)) {
        vj.tls = "tls";
        if (getString(p.servername)) vj.sni = getString(p.servername);
      }
      // httpupgrade is expressed as ws + v2ray-http-upgrade on the Clash side.
      let network = network0;
      if (network0 === "ws" || network0 === "httpupgrade") {
        const wsOpts = getMap(p["ws-opts"]);
        if (wsOpts["v2ray-http-upgrade"] === true) network = "httpupgrade";
        vj.net = network;
        if (getString(wsOpts.path)) vj.path = getString(wsOpts.path);
        const host = getString(getMap(wsOpts.headers).Host);
        if (host) vj.host = host;
      } else if (network0 === "http") {
        const httpOpts = getMap(p["http-opts"]);
        const pathArr = httpOpts.path;
        if (Array.isArray(pathArr) && typeof pathArr[0] === "string") vj.path = pathArr[0];
      } else if (network0 === "grpc") {
        const svc = getString(getMap(p["grpc-opts"])["grpc-service-name"]);
        if (svc) vj.path = svc;
      }
      return `vmess://${b64EncodeText(JSON.stringify(vj))}`;
    }
    case "vless": {
      const params = new URLSearchParams({ encryption: "none" });
      const network = getString(p.network);
      if (network) params.set("type", network);
      const realityOpts = getMap(p["reality-opts"]);
      const isReality = Object.keys(realityOpts).length > 0;
      if (isReality) {
        params.set("security", "reality");
        if (getString(p.servername)) params.set("sni", getString(p.servername));
        if (getString(realityOpts["public-key"])) params.set("pbk", getString(realityOpts["public-key"]));
        if (getString(realityOpts["short-id"])) params.set("sid", getString(realityOpts["short-id"]));
        if (getString(p["client-fingerprint"])) params.set("fp", getString(p["client-fingerprint"]));
        if (getString(p.flow)) params.set("flow", getString(p.flow));
      } else if (getBool(p.tls)) {
        params.set("security", "tls");
        if (getString(p.servername)) params.set("sni", getString(p.servername));
        if (getString(p.flow)) params.set("flow", getString(p.flow));
      }
      if (network === "ws" || network === "httpupgrade") {
        const wsOpts = getMap(p["ws-opts"]);
        if (getString(wsOpts.path)) params.set("path", getString(wsOpts.path));
        const host = getString(getMap(wsOpts.headers).Host);
        if (host) params.set("host", host);
      }
      return `vless://${getString(p.uuid)}@${hostPort}?${params.toString()}${suffix}`;
    }
    case "hysteria2": {
      const params = new URLSearchParams();
      if (getString(p.sni)) params.set("sni", getString(p.sni));
      if (p["skip-cert-verify"] === true) params.set("insecure", "1");
      const qs = params.toString();
      return `hy2://${esc(getString(p.password))}@${hostPort}${qs ? `?${qs}` : ""}${suffix}`;
    }
    case "tuic": {
      const params = new URLSearchParams();
      if (getString(p["congestion-controller"])) params.set("congestion_control", getString(p["congestion-controller"]));
      if (getString(p.sni)) params.set("sni", getString(p.sni));
      if (p["skip-cert-verify"] === true) params.set("insecure", "1");
      const qs = params.toString();
      return `tuic://${getString(p.uuid)}:${esc(getString(p.password))}@${hostPort}${qs ? `?${qs}` : ""}${suffix}`;
    }
    case "anytls": {
      const params = new URLSearchParams();
      if (getString(p.sni)) params.set("sni", getString(p.sni));
      if (p["skip-cert-verify"] === true) params.set("insecure", "1");
      const qs = params.toString();
      return `anytls://${esc(getString(p.password))}@${hostPort}${qs ? `?${qs}` : ""}${suffix}`;
    }
    case "socks5": {
      return `socks5://${esc(getString(p.username))}:${esc(getString(p.password))}@${hostPort}${suffix}`;
    }
    case "http": {
      const scheme = getBool(p.tls) ? "https" : "http";
      const params = new URLSearchParams();
      if (getString(p.sni)) params.set("sni", getString(p.sni));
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
}

export async function syncAirportSubscription(
  url: string,
  fetchFn: typeof fetch = fetch,
  timeoutMs = 15_000,
): Promise<SyncedAirport> {
  const traffic: AirportTraffic = { upload: 0, download: 0, total: 0, expire: 0 };
  const mergeTraffic = (header: string | null) => {
    const parsed = parseSubscriptionUserinfo(header);
    if (parsed.upload) traffic.upload = parsed.upload;
    if (parsed.download) traffic.download = parsed.download;
    if (parsed.total) traffic.total = parsed.total;
    if (parsed.expire) traffic.expire = parsed.expire;
  };

  // 1) Clash UA: harvest Subscription-Userinfo header (body discarded).
  try {
    const resp = await fetchFn(url, {
      headers: { "User-Agent": "Clash/1.18.0" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    mergeTraffic(resp.headers.get("Subscription-Userinfo"));
    await resp.body?.cancel().catch(() => undefined);
  } catch { /* fall through to the body fetch */ }

  // 2) v2rayN UA: stable base64 body.
  const resp = await fetchFn(url, {
    headers: { "User-Agent": "v2rayN/6.31" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (traffic.total === 0) mergeTraffic(resp.headers.get("Subscription-Userinfo"));
  const content = await resp.text();

  const items = isClashYAML(content) ? parseClashYAML(content) : parseBase64Sub(content);
  return { traffic, items };
}

/** Try to discover a subscription display name from response headers. */
export async function fetchSubscriptionName(
  url: string,
  fetchFn: typeof fetch = fetch,
): Promise<string> {
  try {
    const resp = await fetchFn(url, {
      headers: { "User-Agent": "Clash/1.18.0" },
      signal: AbortSignal.timeout(8_000),
    });
    const title = resp.headers.get("Profile-Title");
    if (title) {
      try { return decodeURIComponent(title); } catch { return title; }
    }
    const cd = resp.headers.get("Content-Disposition") ?? "";
    const star = cd.match(/filename\*=(?:utf-8'')?([^;]+)/i);
    if (star) {
      try { return decodeURIComponent(star[1].trim().replace(/\.yaml$/i, "")); } catch { /* ignore */ }
    }
    const plain = cd.match(/filename="?([^";]+)"?/i);
    if (plain) return plain[1].trim().replace(/\.yaml$/i, "");
    await resp.body?.cancel().catch(() => undefined);
  } catch { /* ignore */ }
  return "";
}

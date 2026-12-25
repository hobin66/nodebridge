import type {
  PluginRequest,
  PluginResponse,
  PluginServer,
} from "@komari-monitor/plugin-sdk";
import { definePlugin } from "@komari-monitor/plugin-sdk";
import {
  generateSingboxConfig,
  needsSelfSignedCert,
  regenerateSecrets,
  enabledProtocols,
} from "./lib/singbox.js";
import {
  isInvalidNode,
  syncAirportSubscription,
} from "./lib/airport.js";
import {
  buildClashProxies,
  generateV2RayBase64,
  renderRawProviderYaml,
  selfNodeLinks,
  subscriptionUserinfo,
} from "./lib/subscription.js";
import {
  loadModuleCatalog,
  parseCustomRules,
  renderClashConfig,
} from "./lib/clash.js";
import {
  AGENT_CONFIG,
  AGENT_CONFIG_NEW,
  AGENT_WORKDIR,
  SCRIPT_DIR,
  deployScript,
  installScript,
  probeScript,
  removeScript,
  statusScript,
} from "./lib/scripts.js";
import { detectNameFromLink, detectProtocolFromLink } from "./lib/links.js";
import {
  defaultState,
  ensureManagedNode,
  normalizeProtocolConfig,
  normalizeState,
  type AirportNode,
  type ManagedNode,
  type NodeBridgeState,
} from "./lib/state.js";
import type { KomariNodeInfo, RoutingType } from "./lib/types.js";

const server = globalThis.require("server") as PluginServer;

type DynCall = (method: string, params?: unknown) => Promise<any>;
const dynCall = server.call as unknown as DynCall;

const VERSION = "0.5.0";
// bump on state shape changes
const STATE_FILE = "state.json";

// ---------------------------------------------------------------------------
// Storage (__storageDir__/state.json, atomic tmp+rename)
// ---------------------------------------------------------------------------

interface FsLike {
  existsSync(path: string): boolean;
  readFileSync(path: string, encoding: "utf8"): string;
  writeFileSync(path: string, data: string, encoding: "utf8"): void;
  mkdirSync(path: string, options: { recursive: boolean }): void;
  renameSync(from: string, to: string): void;
}

let fsLike: FsLike | null = null;
try {
  fsLike = globalThis.require("fs") as FsLike;
} catch {
  fsLike = null;
}

const storageDir: string | null =
  ((globalThis as unknown as Record<string, unknown>).__storageDir__ as string | undefined) ?? null;
const statePath = storageDir && fsLike ? `${storageDir}/${STATE_FILE}` : null;

let state: NodeBridgeState = defaultState();
let storageOk = false;

function loadState(): void {
  if (!statePath || !fsLike) {
    console.warn("[nodebridge] no storage dir/fs available; running with in-memory state");
    return;
  }
  try {
    if (fsLike.existsSync(statePath)) {
      const raw = fsLike.readFileSync(statePath, "utf8");
      state = normalizeState(JSON.parse(raw));
    }
    storageOk = true;
  } catch (error) {
    console.error("[nodebridge] failed to load state, starting fresh:", error);
    // Preserve the corrupt file for manual recovery instead of silently
    // overwriting it on the next save.
    try {
      fsLike.renameSync(statePath, `${statePath}.corrupt`);
    } catch { /* best effort */ }
    state = defaultState();
    storageOk = true;
  }
}

function saveState(): void {
  if (!statePath || !fsLike) return;
  try {
    const tmp = `${statePath}.tmp`;
    fsLike.writeFileSync(tmp, JSON.stringify(state, null, 2), "utf8");
    fsLike.renameSync(tmp, statePath);
  } catch (error) {
    console.error("[nodebridge] failed to save state:", error);
    storageOk = false;
  }
}

loadState();

function newId(): string {
  const c = globalThis.crypto as Crypto & { randomUUID?: () => string };
  if (typeof c.randomUUID === "function") return c.randomUUID();
  const bytes = new Uint8Array(16);
  c.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex(bytes.subarray(0, 4))}-${hex(bytes.subarray(4, 6))}-${hex(bytes.subarray(6, 8))}-${hex(bytes.subarray(8, 10))}-${hex(bytes.subarray(10, 16))}`;
}

// ---------------------------------------------------------------------------
// Komari RPC helpers
// ---------------------------------------------------------------------------

async function fetchClients(): Promise<Map<string, KomariNodeInfo>> {
  const map = new Map<string, KomariNodeInfo>();
  try {
    const list = (await dynCall("admin:listClients")) as KomariNodeInfo[];
    if (Array.isArray(list)) {
      for (const client of list) {
        if (client && typeof client.uuid === "string") map.set(client.uuid, client);
      }
    }
  } catch (error) {
    console.error("[nodebridge] listClients failed:", error);
  }
  // Cache last-seen IPs for managed nodes so subscriptions keep a fallback
  // address when a live client record temporarily lacks one.
  let cacheChanged = false;
  for (const client of map.values()) {
    const managed = state.nodes[client.uuid];
    if (!managed) continue;
    const v4 = String(client.ipv4 ?? "").trim();
    const v6 = String(client.ipv6 ?? "").trim();
    if (v4 && v4 !== managed.lastIpv4) { managed.lastIpv4 = v4; cacheChanged = true; }
    if (v6 && v6 !== managed.lastIpv6) { managed.lastIpv6 = v6; cacheChanged = true; }
  }
  if (cacheChanged) saveState();
  return map;
}

/** Build Subscription-Userinfo from Komari's per-node traffic API. */
async function buildUserinfo(clients: Map<string, KomariNodeInfo>): Promise<string> {
  const traffic = new Map<string, { up: number; down: number; limit: number }>();
  for (const node of Object.values(state.nodes)) {
    if (node.role === 0) continue;
    try {
      const r = await dynCall("admin:getClientTraffic", { uuid: node.uuid });
      if (r && typeof r === "object") {
        const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
        traffic.set(node.uuid, {
          up: num(r.effective_up),
          down: num(r.effective_down),
          limit: num(r.traffic_limit),
        });
      }
    } catch { /* fall back to client-object fields */ }
  }
  return subscriptionUserinfo(state, clients, traffic);
}

async function execOnNode(
  uuid: string,
  command: string,
  waitSeconds = 20,
): Promise<any> {
  const params: Record<string, unknown> = { clients: [uuid], command };
  if (waitSeconds > 0) params.wait_seconds = waitSeconds;
  return dynCall("admin:exec", params);
}

function firstExecResult(exec: any): { exitCode?: number; output: string; taskId?: string; asyncOnly: boolean; raw: any } {
  const results = Array.isArray(exec?.results) ? exec.results : undefined;
  const first = results?.[0];
  return {
    exitCode: typeof first?.exit_code === "number" ? first.exit_code : undefined,
    output: typeof first?.result === "string" ? first.result : "",
    taskId: typeof exec?.task_id === "string" ? exec.task_id : undefined,
    asyncOnly: !results,
    raw: exec,
  };
}

async function runScriptOnNode(
  uuid: string,
  scriptName: string,
  scriptContent: string,
  waitSeconds: number,
): Promise<{ exitCode?: number; output: string; taskId?: string; asyncOnly: boolean }> {
  await execOnNode(uuid, `mkdir -p ${SCRIPT_DIR} ${AGENT_WORKDIR}`, 10);
  await dynCall("admin:fileWrite", {
    uuid,
    path: `${SCRIPT_DIR}/${scriptName}`,
    content: scriptContent,
  });
  const exec = await execOnNode(uuid, `sh ${SCRIPT_DIR}/${scriptName}`, waitSeconds);
  const first = firstExecResult(exec);
  return { exitCode: first.exitCode, output: first.output, taskId: first.taskId, asyncOnly: first.asyncOnly };
}

function parseKvLines(output: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of output.split("\n")) {
    const eq = line.indexOf("=");
    if (eq > 0) out[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
  }
  return out;
}

function hashString(s: string): string {
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) >>> 0;
  return h.toString(16).padStart(8, "0");
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

function sendJson(res: PluginResponse, status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(body, null, 2));
}

function sendText(res: PluginResponse, status: number, body: string, contentType = "text/plain; charset=utf-8"): void {
  res.statusCode = status;
  res.setHeader("Content-Type", contentType);
  res.end(body);
}

function errText(error: unknown): Record<string, unknown> {
  if (error instanceof Error) {
    const e = error as Error & { code?: unknown; data?: unknown };
    return { message: e.message, code: e.code, data: e.data };
  }
  return { message: String(error) };
}

function principalType(req: PluginRequest): string {
  return req.context.principal?.type ?? "anonymous";
}

function isAdminCaller(req: PluginRequest): boolean {
  const principal = req.context.principal;
  if (!principal) return false;
  if (principal.type === "user") return true;
  if (principal.type === "api_key") {
    // Scoped API keys carry their scopes in roles; only unscoped/full-access
    // keys (no roles) or explicit admin keys may drive deployment routes.
    const roles = principal.roles;
    if (!roles || roles.length === 0) return true;
    return roles.includes("admin");
  }
  return false;
}

function constantTimeEqual(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function requireAdmin(req: PluginRequest, res: PluginResponse): boolean {
  if (!isAdminCaller(req)) {
    sendJson(res, 401, { error: "admin login required", principal: principalType(req) });
    return false;
  }
  return true;
}

function parseBody(req: PluginRequest): Record<string, any> {
  if (!req.body || !req.body.trim()) return {};
  const parsed = JSON.parse(req.body) as unknown;
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("request body must be a JSON object");
  }
  return parsed as Record<string, any>;
}

async function pluginConfig(): Promise<{ subToken: string; publicBaseUrl: string }> {
  const cfg = await server.getConfig<Record<string, unknown>>();
  return {
    subToken: typeof cfg.subToken === "string" ? cfg.subToken.trim() : "",
    publicBaseUrl: typeof cfg.publicBaseUrl === "string" ? cfg.publicBaseUrl.trim().replace(/\/+$/, "") : "",
  };
}

function headerValue(req: PluginRequest, name: string): string {
  const v = req.headers[name.toLowerCase()];
  if (Array.isArray(v)) return v.join(",").split(",")[0].trim();
  return typeof v === "string" ? v.split(",")[0].trim() : "";
}

async function baseUrlFor(req: PluginRequest): Promise<string> {
  const { publicBaseUrl } = await pluginConfig();
  if (publicBaseUrl) return publicBaseUrl;
  const proto = headerValue(req, "x-forwarded-proto") || "http";
  const host = headerValue(req, "x-forwarded-host") || headerValue(req, "host") || "localhost";
  return `${proto}://${host}`;
}

/** Returns true when the request may proceed; sends the error response otherwise. */
async function checkSubToken(req: PluginRequest, res: PluginResponse): Promise<boolean> {
  const { subToken } = await pluginConfig();
  if (!subToken) {
    sendText(res, 503, "subscription token is not configured");
    return false;
  }
  if (!constantTimeEqual(req.query.token ?? "", subToken)) {
    sendText(res, 403, "Invalid Token");
    return false;
  }
  return true;
}

function setSubHeaders(res: PluginResponse, userinfo: string): void {
  const name = state.settings.subName || "NodeBridge";
  res.setHeader("profile-title", name);
  res.setHeader("Content-Disposition", `attachment; filename*=utf-8''${encodeURIComponent(name)}`);
  if (userinfo) res.setHeader("Subscription-Userinfo", userinfo);
}

// ---------------------------------------------------------------------------
// Airport sync (shared by admin endpoints and cron)
// ---------------------------------------------------------------------------

const airportSyncInFlight = new Set<string>();

async function syncAirportById(id: string): Promise<{ ok: boolean; error?: string; count?: number; title?: string }> {
  const sub = state.airportSubs.find((s) => s.id === id);
  if (!sub) return { ok: false, error: "airport subscription not found" };
  if (airportSyncInFlight.has(id)) return { ok: false, error: "sync already in progress" };
  airportSyncInFlight.add(id);
  try {
    const { traffic, items, title } = await syncAirportSubscription(sub.url);
    if (items.length === 0) return { ok: false, error: "subscription returned no parseable nodes", title };

    const statusByName = new Map<string, RoutingType>();
    for (const old of state.airportNodes) {
      if (old.subId === id && old.routingType !== 0) statusByName.set(old.name, old.routingType);
    }
    const filterInvalid = state.settings.filterInvalidAirportNodes;
    const next: AirportNode[] = [];
    items.forEach((item, index) => {
      if (filterInvalid && isInvalidNode(item.name, item.server, item.port)) return;
      next.push({
        id: newId(),
        subId: id,
        name: item.name,
        protocol: item.protocol,
        link: item.link,
        routingType: statusByName.get(item.name) ?? 0,
        originalIndex: index,
      });
    });
    if (next.length === 0) {
      return { ok: false, error: "all nodes were filtered as invalid; keeping previous nodes", title };
    }
    state.airportNodes = [...state.airportNodes.filter((n) => n.subId !== id), ...next];
    // Merge traffic by presence: missing header fields keep previous values.
    if (traffic.upload !== undefined) sub.upload = traffic.upload;
    if (traffic.download !== undefined) sub.download = traffic.download;
    if (traffic.total !== undefined) sub.total = traffic.total;
    if (traffic.expire !== undefined) sub.expire = traffic.expire;
    if (!sub.name && title) sub.name = title;
    sub.updatedAt = new Date().toISOString();
    saveState();
    return { ok: true, count: next.length, title };
  } catch (error) {
    return { ok: false, error: errText(error).message as string };
  } finally {
    airportSyncInFlight.delete(id);
  }
}

// ---------------------------------------------------------------------------
// Masking for admin state responses
// ---------------------------------------------------------------------------

const SECRET_PATHS: [string, string][] = [
  ["ss", "password"], ["hy2", "password"],
  ["tuic", "uuid"], ["tuic", "password"],
  ["reality", "uuid"], ["reality", "private_key"], ["reality", "short_id"],
  ["socks5", "username"], ["socks5", "password"],
  ["trojan", "password"], ["anytls", "password"],
  ["vmess", "uuid"], ["vless_tls", "uuid"], ["trojan_tls", "password"],
];

function maskNode(node: ManagedNode): Record<string, unknown> {
  const protocols = JSON.parse(JSON.stringify(node.protocols)) as Record<string, any>;
  let secretsConfigured = false;
  for (const [group, field] of SECRET_PATHS) {
    const value = protocols[group]?.[field];
    if (typeof value === "string" && value !== "") secretsConfigured = true;
    if (protocols[group]) protocols[group][field] = "";
  }
  return { ...node, protocols, secretsConfigured, secretsMasked: true };
}

/** Restore masked-out secrets from the stored node after a config save. */
function restoreSecrets(incoming: ManagedNode["protocols"], existing: ManagedNode["protocols"]): void {
  for (const [group, field] of SECRET_PATHS) {
    const inc = (incoming as any)[group]?.[field];
    const old = (existing as any)[group]?.[field];
    if ((inc === "" || inc === undefined) && typeof old === "string" && old !== "") {
      (incoming as any)[group][field] = old;
    }
  }
  // Reality public key follows the private key; keep the pair consistent.
  if (!incoming.reality.public_key && existing.reality.public_key) {
    incoming.reality.public_key = existing.reality.public_key;
  }
}

// ---------------------------------------------------------------------------
// Public / health routes
// ---------------------------------------------------------------------------

server.route("GET", "/nodebridge/health", async (req, res) => {
  const { subToken } = await pluginConfig();
  sendJson(res, 200, {
    ok: true,
    plugin: "nodebridge",
    version: VERSION,
    principal: principalType(req),
    storageOk,
    subTokenConfigured: subToken !== "",
    counts: {
      managedNodes: Object.values(state.nodes).filter((n) => n.role !== 0).length,
      airportSubs: state.airportSubs.length,
      customNodes: state.customNodes.length,
    },
  });
});

server.route("GET", "/nodebridge/sub/clash", async (req, res) => {
  if (!(await checkSubToken(req, res))) return;
  const clients = await fetchClients();
  const baseUrl = await baseUrlFor(req);
  const { subToken } = await pluginConfig();
  const body = renderClashConfig(state, { baseUrl, token: subToken });
  res.statusCode = 200;
  res.setHeader("Content-Type", "text/yaml; charset=utf-8");
  setSubHeaders(res, await buildUserinfo(clients));
  res.end(body);
});

for (const bucket of [1, 2] as const) {
  server.route("GET", `/nodebridge/sub/raw/${bucket}`, async (req, res) => {
    if (!(await checkSubToken(req, res))) return;
    const clients = await fetchClients();
    res.statusCode = 200;
    res.setHeader("Content-Type", "text/yaml; charset=utf-8");
    setSubHeaders(res, await buildUserinfo(clients));
    res.end(renderRawProviderYaml(state, clients, bucket));
  });
}

server.route("GET", "/nodebridge/sub/v2ray", async (req, res) => {
  if (!(await checkSubToken(req, res))) return;
  const clients = await fetchClients();
  res.statusCode = 200;
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  setSubHeaders(res, await buildUserinfo(clients));
  res.end(generateV2RayBase64(state, clients));
});

server.route("GET", "/nodebridge/sub/rules/direct", async (req, res) => {
  if (!(await checkSubToken(req, res))) return;
  sendText(res, 200, parseCustomRules(state.clash.customDirectRaw));
});

async function handleProxyRules(req: PluginRequest, res: PluginResponse, id: string): Promise<void> {
  if (!(await checkSubToken(req, res))) return;
  const rule = state.clash.customProxyRules.find((r) => r.id === id);
  if (!rule) {
    sendText(res, 404, "custom proxy rule not found");
    return;
  }
  sendText(res, 200, parseCustomRules(rule.content));
}

server.route("GET", "/nodebridge/sub/rules/proxy", async (req, res) => {
  await handleProxyRules(req, res, req.query.id ?? "");
});

// Wildcard form used by the Clash template (/sub/rules/proxy/<id>?token=...).
// Registration is best-effort: if the engine rejects wildcards the ?id= form
// above still works, but the plugin must not fail to load over it.
try {
  server.route("GET", "/nodebridge/sub/rules/proxy/*", async (req, res) => {
    const match = /\/nodebridge\/sub\/rules\/proxy\/([^/?]+)/.exec(req.url);
    await handleProxyRules(req, res, match ? decodeURIComponent(match[1]) : "");
  });
} catch (error) {
  console.warn("[nodebridge] wildcard proxy-rules route unavailable:", errText(error));
}

// ---------------------------------------------------------------------------
// Admin: state overview
// ---------------------------------------------------------------------------

server.route("GET", "/nodebridge/admin/state", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const clients = await fetchClients();
  sendJson(res, 200, {
    ok: true,
    version: VERSION,
    storageOk,
    clients: [...clients.values()].map((c) => ({
      uuid: c.uuid,
      name: c.name,
      ipv4: c.ipv4 ?? "",
      ipv6: c.ipv6 ?? "",
      region: c.region ?? "",
      trafficLimit: typeof c.traffic_limit === "number" ? c.traffic_limit : 0,
    })),
    nodes: Object.values(state.nodes).map(maskNode),
    airportSubs: state.airportSubs,
    // Share links carry credentials; the admin UI does not need them here.
    airportNodes: state.airportNodes.map((n) => ({ ...n, link: "" })),
    customNodes: state.customNodes.map((n) => ({ ...n, link: "" })),
    clash: state.clash,
    settings: state.settings,
  });
});

// Spike endpoint kept for capability self-checks (exec/file APIs per step).
server.route("GET", "/nodebridge/admin/spike", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const uuid = (req.query.uuid ?? "").trim();
  if (!uuid) {
    sendJson(res, 400, { error: "query param ?uuid=<client uuid> is required" });
    return;
  }
  const steps: Record<string, unknown> = {};
  try {
    steps.serverVersion = await server.call("common:getVersion");
  } catch (error) {
    steps.serverVersion = { error: errText(error) };
  }
  try {
    const exec = await execOnNode(uuid, "echo nodebridge-spike; uname -sm; id -u; echo spike-exit-ok", 20);
    const first = firstExecResult(exec);
    steps.exec = {
      task_id: first.taskId,
      completed: exec?.completed,
      timed_out: exec?.timed_out,
      exit_code: first.exitCode,
      output: first.output.slice(0, 1000),
      asyncOnly: first.asyncOnly,
    };
  } catch (error) {
    steps.exec = { error: errText(error) };
  }
  const marker = `nodebridge-spike-${Date.now()}`;
  const spikePath = "/tmp/nodebridge-spike.txt";
  try {
    steps.fileWrite = await dynCall("admin:fileWrite", { uuid, path: spikePath, content: marker + "\n" });
  } catch (error) {
    steps.fileWrite = { error: errText(error) };
  }
  try {
    const read = await dynCall("admin:fileRead", { uuid, path: spikePath, limit: 4096 });
    steps.fileRead = {
      bytes_read: read?.bytes_read,
      match: typeof read?.content === "string" && read.content.includes(marker),
    };
  } catch (error) {
    steps.fileRead = { error: errText(error) };
  }
  try {
    steps.fileDelete = await dynCall("admin:fileDelete", { uuid, path: spikePath });
  } catch (error) {
    steps.fileDelete = { error: errText(error) };
  }
  const failed = Object.values(steps).some(
    (v) => v !== null && typeof v === "object" && "error" in (v as Record<string, unknown>),
  );
  sendJson(res, 200, { ok: !failed, uuid, steps });
});

// ---------------------------------------------------------------------------
// Admin: node configuration
// ---------------------------------------------------------------------------

server.route("POST", "/nodebridge/admin/node/config", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const uuid = String(body.uuid ?? "").trim();
  if (!uuid) { sendJson(res, 400, { error: "uuid is required" }); return; }

  const rawCustomIp = (body.protocols as any)?.custom_ip;
  if (typeof rawCustomIp === "string" && rawCustomIp.trim()) {
    const cip = rawCustomIp.trim();
    if (/[\s/]/.test(cip) || cip.includes("://")) {
      sendJson(res, 400, { error: "custom_ip must be a bare IP or domain (no scheme, path or port)" });
      return;
    }
    if (!cip.startsWith("[") && (cip.match(/:/g) ?? []).length === 1) {
      sendJson(res, 400, { error: "custom_ip must be a bare IP or domain without a port" });
      return;
    }
  }

  const node = ensureManagedNode(state, uuid);
  if (body.role !== undefined) {
    const role = typeof body.role === "number" ? body.role : parseInt(String(body.role), 10);
    if (role !== 0 && role !== 1 && role !== 2) { sendJson(res, 400, { error: "role must be 0, 1 or 2" }); return; }
    node.role = role as RoutingType;
  }
  if (typeof body.ipMode === "number") node.ipMode = body.ipMode;
  if (Array.isArray(body.disabledLinks)) {
    node.disabledLinks = body.disabledLinks.filter((x: unknown) => typeof x === "string");
  }
  if (body.protocols && typeof body.protocols === "object") {
    const incoming = normalizeProtocolConfig(body.protocols);
    incoming.custom_ip = incoming.custom_ip.trim().replace(/^\[|\]$/g, "");
    restoreSecrets(incoming, node.protocols);
    node.protocols = incoming;
  }
  saveState();
  sendJson(res, 200, { ok: true, node: maskNode(node) });
});

server.route("POST", "/nodebridge/admin/node/reset-links", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const uuid = String(body.uuid ?? "").trim();
  if (!uuid) { sendJson(res, 400, { error: "uuid is required" }); return; }
  const node = ensureManagedNode(state, uuid);
  regenerateSecrets(node.protocols);
  saveState();
  sendJson(res, 200, { ok: true, note: "secrets regenerated; redeploy the node to apply", node: maskNode(node) });
});

/** Adopt an existing nodectl agent deployment: import its protocols.json
 *  (ports + secrets preserved, so existing client links keep working). */
server.route("POST", "/nodebridge/admin/node/adopt", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const uuid = String(body.uuid ?? "").trim();
  if (!uuid) { sendJson(res, 400, { error: "uuid is required" }); return; }
  const sourcePath = typeof body.path === "string" && body.path ? body.path : "/var/lib/nodectl-agent/protocols.json";
  try {
    const read = await dynCall("admin:fileRead", { uuid, path: sourcePath, limit: 1024 * 1024 });
    const content = typeof read?.content === "string" ? read.content : "";
    if (!content) throw new Error(`empty or unreadable file at ${sourcePath}`);
    const parsed = JSON.parse(content) as unknown;
    const node = ensureManagedNode(state, uuid);
    node.protocols = normalizeProtocolConfig(parsed);
    if (body.role === 1 || body.role === 2 || body.role === 0) node.role = body.role;
    saveState();
    sendJson(res, 200, {
      ok: true,
      adoptedFrom: sourcePath,
      enabledProtocols: enabledProtocols(node.protocols),
      node: maskNode(node),
      note: "ports and secrets preserved; deploy to take over management (stop the old nodectl-agent service first)",
    });
  } catch (error) {
    sendJson(res, 502, { error: errText(error).message, detail: errText(error) });
  }
});

server.route("GET", "/nodebridge/admin/node/singbox-config", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const uuid = (req.query.uuid ?? "").trim();
  if (!uuid) { sendJson(res, 400, { error: "query param ?uuid= is required" }); return; }
  const node = ensureManagedNode(state, uuid);
  const config = generateSingboxConfig(node.protocols);
  sendText(res, 200, JSON.stringify(config, null, 2), "application/json; charset=utf-8");
});

server.route("GET", "/nodebridge/admin/node/links", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const uuid = (req.query.uuid ?? "").trim();
  if (!uuid) { sendJson(res, 400, { error: "query param ?uuid= is required" }); return; }
  const node = ensureManagedNode(state, uuid);
  const clients = await fetchClients();
  const entries = selfNodeLinks(clients.get(uuid), node, state);
  sendJson(res, 200, { ok: true, entries });
});

// ---------------------------------------------------------------------------
// Admin: deployment (probe / install / deploy / status / remove / task poll)
// ---------------------------------------------------------------------------

server.route("POST", "/nodebridge/admin/deploy/probe", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const uuid = String(body.uuid ?? "").trim();
  if (!uuid) { sendJson(res, 400, { error: "uuid is required" }); return; }
  try {
    const result = await runScriptOnNode(uuid, "probe.sh", probeScript(), 20);
    if (result.asyncOnly) {
      sendJson(res, 200, { ok: false, asyncOnly: true, taskId: result.taskId, note: "probe still running on agent; poll /nodebridge/admin/task" });
      return;
    }
    sendJson(res, 200, { ok: result.exitCode === 0, probe: parseKvLines(result.output), output: result.output.slice(-2000) });
  } catch (error) {
    sendJson(res, 502, { error: errText(error).message });
  }
});

server.route("POST", "/nodebridge/admin/deploy/install", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const uuid = String(body.uuid ?? "").trim();
  if (!uuid) { sendJson(res, 400, { error: "uuid is required" }); return; }
  let pinned = typeof body.version === "string" ? body.version.trim() : "";
  if (pinned && !/^v?\d+\.\d+\.\d+$/.test(pinned)) {
    sendJson(res, 400, { error: "version must look like v1.13.2 or 1.13.2" });
    return;
  }
  if (pinned && !pinned.startsWith("v")) pinned = `v${pinned}`;
  try {
    // Async: downloads can exceed the sync window. UI polls /admin/task.
    const result = await runScriptOnNode(uuid, "install.sh", installScript(pinned), 0);
    sendJson(res, 200, { ok: true, taskId: result.taskId, asyncOnly: result.asyncOnly });
  } catch (error) {
    sendJson(res, 502, { error: errText(error).message });
  }
});

server.route("POST", "/nodebridge/admin/deploy/status", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const uuid = String(body.uuid ?? "").trim();
  if (!uuid) { sendJson(res, 400, { error: "uuid is required" }); return; }
  try {
    const result = await runScriptOnNode(uuid, "status.sh", statusScript(), 20);
    if (result.asyncOnly) {
      sendJson(res, 200, { ok: false, asyncOnly: true, taskId: result.taskId, note: "status still running on agent; poll /nodebridge/admin/task" });
      return;
    }
    const status = parseKvLines(result.output);
    const node = state.nodes[uuid];
    if (node && status.VERSION) {
      node.deployed = { ...(node.deployed ?? {}), binaryVersion: status.VERSION };
      saveState();
    }
    sendJson(res, 200, { ok: result.exitCode === 0, status, output: result.output.slice(-1500) });
  } catch (error) {
    sendJson(res, 502, { error: errText(error).message });
  }
});

server.route("POST", "/nodebridge/admin/deploy", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const uuid = String(body.uuid ?? "").trim();
  if (!uuid) { sendJson(res, 400, { error: "uuid is required" }); return; }
  const node = ensureManagedNode(state, uuid);
  if (node.role === 0) {
    sendJson(res, 400, { error: "node is not designated as direct (1) or landing (2); set its role first" });
    return;
  }
  try {
    const configJson = JSON.stringify(generateSingboxConfig(node.protocols), null, 2);
    const configHash = hashString(configJson);
    await execOnNode(uuid, `mkdir -p ${SCRIPT_DIR} ${AGENT_WORKDIR}`, 10);
    await dynCall("admin:fileWrite", { uuid, path: AGENT_CONFIG_NEW, content: configJson });
    const result = await runScriptOnNode(uuid, "deploy.sh", deployScript(needsSelfSignedCert(node.protocols)), 60);
    if (result.asyncOnly) {
      sendJson(res, 200, {
        ok: false, asyncOnly: true, taskId: result.taskId,
        note: "deploy still running on agent (sync wait timed out); poll the task, then re-check status — do not redeploy concurrently",
      });
      return;
    }
    const kv = parseKvLines(result.output);
    const ok = result.exitCode === 0 && kv.DEPLOY_OK === "1";
    node.deployed = {
      ...(node.deployed ?? {}),
      lastDeployAt: new Date().toISOString(),
      configHash: ok ? configHash : node.deployed?.configHash,
      binaryVersion: kv.VERSION || node.deployed?.binaryVersion,
      lastError: ok ? undefined : result.output.slice(-500) || `exit ${result.exitCode}`,
    };
    saveState();
    sendJson(res, ok ? 200 : 502, { ok, exitCode: result.exitCode, deploy: kv, output: result.output.slice(-3000) });
  } catch (error) {
    sendJson(res, 502, { error: errText(error).message });
  }
});

server.route("POST", "/nodebridge/admin/deploy/remove", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const uuid = String(body.uuid ?? "").trim();
  if (!uuid) { sendJson(res, 400, { error: "uuid is required" }); return; }
  try {
    const result = await runScriptOnNode(uuid, "remove.sh", removeScript(body.clean === true), 30);
    if (result.asyncOnly) {
      sendJson(res, 200, { ok: false, asyncOnly: true, taskId: result.taskId, note: "remove still running on agent; poll /nodebridge/admin/task" });
      return;
    }
    const kv = parseKvLines(result.output);
    const ok = result.exitCode === 0 && kv.REMOVE_OK === "1";
    if (ok && state.nodes[uuid]) {
      state.nodes[uuid].deployed = undefined;
      saveState();
    }
    sendJson(res, ok ? 200 : 502, { ok, output: result.output.slice(-1500) });
  } catch (error) {
    sendJson(res, 502, { error: errText(error).message });
  }
});

server.route("GET", "/nodebridge/admin/task", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const taskId = (req.query.taskId ?? "").trim();
  const uuid = (req.query.uuid ?? "").trim();
  if (!taskId) { sendJson(res, 400, { error: "query param ?taskId= is required" }); return; }
  try {
    let task: any;
    try {
      task = await dynCall("admin:getTaskById", { task_id: taskId });
    } catch {
      task = uuid
        ? await dynCall("admin:getSpecificTaskResult", { task_id: taskId, uuid })
        : null;
    }
    sendJson(res, 200, { ok: true, task });
  } catch (error) {
    sendJson(res, 502, { error: errText(error).message });
  }
});

// ---------------------------------------------------------------------------
// Admin: airport subscriptions & custom nodes
// ---------------------------------------------------------------------------

server.route("POST", "/nodebridge/admin/airport/add", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const url = String(body.url ?? "").trim();
  if (!url) { sendJson(res, 400, { error: "url is required" }); return; }
  const name = String(body.name ?? "").trim();
  const sub = {
    id: newId(), name, url,
    upload: 0, download: 0, total: 0, expire: 0,
    updatedAt: "",
  };
  state.airportSubs.push(sub);
  saveState();
  // syncAirportById fills sub.name from response titles when empty; avoid a
  // separate pre-flight request against (possibly one-time) subscription URLs.
  const sync = await syncAirportById(sub.id);
  if (!sub.name) {
    sub.name = sync.title || "机场订阅";
    saveState();
  }
  sendJson(res, 200, { ok: sync.ok, sync, sub });
});

server.route("POST", "/nodebridge/admin/airport/sync", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const sync = await syncAirportById(String(body.id ?? ""));
  sendJson(res, 200, { ok: sync.ok, sync, sub: state.airportSubs.find((s) => s.id === body.id) ?? null });
});

server.route("POST", "/nodebridge/admin/airport/edit", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const sub = state.airportSubs.find((s) => s.id === body.id);
  if (!sub) { sendJson(res, 404, { error: "airport subscription not found" }); return; }
  const urlChanged = typeof body.url === "string" && body.url.trim() && body.url.trim() !== sub.url;
  if (typeof body.name === "string" && body.name.trim()) sub.name = body.name.trim();
  if (urlChanged) sub.url = body.url.trim();
  saveState();
  let sync: Awaited<ReturnType<typeof syncAirportById>> | undefined;
  if (urlChanged) sync = await syncAirportById(sub.id);
  sendJson(res, 200, { ok: true, sync, sub });
});

server.route("POST", "/nodebridge/admin/airport/delete", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  state.airportSubs = state.airportSubs.filter((s) => s.id !== body.id);
  state.airportNodes = state.airportNodes.filter((n) => n.subId !== body.id);
  saveState();
  sendJson(res, 200, { ok: true });
});

server.route("POST", "/nodebridge/admin/airport/node-routing", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const node = state.airportNodes.find((n) => n.id === body.nodeId);
  if (!node) { sendJson(res, 404, { error: "airport node not found" }); return; }
  const rt = typeof body.routingType === "number" ? body.routingType : parseInt(String(body.routingType), 10);
  if (rt !== 0 && rt !== 1 && rt !== 2) { sendJson(res, 400, { error: "routingType must be 0, 1 or 2" }); return; }
  node.routingType = rt as RoutingType;
  saveState();
  sendJson(res, 200, { ok: true, node });
});

server.route("POST", "/nodebridge/admin/custom-nodes/add", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const links = String(body.link ?? "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  if (links.length === 0) { sendJson(res, 400, { error: "link is required" }); return; }
  const rtRaw = typeof body.routingType === "number" ? body.routingType : parseInt(String(body.routingType ?? "1"), 10);
  const routingType = (rtRaw === 2 ? 2 : rtRaw === 0 ? 0 : 1) as RoutingType;
  const added = links.map((link) => ({
    id: newId(),
    link,
    name: detectNameFromLink(link),
    protocol: detectProtocolFromLink(link),
    routingType,
    createdAt: new Date().toISOString(),
  }));
  state.customNodes.push(...added);
  saveState();
  sendJson(res, 200, { ok: true, added });
});

server.route("POST", "/nodebridge/admin/custom-nodes/update", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const node = state.customNodes.find((n) => n.id === body.id);
  if (!node) { sendJson(res, 404, { error: "custom node not found" }); return; }
  if (typeof body.link === "string" && body.link.trim()) {
    node.link = body.link.trim();
    node.name = detectNameFromLink(node.link);
    node.protocol = detectProtocolFromLink(node.link);
  }
  if (body.routingType === 0 || body.routingType === 1 || body.routingType === 2) node.routingType = body.routingType;
  saveState();
  sendJson(res, 200, { ok: true, node });
});

server.route("POST", "/nodebridge/admin/custom-nodes/delete", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  state.customNodes = state.customNodes.filter((n) => n.id !== body.id);
  saveState();
  sendJson(res, 200, { ok: true });
});

// ---------------------------------------------------------------------------
// Admin: clash settings & global settings
// ---------------------------------------------------------------------------

server.route("GET", "/nodebridge/admin/clash", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  sendJson(res, 200, {
    ok: true,
    catalog: loadModuleCatalog(),
    clash: state.clash,
    settings: state.settings,
  });
});

server.route("POST", "/nodebridge/admin/clash/save", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  // Names become YAML keys and rule targets in Mihomo; reject anything that
  // would corrupt the config or collide with built-ins before mutating state.
  {
    const nameProblems: string[] = [];
    const badName = (n: unknown): boolean =>
      typeof n !== "string" || !n || /[,\:#[\]{}"'\\\n\r\u0000-\u001f]/.test(n) || n.startsWith("-");
    const checkNames = (kind: string, list: unknown, reserved?: Set<string>) => {
      if (!Array.isArray(list)) return;
      const seen = new Set<string>();
      for (const item of list) {
        const n = (item as any)?.name;
        if (badName(n)) { nameProblems.push(`${kind} 名称非法: ${String(n)}`); continue; }
        if (seen.has(n)) nameProblems.push(`${kind} 名称重复: ${n}`);
        seen.add(n);
        if (reserved?.has(n)) nameProblems.push(`${kind} 名称与内置冲突: ${n}`);
      }
    };
    const builtinModuleNames = new Set(loadModuleCatalog().modules.map((m) => m.name));
    const RESERVED_GROUPS = new Set(["总模式", "🇨🇳 大陆", "⛔️ 拒绝连接", "💠 中转选择", "订阅更新", "DNS连接", "漏网之鱼"]);
    checkNames("自定义模块", body.customModules, builtinModuleNames);
    const customModuleNames = new Set<string>(builtinModuleNames);
    if (Array.isArray(body.customModules)) {
      for (const m of body.customModules) if (typeof m?.name === "string") customModuleNames.add(m.name);
    }
    checkNames("自定义代理组", body.customProxyRules, new Set([...RESERVED_GROUPS, ...customModuleNames]));
    if (nameProblems.length) {
      sendJson(res, 400, { error: nameProblems.join("; ") });
      return;
    }
  }
  if (Array.isArray(body.activeModules)) {
    state.clash.activeModules = body.activeModules.filter((x: unknown) => typeof x === "string");
  }
  if (Array.isArray(body.customModules)) {
    state.clash.customModules = body.customModules.filter(
      (m: any) => m && typeof m === "object" && typeof m.name === "string" && m.name,
    );
  }
  if (Array.isArray(body.customProxyRules)) {
    state.clash.customProxyRules = body.customProxyRules
      .filter((r: any) => r && typeof r === "object" && typeof r.name === "string" && r.name)
      .map((r: any) => ({
        id: typeof r.id === "string" && r.id ? r.id : newId(),
        name: String(r.name),
        icon: typeof r.icon === "string" ? r.icon : "",
        content: typeof r.content === "string" ? r.content : "",
      }));
  }
  if (typeof body.customDirectRaw === "string") state.clash.customDirectRaw = body.customDirectRaw;
  if (typeof body.customDirectIcon === "string") state.clash.customDirectIcon = body.customDirectIcon;
  saveState();
  sendJson(res, 200, { ok: true, clash: state.clash });
});

server.route("POST", "/nodebridge/admin/settings/save", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  let body: Record<string, any>;
  try { body = parseBody(req); } catch (error) { sendJson(res, 400, { error: errText(error).message }); return; }
  const s = state.settings;
  if (typeof body.ipStrategy === "string") s.ipStrategy = body.ipStrategy;
  if (typeof body.useFlag === "boolean") s.useFlag = body.useFlag;
  if (typeof body.proxiesInterval === "number" && body.proxiesInterval > 0) s.proxiesInterval = Math.trunc(body.proxiesInterval);
  if (typeof body.rulesInterval === "number" && body.rulesInterval > 0) s.rulesInterval = Math.trunc(body.rulesInterval);
  if (typeof body.publicRulesInterval === "number" && body.publicRulesInterval > 0) s.publicRulesInterval = Math.max(86400, Math.trunc(body.publicRulesInterval));
  if (typeof body.filterInvalidAirportNodes === "boolean") s.filterInvalidAirportNodes = body.filterInvalidAirportNodes;
  if (typeof body.subName === "string" && body.subName.trim()) s.subName = body.subName.trim();
  saveState();
  sendJson(res, 200, { ok: true, settings: s });
});

// ---------------------------------------------------------------------------
// Plugin RPC + periodic airport sync
// ---------------------------------------------------------------------------

server.registerRPC("plugin:nodebridgeHealth", () => ({
  version: VERSION,
  storageOk,
  managedNodes: Object.values(state.nodes).filter((n) => n.role !== 0).length,
  airportSubs: state.airportSubs.length,
  customNodes: state.customNodes.length,
}));

let airportCronCursor = 0;

async function syncAllAirportsCron(): Promise<void> {
  const subs = [...state.airportSubs];
  if (subs.length === 0) return;
  // Stay comfortably inside the plugin execution timeout; rotate the start
  // point so every subscription gets synced across rounds.
  const deadline = Date.now() + 90_000;
  const start = airportCronCursor % subs.length;
  let processed = 0;
  for (let i = 0; i < subs.length; i++) {
    if (Date.now() > deadline) break;
    const sub = subs[(start + i) % subs.length];
    processed++;
    try {
      const result = await syncAirportById(sub.id);
      if (!result.ok) console.warn(`[nodebridge] airport sync failed for ${sub.name}: ${result.error}`);
    } catch (error) {
      console.error("[nodebridge] airport sync cron error:", error);
    }
  }
  airportCronCursor = (start + processed) % subs.length;
}

// server.cron MUST be registered from load(), not at script top level:
// during initial script evaluation the manager has not assigned the
// instance runtime yet, and cron registration fails with
// 'plugin "nodebridge" runtime is not ready'.
definePlugin({
  load() {
    try {
      server.cron("@every 30m", syncAllAirportsCron);
    } catch (error) {
      console.warn("[nodebridge] cron registration failed (airport auto-sync disabled):", errText(error));
    }
  },
});

console.log(`[nodebridge] loaded v${VERSION}, storageOk=${storageOk}`);

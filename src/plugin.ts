import type {
  PluginRequest,
  PluginResponse,
  PluginServer,
} from "@komari-monitor/plugin-sdk";

const server = globalThis.require("server") as PluginServer;

/**
 * Spike build: verify the three capabilities the real implementation depends on.
 *
 * 1. `server.call("admin:exec", ...)` from inside a plugin (does it bypass the
 *    admin Step-Up 2FA check that applies to HTTP callers?)
 * 2. `admin:fileWrite` / `admin:fileRead` against a real agent.
 * 3. A token-protected public route reachable without a Komari login
 *    (this is what Clash clients will use to fetch subscriptions).
 *
 * Everything here is throwaway verification code; the MVP replaces the
 * handlers but keeps the same wiring.
 */

type DynCall = (method: string, params?: unknown) => Promise<any>;
const dynCall = server.call as unknown as DynCall;

const VERSION = "0.1.0-spike";
const SPIKE_FILE = "/tmp/nodebridge-spike.txt";

interface PluginConfig {
  subToken?: string;
}

function sendJson(res: PluginResponse, status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(body, null, 2));
}

function errText(error: unknown): Record<string, unknown> {
  if (error instanceof Error) {
    const e = error as Error & { code?: unknown; data?: unknown };
    return { message: e.message, code: e.code, data: e.data };
  }
  return { message: String(error) };
}

function truncate(text: unknown, max = 1000): string {
  const s = typeof text === "string" ? text : JSON.stringify(text ?? "");
  return s.length > max ? s.slice(0, max) + `…(truncated, ${s.length} chars)` : s;
}

function principalType(req: PluginRequest): string {
  return req.context.principal?.type ?? "anonymous";
}

/** Admin-only routes: logged-in user or API-key principal, never anonymous/agent. */
function isAdminCaller(req: PluginRequest): boolean {
  const t = principalType(req);
  return t === "user" || t === "api_key";
}

async function configuredSubToken(): Promise<string> {
  const cfg = await server.getConfig<PluginConfig & Record<string, unknown>>();
  return typeof cfg.subToken === "string" ? cfg.subToken.trim() : "";
}

server.route("GET", "/nodebridge/health", async (req, res) => {
  sendJson(res, 200, {
    ok: true,
    plugin: "nodebridge",
    version: VERSION,
    principal: principalType(req),
    subTokenConfigured: (await configuredSubToken()) !== "",
  });
});

/**
 * Public subscription endpoint (spike version: static minimal Clash config).
 * Reachable without a Komari session; guarded by the configured token only.
 */
server.route("GET", "/nodebridge/sub/clash", async (req, res) => {
  const expected = await configuredSubToken();
  if (!expected) {
    sendJson(res, 503, { error: "subscription token is not configured" });
    return;
  }
  if ((req.query.token ?? "") !== expected) {
    sendJson(res, 401, { error: "invalid token" });
    return;
  }
  res.statusCode = 200;
  res.setHeader("Content-Type", "text/yaml; charset=utf-8");
  res.setHeader("Subscription-Userinfo", "upload=0; download=0; total=0");
  res.end(
    [
      "# NodeBridge spike subscription (static placeholder)",
      "mixed-port: 7890",
      "mode: Rule",
      "proxies: []",
      "proxy-groups:",
      "  - name: SPIKE",
      "    type: select",
      "    proxies: [DIRECT]",
      "rules:",
      "  - MATCH,SPIKE",
      "",
    ].join("\n"),
  );
});

/**
 * Admin spike check against one agent:
 * exec -> fileWrite -> fileRead -> fileDelete, each step reported separately
 * so a Step-Up failure on exec does not hide the file-API results.
 */
server.route("GET", "/nodebridge/admin/spike", async (req, res) => {
  if (!isAdminCaller(req)) {
    sendJson(res, 401, { error: "admin login required", principal: principalType(req) });
    return;
  }
  const uuid = (req.query.uuid ?? "").trim();
  if (!uuid) {
    sendJson(res, 400, { error: "query param ?uuid=<client uuid> is required" });
    return;
  }

  const steps: Record<string, unknown> = {};

  try {
    const version = await server.call("common:getVersion");
    steps.serverVersion = version;
  } catch (error) {
    steps.serverVersion = { error: errText(error) };
  }

  try {
    const exec = await dynCall("admin:exec", {
      clients: [uuid],
      command: "echo nodebridge-spike; uname -sm; id -u; echo spike-exit-ok",
      wait_seconds: 20,
    });
    const first = Array.isArray(exec?.results) ? exec.results[0] : undefined;
    steps.exec = {
      task_id: exec?.task_id,
      completed: exec?.completed,
      timed_out: exec?.timed_out,
      offline_clients: exec?.offline_clients,
      exit_code: first?.exit_code,
      output: truncate(first?.result),
      // Older servers answer async-only; surface that instead of hiding it.
      asyncOnly: !Array.isArray(exec?.results),
    };
  } catch (error) {
    steps.exec = { error: errText(error) };
  }

  const marker = `nodebridge-spike-${Date.now()}`;
  try {
    steps.fileWrite = await dynCall("admin:fileWrite", {
      uuid,
      path: SPIKE_FILE,
      content: marker + "\n",
    });
  } catch (error) {
    steps.fileWrite = { error: errText(error) };
  }

  try {
    const read = await dynCall("admin:fileRead", {
      uuid,
      path: SPIKE_FILE,
      limit: 4096,
    });
    steps.fileRead = {
      bytes_read: read?.bytes_read,
      total_size: read?.total_size,
      match: typeof read?.content === "string" && read.content.includes(marker),
      content: truncate(read?.content, 200),
    };
  } catch (error) {
    steps.fileRead = { error: errText(error) };
  }

  try {
    steps.fileDelete = await dynCall("admin:fileDelete", { uuid, path: SPIKE_FILE });
  } catch (error) {
    steps.fileDelete = { error: errText(error) };
  }

  const failed = Object.values(steps).some(
    (v) => v !== null && typeof v === "object" && "error" in (v as Record<string, unknown>),
  );
  sendJson(res, 200, { ok: !failed, uuid, principal: principalType(req), steps });
});

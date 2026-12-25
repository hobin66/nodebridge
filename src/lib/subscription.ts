/**
 * Subscription rendering, ported from nodectl internal/service/subscription.go:
 * - GenerateRawNodesYAML  -> buildClashProxies + renderRawProviderYaml
 * - GenerateV2RaySubBase64 -> generateV2RayBase64
 * - GetSubscriptionUserinfo -> subscriptionUserinfo
 * - determineIPs           -> selectIPs (simplified: no per-protocol IP modes)
 * - ParseProxyLink naming  -> flag prefix + protocol prefix rules
 *
 * Tunnel/CF acceleration branches of the Go code are intentionally omitted
 * (no Cloudflare feature in this plugin).
 */
import { dump as yamlDump } from "js-yaml";
import { enabledProtocolNames, managedNodesByRole, type NodeBridgeState } from "./state.js";
import { generateLinks, b64Encode } from "./singbox.js";
import { clashNodeToYaml, getEmojiFlag, parseLinkToClashNode, renameNodeLink, type ClashNode } from "./links.js";
import { ROUTING_DIRECT, type KomariNodeInfo, type RoutingType } from "./types.js";
import type { ManagedNode } from "./state.js";

export interface SelfLinkEntry {
  protocol: string;
  uri: string;
  displayName: string;
}

interface IpChoice { ip: string; suffix: string }

function isV6(ip: string): boolean {
  return ip.includes(":");
}

/** determineIPs (simplified matrix; proto-level IP modes are not modeled). */
export function selectIPs(
  hasV4: boolean,
  hasV6: boolean,
  nodeIpMode: number,
  globalStrategy: string,
): IpChoice[] {
  let mode = nodeIpMode;
  if (mode !== 1 && mode !== 2 && mode !== 3) {
    switch (globalStrategy) {
      case "ipv4_only": mode = 1; break;
      case "ipv6_only": mode = 2; break;
      case "dual_stack": mode = 3; break;
      case "ipv6_prefer": mode = 5; break;
      default: mode = 4; break; // ipv4_prefer
    }
  }
  const wantV4 = mode === 1 || mode === 3 || mode === 4;
  const wantV6 = mode === 2 || mode === 3 || mode === 5;
  const picks: boolean[] = [];
  if (wantV4 && hasV4) picks.push(false);
  if (wantV6 && hasV6) picks.push(true);
  if (picks.length === 0) {
    // Fallback to whatever exists, preferring the strategy direction.
    if (mode === 5 || mode === 2) { if (hasV6) picks.push(true); else if (hasV4) picks.push(false); }
    else if (hasV4) picks.push(false); else if (hasV6) picks.push(true);
  }
  return picks.map((v6) => ({ ip: v6 ? "__V6__" : "__V4__", suffix: v6 ? "-V6" : "" }));
}

/** Generate the subscription entries for one self-hosted (managed) node. */
export function selfNodeLinks(
  client: KomariNodeInfo | undefined,
  managed: ManagedNode,
  state: NodeBridgeState,
): SelfLinkEntry[] {
  const cfg = managed.protocols;
  // Fall back to the last-seen Komari IPs when the live client record is
  // missing a stack (agent restart gap / deleted client), so a managed node
  // does not silently vanish from the subscription.
  const ipv4 = String(client?.ipv4 ?? "").trim() || managed.lastIpv4 || "";
  const ipv6 = String(client?.ipv6 ?? "").trim() || managed.lastIpv6 || "";
  const customIp = (cfg.custom_ip || "").trim();
  const nodeName = client?.name || cfg.host_suffix || managed.uuid.slice(0, 8);
  const enabled = enabledProtocolNames(managed);
  if (enabled.length === 0) return [];

  const flag = state.settings.useFlag ? getEmojiFlag(String(client?.region ?? "")) : "";

  // Custom IP short-circuits Komari-reported addresses.
  const ipChoices: { ip: string; suffix: string }[] = customIp
    ? [{ ip: customIp, suffix: isV6(customIp) ? "-V6" : "" }]
    : selectIPs(Boolean(ipv4), Boolean(ipv6), managed.ipMode, state.settings.ipStrategy)
        .map((c) => ({ ip: c.ip === "__V6__" ? ipv6 : ipv4, suffix: c.suffix }));

  const entries: SelfLinkEntry[] = [];
  for (const choice of ipChoices) {
    if (!choice.ip) continue;
    for (const link of generateLinks(cfg, choice.ip, nodeName)) {
      if (!enabled.includes(link.protocol)) continue;
      let displayName = enabled.length > 1 ? `${link.protocol}-${nodeName}${choice.suffix}` : `${nodeName}${choice.suffix}`;
      if (flag) displayName = `${flag} ${displayName.replace(flag, "").trim()}`;
      entries.push({
        protocol: link.protocol,
        uri: renameNodeLink(link.uri, displayName.trim()),
        displayName: displayName.trim(),
      });
    }
  }
  return entries;
}

function fallbackDirectNode(routingType: RoutingType): ClashNode {
  return {
    name: routingType === ROUTING_DIRECT ? "⚠️ 无中转-自动直连" : "⚠️ 无落地-自动直连",
    type: "direct",
    server: "",
    port: 0,
    udp: true,
    clientFingerprint: "chrome",
  };
}

/** All Clash proxies for one routing bucket (1=direct/relay, 2=landing). */
export function buildClashProxies(
  state: NodeBridgeState,
  clientsByUuid: Map<string, KomariNodeInfo>,
  routingType: RoutingType,
): ClashNode[] {
  const proxies: ClashNode[] = [];
  // Outbound nodes with port 0 poison a whole Mihomo provider; drop them
  // (direct/reject placeholders are exempt).
  const pushUsable = (node: ClashNode) => {
    if (node.type === "direct" || node.type === "reject" || node.port > 0) proxies.push(node);
  };

  for (const managed of managedNodesByRole(state, routingType)) {
    const client = clientsByUuid.get(managed.uuid);
    for (const entry of selfNodeLinks(client, managed, state)) {
      const node = parseLinkToClashNode(entry.uri, "");
      if (node) {
        node.name = entry.displayName;
        pushUsable(node);
      }
    }
  }

  const airportNodes = state.airportNodes
    .filter((n) => n.routingType === routingType)
    .sort((a, b) => a.subId.localeCompare(b.subId) || a.originalIndex - b.originalIndex);
  for (const anode of airportNodes) {
    const node = parseLinkToClashNode(anode.link, "");
    if (node) {
      node.name = anode.name;
      pushUsable(node);
    }
  }

  const customNodes = state.customNodes
    .filter((n) => n.routingType === routingType)
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  for (const cnode of customNodes) {
    const node = parseLinkToClashNode(cnode.link, "");
    if (node) {
      if (cnode.name && cnode.name !== "自定义节点") node.name = cnode.name;
      pushUsable(node);
    }
  }

  if (proxies.length === 0) proxies.push(fallbackDirectNode(routingType));
  return proxies;
}

/** Raw proxy-provider YAML for one bucket (nodectl /sub/raw/1|2). */
export function renderRawProviderYaml(
  state: NodeBridgeState,
  clientsByUuid: Map<string, KomariNodeInfo>,
  routingType: RoutingType,
): string {
  const proxies = buildClashProxies(state, clientsByUuid, routingType).map(clashNodeToYaml);
  return yamlDump({ proxies }, { lineWidth: -1, noRefs: true });
}

/** V2Ray base64 subscription lines for both buckets (no encoding yet). */
export function generateV2RayLines(
  state: NodeBridgeState,
  clientsByUuid: Map<string, KomariNodeInfo>,
): string[] {
  const lines: string[] = [];

  for (const role of [ROUTING_DIRECT, 2 as RoutingType] as RoutingType[]) {
    for (const managed of managedNodesByRole(state, role)) {
      const client = clientsByUuid.get(managed.uuid);
      for (const entry of selfNodeLinks(client, managed, state)) lines.push(entry.uri);
    }
  }

  const airportNodes = state.airportNodes
    .filter((n) => n.routingType === ROUTING_DIRECT || n.routingType === 2)
    .sort((a, b) => a.subId.localeCompare(b.subId) || a.originalIndex - b.originalIndex);
  for (const anode of airportNodes) lines.push(renameNodeLink(anode.link, anode.name));

  const customNodes = state.customNodes
    .filter((n) => n.routingType === ROUTING_DIRECT || n.routingType === 2)
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  for (const cnode of customNodes) lines.push(cnode.link.trim());

  return lines;
}

export function generateV2RayBase64(
  state: NodeBridgeState,
  clientsByUuid: Map<string, KomariNodeInfo>,
): string {
  const raw = generateV2RayLines(state, clientsByUuid).join("\n");
  return b64Encode(new TextEncoder().encode(raw), false, true);
}

/**
 * Subscription-Userinfo header value. Komari node objects may or may not carry
 * cumulative traffic fields depending on the endpoint used; missing values
 * degrade to upload/download=0 while total still reflects configured limits.
 */
export interface NodeTrafficUsage {
  up: number;
  down: number;
  limit: number;
}

/**
 * Subscription-Userinfo header value. Per-node usage should be supplied from
 * Komari's admin:getClientTraffic (effective_up/effective_down) via
 * `trafficByUuid`; without it we fall back to any traffic fields present on
 * the client objects (usually absent, yielding upload/download = 0).
 */
export function subscriptionUserinfo(
  state: NodeBridgeState,
  clientsByUuid: Map<string, KomariNodeInfo>,
  trafficByUuid?: Map<string, NodeTrafficUsage>,
): string {
  let sumUp = 0;
  let sumDown = 0;
  let sumLimit = 0;
  for (const managed of Object.values(state.nodes)) {
    if (managed.role === 0) continue;
    const usage = trafficByUuid?.get(managed.uuid);
    if (usage) {
      sumUp += usage.up;
      sumDown += usage.down;
      sumLimit += usage.limit;
      continue;
    }
    const client = clientsByUuid.get(managed.uuid);
    if (!client) continue;
    const numField = (...keys: string[]) => {
      for (const k of keys) {
        const v = client[k];
        if (typeof v === "number" && Number.isFinite(v)) return v;
      }
      return 0;
    };
    sumUp += numField("traffic_up", "trafficUp", "netTrafficUp", "effective_up");
    sumDown += numField("traffic_down", "trafficDown", "netTrafficDown", "effective_down");
    sumLimit += numField("traffic_limit", "trafficLimit");
  }
  if (sumLimit === 0) return "";
  return `upload=${sumUp}; download=${sumDown}; total=${sumLimit}`;
}

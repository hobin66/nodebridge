/**
 * Plugin state model — the subset of nodectl's SQLite schema
 * (node_pool / airport_subs / airport_nodes / custom_nodes / clash settings)
 * that this plugin owns. Komari itself remains the source of truth for node
 * identity, IP addresses and traffic counters; we only store the overlay:
 * per-node role + sing-box protocol config, airport imports, custom nodes,
 * Clash routing preferences and global subscription settings.
 */
import {
  defaultProtocolConfig,
  enabledProtocols,
  ensureSecrets,
} from "./singbox.js";
import type { ProtocolConfig, RoutingType } from "./types.js";

export interface ManagedNode {
  uuid: string;
  /** 0 = unmanaged/disabled, 1 = direct relay, 2 = landing */
  role: RoutingType;
  protocols: ProtocolConfig;
  /** 0 = follow global strategy, 1 = IPv4 only, 2 = IPv6 only, 3 = dual stack */
  ipMode: number;
  /** Protocols excluded from subscriptions despite being enabled on the node. */
  disabledLinks: string[];
  /** Last Komari-reported IPs, used as subscription fallback when the live
   *  client record temporarily lacks an address. */
  lastIpv4?: string;
  lastIpv6?: string;
  sortIndex: number;
  deployed?: {
    binaryVersion?: string;
    lastDeployAt?: string;
    lastError?: string;
    /** Last config hash pushed, for drift display. */
    configHash?: string;
  };
}

export interface AirportSub {
  id: string;
  name: string;
  url: string;
  upload: number;
  download: number;
  total: number;
  expire: number;
  updatedAt: string;
}

export interface AirportNode {
  id: string;
  subId: string;
  name: string;
  protocol: string;
  /** Share link (converted back from Clash YAML at import time). */
  link: string;
  /** 0 = unused, 1 = direct, 2 = landing */
  routingType: RoutingType;
  originalIndex: number;
}

export interface CustomNode {
  id: string;
  link: string;
  name: string;
  protocol: string;
  routingType: RoutingType;
  createdAt: string;
}

export interface ClashModuleDef {
  name: string;
  icon: string;
  url?: string;
  domain_url?: string;
  ip_url?: string;
  extra_rules?: string[];
  type?: string;
}

export interface CustomProxyRule {
  id: string;
  name: string;
  icon: string;
  content: string;
}

export interface PluginSettings {
  /** ipv4_prefer (default) | ipv6_prefer | ipv4_only | ipv6_only | dual_stack */
  ipStrategy: string;
  useFlag: boolean;
  proxiesInterval: number;
  rulesInterval: number;
  publicRulesInterval: number;
  filterInvalidAirportNodes: boolean;
  subName: string;
}

export interface NodeBridgeState {
  version: 1;
  nodes: Record<string, ManagedNode>;
  airportSubs: AirportSub[];
  airportNodes: AirportNode[];
  customNodes: CustomNode[];
  clash: {
    activeModules: string[];
    customModules: ClashModuleDef[];
    customProxyRules: CustomProxyRule[];
    customDirectRaw: string;
    customDirectIcon: string;
  };
  settings: PluginSettings;
}

export const DEFAULT_ACTIVE_MODULES = [
  "Telegram", "Google", "GoogleFCM", "YouTube", "Netflix",
  "Twitter(X)", "GitHub", "OpenAI", "Spotify", "Discord",
  "Microsoft", "TikTok",
];

export function defaultState(): NodeBridgeState {
  return {
    version: 1,
    nodes: {},
    airportSubs: [],
    airportNodes: [],
    customNodes: [],
    clash: {
      activeModules: [...DEFAULT_ACTIVE_MODULES],
      customModules: [],
      customProxyRules: [],
      customDirectRaw: "",
      customDirectIcon: "🌐",
    },
    settings: {
      ipStrategy: "ipv4_prefer",
      useFlag: true,
      proxiesInterval: 3600,
      rulesInterval: 300,
      publicRulesInterval: 86400,
      filterInvalidAirportNodes: false,
      subName: "NodeBridge",
    },
  };
}

/** Normalize an unknown parsed JSON value into a valid state (fills defaults). */
export function normalizeState(raw: unknown): NodeBridgeState {
  const state = defaultState();
  if (raw === null || typeof raw !== "object") return state;
  const input = raw as Record<string, unknown>;

  if (input.nodes && typeof input.nodes === "object") {
    for (const [uuid, value] of Object.entries(input.nodes as Record<string, unknown>)) {
      const managed = normalizeManagedNode(uuid, value);
      if (managed) state.nodes[uuid] = managed;
    }
  }
  if (Array.isArray(input.airportSubs)) {
    state.airportSubs = input.airportSubs.filter(isRecord).map((s) => ({
      id: String(s.id ?? ""),
      name: String(s.name ?? ""),
      url: String(s.url ?? ""),
      upload: num(s.upload), download: num(s.download), total: num(s.total), expire: num(s.expire),
      updatedAt: String(s.updatedAt ?? ""),
    })).filter((s) => s.id && s.url);
  }
  if (Array.isArray(input.airportNodes)) {
    state.airportNodes = input.airportNodes.filter(isRecord).map((n) => ({
      id: String(n.id ?? ""),
      subId: String(n.subId ?? ""),
      name: String(n.name ?? ""),
      protocol: String(n.protocol ?? ""),
      link: String(n.link ?? ""),
      routingType: routingType(n.routingType),
      originalIndex: num(n.originalIndex),
    })).filter((n) => n.id && n.link);
  }
  if (Array.isArray(input.customNodes)) {
    state.customNodes = input.customNodes.filter(isRecord).map((n) => ({
      id: String(n.id ?? ""),
      link: String(n.link ?? ""),
      name: String(n.name ?? ""),
      protocol: String(n.protocol ?? ""),
      routingType: routingType(n.routingType),
      createdAt: String(n.createdAt ?? ""),
    })).filter((n) => n.id && n.link);
  }
  if (isRecord(input.clash)) {
    const clash = input.clash;
    if (Array.isArray(clash.activeModules)) {
      state.clash.activeModules = clash.activeModules.filter((x): x is string => typeof x === "string");
    }
    if (Array.isArray(clash.customModules)) {
      state.clash.customModules = clash.customModules.filter(isRecord).map((m) => ({
        name: String(m.name ?? ""),
        icon: String(m.icon ?? ""),
        url: strOrUndef(m.url), domain_url: strOrUndef(m.domain_url), ip_url: strOrUndef(m.ip_url),
        extra_rules: Array.isArray(m.extra_rules) ? m.extra_rules.filter((x): x is string => typeof x === "string") : undefined,
        type: strOrUndef(m.type),
      })).filter((m) => m.name);
    }
    if (Array.isArray(clash.customProxyRules)) {
      state.clash.customProxyRules = clash.customProxyRules.filter(isRecord).map((r) => ({
        id: String(r.id ?? ""),
        name: String(r.name ?? ""),
        icon: String(r.icon ?? ""),
        content: String(r.content ?? ""),
      })).filter((r) => r.id && r.name);
    }
    state.clash.customModules = dedupeByName(state.clash.customModules);
    state.clash.customProxyRules = dedupeByName(state.clash.customProxyRules);
    if (typeof clash.customDirectRaw === "string") state.clash.customDirectRaw = clash.customDirectRaw;
    if (typeof clash.customDirectIcon === "string" && clash.customDirectIcon) state.clash.customDirectIcon = clash.customDirectIcon;
  }
  if (isRecord(input.settings)) {
    const s = input.settings;
    if (typeof s.ipStrategy === "string") state.settings.ipStrategy = s.ipStrategy;
    if (typeof s.useFlag === "boolean") state.settings.useFlag = s.useFlag;
    if (num(s.proxiesInterval) > 0) state.settings.proxiesInterval = num(s.proxiesInterval);
    if (num(s.rulesInterval) > 0) state.settings.rulesInterval = num(s.rulesInterval);
    if (num(s.publicRulesInterval) > 0) state.settings.publicRulesInterval = Math.max(86400, num(s.publicRulesInterval));
    if (typeof s.filterInvalidAirportNodes === "boolean") state.settings.filterInvalidAirportNodes = s.filterInvalidAirportNodes;
    if (typeof s.subName === "string" && s.subName) state.settings.subName = s.subName;
  }
  return state;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) ? v : parseInt(String(v ?? ""), 10) || 0;
}
function strOrUndef(v: unknown): string | undefined {
  return typeof v === "string" && v ? v : undefined;
}
function dedupeByName<T extends { name: string }>(items: T[]): T[] {
  const seen = new Set<string>();
  return items.filter((item) => {
    if (seen.has(item.name)) return false;
    seen.add(item.name);
    return true;
  });
}

function routingType(v: unknown): RoutingType {
  const n = num(v);
  return n === 1 || n === 2 ? n : 0;
}

/** Merge a (possibly partial/adopted) ProtocolConfig over defaults. Used both
 *  for fresh nodes and for adopting a nodectl agent's protocols.json. */
export function normalizeProtocolConfig(raw: unknown): ProtocolConfig {
  const cfg = defaultProtocolConfig();
  if (!isRecord(raw)) return cfg;
  const mergeGroup = <T extends object>(target: T, source: unknown): T => {
    if (!isRecord(source)) return target;
    for (const key of Object.keys(target) as (keyof T)[]) {
      const value = source[key as string];
      if (typeof target[key] === "number" && typeof value === "number") (target as any)[key] = value;
      else if (typeof target[key] === "string" && typeof value === "string") (target as any)[key] = value;
    }
    return target;
  };
  cfg.host_suffix = typeof raw.host_suffix === "string" ? raw.host_suffix : "";
  cfg.custom_ip = typeof raw.custom_ip === "string" ? raw.custom_ip : "";
  if (typeof raw.tls_transport_path === "string" && raw.tls_transport_path) cfg.tls_transport_path = raw.tls_transport_path;
  if (isRecord(raw.enabled_protocols)) {
    cfg.enabled_protocols = {};
    for (const [k, v] of Object.entries(raw.enabled_protocols)) cfg.enabled_protocols[k] = v === true;
  }
  mergeGroup(cfg.ss, raw.ss);
  mergeGroup(cfg.hy2, raw.hy2);
  mergeGroup(cfg.tuic, raw.tuic);
  mergeGroup(cfg.reality, raw.reality);
  mergeGroup(cfg.socks5, raw.socks5);
  mergeGroup(cfg.trojan, raw.trojan);
  mergeGroup(cfg.anytls, raw.anytls);
  mergeGroup(cfg.vmess, raw.vmess);
  mergeGroup(cfg.vless_tls, raw.vless_tls);
  mergeGroup(cfg.trojan_tls, raw.trojan_tls);
  return cfg;
}

function normalizeManagedNode(uuid: string, value: unknown): ManagedNode | null {
  if (!isRecord(value)) return null;
  const protocols = ensureSecrets(normalizeProtocolConfig(value.protocols));
  return {
    uuid,
    role: routingType(value.role),
    protocols,
    ipMode: num(value.ipMode),
    disabledLinks: Array.isArray(value.disabledLinks)
      ? value.disabledLinks.filter((x): x is string => typeof x === "string")
      : [],
    lastIpv4: strOrUndef(value.lastIpv4),
    lastIpv6: strOrUndef(value.lastIpv6),
    sortIndex: num(value.sortIndex),
    deployed: isRecord(value.deployed)
      ? {
          binaryVersion: strOrUndef(value.deployed.binaryVersion),
          lastDeployAt: strOrUndef(value.deployed.lastDeployAt),
          lastError: strOrUndef(value.deployed.lastError),
          configHash: strOrUndef(value.deployed.configHash),
        }
      : undefined,
  };
}

/** Create-or-get the managed-node overlay for a Komari client uuid. */
export function ensureManagedNode(state: NodeBridgeState, uuid: string): ManagedNode {
  let node = state.nodes[uuid];
  if (!node) {
    const protocols = defaultProtocolConfig();
    // Sensible first-run defaults; the admin UI can toggle every protocol.
    protocols.enabled_protocols = { reality: true, hy2: true, ss: true };
    ensureSecrets(protocols);
    node = {
      uuid,
      role: 0,
      protocols,
      ipMode: 0,
      disabledLinks: [],
      sortIndex: 0,
    };
    state.nodes[uuid] = node;
  }
  return node;
}

export function managedNodesByRole(state: NodeBridgeState, role: RoutingType): ManagedNode[] {
  return Object.values(state.nodes)
    .filter((n) => n.role === role)
    .sort((a, b) => a.sortIndex - b.sortIndex || a.uuid.localeCompare(b.uuid));
}

export function enabledProtocolNames(node: ManagedNode): string[] {
  return enabledProtocols(node.protocols).filter((p) => !node.disabledLinks.includes(p));
}

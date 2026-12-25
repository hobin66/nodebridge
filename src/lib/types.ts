/**
 * Shared types ported from nodectl:
 * - ProtocolConfig / protocol names: internal/agent/singbox/protocols.go
 * - RoutingType semantics: internal/database/database.go
 *   (0 = disabled/blocked, 1 = direct/relay 直连, 2 = landing 落地)
 */

export type RoutingType = 0 | 1 | 2;

export const ROUTING_DISABLED: RoutingType = 0;
export const ROUTING_DIRECT: RoutingType = 1;
export const ROUTING_LANDING: RoutingType = 2;

export const ALL_PROTOCOLS = [
  "ss",
  "hy2",
  "tuic",
  "reality",
  "socks5",
  "trojan",
  "anytls",
  "vmess_tcp",
  "vmess_ws",
  "vmess_http",
  "vmess_quic",
  "vmess_wst",
  "vmess_hut",
  "vless_wst",
  "vless_hut",
  "trojan_wst",
  "trojan_hut",
] as const;

export type ProtocolName = (typeof ALL_PROTOCOLS)[number];

/** Default listen ports, from nodectl internal/database/defaults.go (proxy_port_*). */
export const DEFAULT_PORTS: Record<string, number> = {
  ss: 20001,
  hy2: 20002,
  tuic: 20003,
  reality: 20004,
  socks5: 20005,
  trojan: 20006,
  vmess_tcp: 20008,
  vmess_ws: 20009,
  vmess_http: 20010,
  vmess_quic: 20011,
  vmess_wst: 20012,
  vmess_hut: 20014,
  vless_wst: 20015,
  vless_hut: 20017,
  trojan_wst: 20018,
  trojan_hut: 20020,
  anytls: 20021,
};

export interface SSConfig { port: number; method: string; password: string }
export interface HY2Config { port: number; password: string; sni: string }
export interface TUICConfig { port: number; uuid: string; password: string; sni: string }
export interface RealityConfig {
  port: number; uuid: string; private_key: string; public_key: string; short_id: string; sni: string;
}
export interface Socks5Config { port: number; username: string; password: string }
export interface TrojanConfig { port: number; password: string; sni: string }
export interface AnyTLSConfig { port: number; password: string; sni: string }
export interface VMessGroupConfig {
  uuid: string; tcp_port: number; ws_port: number; http_port: number;
  quic_port: number; wst_port: number; hut_port: number; tls_sni: string;
}
export interface VlessTLSGroupConfig { uuid: string; wst_port: number; hut_port: number; tls_sni: string }
export interface TrojanTLSGroupConfig { password: string; wst_port: number; hut_port: number; tls_sni: string }

/** Mirror of nodectl singbox.ProtocolConfig (same JSON field names). */
export interface ProtocolConfig {
  host_suffix: string;
  custom_ip: string;
  tls_transport_path: string;
  enabled_protocols: Record<string, boolean>;
  ss: SSConfig;
  hy2: HY2Config;
  tuic: TUICConfig;
  reality: RealityConfig;
  socks5: Socks5Config;
  trojan: TrojanConfig;
  anytls: AnyTLSConfig;
  vmess: VMessGroupConfig;
  vless_tls: VlessTLSGroupConfig;
  trojan_tls: TrojanTLSGroupConfig;
}

export interface GeneratedLink {
  protocol: string;
  name: string;
  uri: string;
}

/** Subset of a Komari client/node as needed by subscription rendering. */
export interface KomariNodeInfo {
  uuid: string;
  name: string;
  ipv4?: string;
  ipv6?: string;
  region?: string;
  [key: string]: unknown;
}

/**
 * sing-box server-side config generation, share-link generation and secret
 * generation. Ported from nodectl:
 * - internal/agent/singbox/protocols.go  (defaults, NeedSelfSignedCert)
 * - internal/agent/singbox/config.go     (GenerateConfig)
 * - internal/agent/singbox/reality.go    (X25519 keypair, short-id, uuid, passwords)
 * - internal/agent/links/*.go            (per-protocol URI builders)
 *
 * Differences from nodectl:
 * - Secrets are generated here in the plugin (Komari server side) instead of
 *   on the agent, so agents never need openssl/base64 tooling.
 * - No process supervision: systemd/OpenRC units (see scripts.ts) own the
 *   sing-box process lifecycle.
 */
import { x25519 } from "@noble/curves/ed25519.js";
import {
  ALL_PROTOCOLS,
  DEFAULT_PORTS,
  type GeneratedLink,
  type ProtocolConfig,
} from "./types.js";

// ---------------------------------------------------------------------------
// Random helpers (work in both MoeJS and Node test runtime)
// ---------------------------------------------------------------------------

export function randBytes(n: number): Uint8Array {
  const bytes = new Uint8Array(n);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

const B64_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** Pure-JS base64 (MoeJS Buffer may not support every encoding name). */
export function b64Encode(bytes: Uint8Array, urlSafe = false, padding = true): string {
  const alphabet = urlSafe ? B64_URL : B64_STD;
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += alphabet[b0 >> 2];
    out += alphabet[((b0 & 0x03) << 4) | (b1 >> 4)];
    out += i + 1 < bytes.length ? alphabet[((b1 & 0x0f) << 2) | (b2 >> 6)] : padding ? "=" : "";
    out += i + 2 < bytes.length ? alphabet[b2 & 0x3f] : padding ? "=" : "";
  }
  return out;
}

export function b64EncodeText(text: string, urlSafe = false): string {
  return b64Encode(new TextEncoder().encode(text), urlSafe, true);
}

/** UUID v4 from crypto randomness (port of reality.go GenerateUUID). */
export function generateUUID(): string {
  const uuid = randBytes(16);
  uuid[6] = (uuid[6] & 0x0f) | 0x40;
  uuid[8] = (uuid[8] & 0x3f) | 0x80;
  const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex(uuid.subarray(0, 4))}-${hex(uuid.subarray(4, 6))}-${hex(uuid.subarray(6, 8))}-${hex(uuid.subarray(8, 10))}-${hex(uuid.subarray(10, 16))}`;
}

/** Random password: base64url without padding, truncated (port of GeneratePassword). */
export function generatePassword(length = 16): string {
  if (length <= 0) length = 16;
  const rawLen = Math.floor((length * 3) / 4) + 1;
  const encoded = b64Encode(randBytes(rawLen), true, false);
  return encoded.slice(0, length);
}

/** SS 2022 PSK: standard base64 with padding, key length tied to method. */
export function generateSSPassword(method: string): string {
  let keyLen: number;
  switch (method) {
    case "2022-blake3-aes-128-gcm":
      keyLen = 16;
      break;
    case "2022-blake3-aes-256-gcm":
    case "2022-blake3-chacha20-poly1305":
      keyLen = 32;
      break;
    default:
      return generatePassword(16);
  }
  return b64Encode(randBytes(keyLen), false, true);
}

/**
 * Reality X25519 keypair. sing-box decodes keys with RawURLEncoding, so both
 * keys are base64url without padding. noble x25519 clamps the scalar
 * internally, matching curve25519.X25519 in the Go implementation.
 */
export function generateRealityKeyPair(): { privateKey: string; publicKey: string } {
  const priv = randBytes(32);
  // Clamp before encoding so the stored private key is byte-identical in
  // form to sing-box's own generate output (noble clamps internally too, so
  // the derived public key is unchanged either way).
  priv[0] &= 248;
  priv[31] &= 127;
  priv[31] |= 64;
  const pub = x25519.getPublicKey(priv);
  return {
    privateKey: b64Encode(priv, true, false),
    publicKey: b64Encode(pub, true, false),
  };
}

export function generateShortID(): string {
  return Array.from(randBytes(8), (x) => x.toString(16).padStart(2, "0")).join("");
}

// ---------------------------------------------------------------------------
// Protocol config defaults (protocols.go DefaultProtocolConfig)
// ---------------------------------------------------------------------------

export function defaultProtocolConfig(): ProtocolConfig {
  return {
    host_suffix: "",
    custom_ip: "",
    tls_transport_path: "/ray",
    enabled_protocols: {},
    ss: { port: DEFAULT_PORTS.ss, method: "2022-blake3-aes-128-gcm", password: "" },
    hy2: { port: DEFAULT_PORTS.hy2, password: "", sni: "www.bing.com" },
    tuic: { port: DEFAULT_PORTS.tuic, uuid: "", password: "", sni: "www.bing.com" },
    reality: { port: DEFAULT_PORTS.reality, uuid: "", private_key: "", public_key: "", short_id: "", sni: "www.bing.com" },
    socks5: { port: DEFAULT_PORTS.socks5, username: "", password: "" },
    trojan: { port: DEFAULT_PORTS.trojan, password: "", sni: "www.bing.com" },
    anytls: { port: DEFAULT_PORTS.anytls, password: "", sni: "addons.mozilla.org" },
    vmess: {
      uuid: "", tcp_port: DEFAULT_PORTS.vmess_tcp, ws_port: DEFAULT_PORTS.vmess_ws,
      http_port: DEFAULT_PORTS.vmess_http, quic_port: DEFAULT_PORTS.vmess_quic,
      wst_port: DEFAULT_PORTS.vmess_wst, hut_port: DEFAULT_PORTS.vmess_hut, tls_sni: "www.bing.com",
    },
    vless_tls: { uuid: "", wst_port: DEFAULT_PORTS.vless_wst, hut_port: DEFAULT_PORTS.vless_hut, tls_sni: "www.bing.com" },
    trojan_tls: { password: "", wst_port: DEFAULT_PORTS.trojan_wst, hut_port: DEFAULT_PORTS.trojan_hut, tls_sni: "www.bing.com" },
  };
}

export function isEnabled(cfg: ProtocolConfig, proto: string): boolean {
  return cfg.enabled_protocols?.[proto] === true;
}

export function enabledProtocols(cfg: ProtocolConfig): string[] {
  return ALL_PROTOCOLS.filter((p) => isEnabled(cfg, p));
}

export function transportPath(cfg: ProtocolConfig): string {
  return cfg.tls_transport_path || "/ray";
}

const CERT_PROTOCOLS = [
  "hy2", "tuic", "trojan", "anytls",
  "vmess_quic", "vmess_wst", "vmess_hut",
  "vless_wst", "vless_hut",
  "trojan_wst", "trojan_hut",
];

/** Whether any enabled protocol needs a self-signed certificate (protocols.go). */
export function needsSelfSignedCert(cfg: ProtocolConfig): boolean {
  return CERT_PROTOCOLS.some((p) => isEnabled(cfg, p));
}

// ---------------------------------------------------------------------------
// Secret provisioning (server-side)
// ---------------------------------------------------------------------------

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Fill in any missing secret fields. Mutates and returns cfg.
 *  Also repairs structurally invalid stored values (empty SS method,
 *  malformed UUIDs/short_id) that sing-box would reject at startup. */
export function ensureSecrets(cfg: ProtocolConfig): ProtocolConfig {
  if (!cfg.ss.method) cfg.ss.method = "2022-blake3-aes-128-gcm";
  if (!cfg.reality.sni) cfg.reality.sni = "www.bing.com";
  if (!cfg.reality.short_id || !/^[0-9a-fA-F]{1,16}$/.test(cfg.reality.short_id)) {
    cfg.reality.short_id = generateShortID();
  }
  const fixUuid = (get: () => string, set: (v: string) => void) => {
    const v = get();
    if (v && !UUID_RE.test(v)) set(generateUUID());
  };
  fixUuid(() => cfg.tuic.uuid, (v) => { cfg.tuic.uuid = v; });
  fixUuid(() => cfg.reality.uuid, (v) => { cfg.reality.uuid = v; });
  fixUuid(() => cfg.vmess.uuid, (v) => { cfg.vmess.uuid = v; });
  fixUuid(() => cfg.vless_tls.uuid, (v) => { cfg.vless_tls.uuid = v; });
  if (!cfg.ss.password) cfg.ss.password = generateSSPassword(cfg.ss.method || "2022-blake3-aes-128-gcm");
  if (!cfg.hy2.password) cfg.hy2.password = generatePassword(16);
  if (!cfg.tuic.uuid) cfg.tuic.uuid = generateUUID();
  if (!cfg.tuic.password) cfg.tuic.password = generatePassword(16);
  if (!cfg.reality.uuid) cfg.reality.uuid = generateUUID();
  if (!cfg.reality.private_key || !cfg.reality.public_key) {
    const kp = generateRealityKeyPair();
    cfg.reality.private_key = kp.privateKey;
    cfg.reality.public_key = kp.publicKey;
  }
  if (!cfg.reality.short_id) cfg.reality.short_id = generateShortID();
  if (!cfg.socks5.username) cfg.socks5.username = "nb" + generatePassword(6).toLowerCase();
  if (!cfg.socks5.password) cfg.socks5.password = generatePassword(16);
  if (!cfg.trojan.password) cfg.trojan.password = generatePassword(16);
  if (!cfg.anytls.password) cfg.anytls.password = generateUUID();
  if (!cfg.vmess.uuid) cfg.vmess.uuid = generateUUID();
  if (!cfg.vless_tls.uuid) cfg.vless_tls.uuid = generateUUID();
  if (!cfg.trojan_tls.password) cfg.trojan_tls.password = generatePassword(16);
  return cfg;
}

/** Clear every secret then re-provision (nodectl "reset links"). */
export function regenerateSecrets(cfg: ProtocolConfig): ProtocolConfig {
  cfg.ss.password = "";
  cfg.hy2.password = "";
  cfg.tuic.uuid = ""; cfg.tuic.password = "";
  cfg.reality.uuid = ""; cfg.reality.private_key = ""; cfg.reality.public_key = ""; cfg.reality.short_id = "";
  cfg.socks5.username = ""; cfg.socks5.password = "";
  cfg.trojan.password = "";
  cfg.anytls.password = "";
  cfg.vmess.uuid = "";
  cfg.vless_tls.uuid = "";
  cfg.trojan_tls.password = "";
  return ensureSecrets(cfg);
}

// ---------------------------------------------------------------------------
// sing-box server config generation (config.go GenerateConfig)
// ---------------------------------------------------------------------------

export interface SingboxPaths {
  certPath: string;
  keyPath: string;
}

export const DEFAULT_SINGBOX_PATHS: SingboxPaths = {
  certPath: "/var/lib/nodebridge/sing-box/certs/fullchain.pem",
  keyPath: "/var/lib/nodebridge/sing-box/certs/privkey.pem",
};

export function generateSingboxConfig(cfg: ProtocolConfig, paths: SingboxPaths = DEFAULT_SINGBOX_PATHS): Record<string, unknown> {
  const inbounds: Record<string, unknown>[] = [];
  const tlsSelfSigned = () => ({
    enabled: true,
    certificate_path: paths.certPath,
    key_path: paths.keyPath,
  });
  const tp = transportPath(cfg);

  if (isEnabled(cfg, "ss")) {
    inbounds.push({
      type: "shadowsocks", listen: "::", listen_port: cfg.ss.port,
      method: cfg.ss.method, password: cfg.ss.password, tag: "ss-in",
    });
  }
  if (isEnabled(cfg, "hy2")) {
    inbounds.push({
      type: "hysteria2", tag: "hy2-in", listen: "::", listen_port: cfg.hy2.port,
      users: [{ password: cfg.hy2.password }],
      tls: { ...tlsSelfSigned(), alpn: ["h3"] },
    });
  }
  if (isEnabled(cfg, "tuic")) {
    inbounds.push({
      type: "tuic", tag: "tuic-in", listen: "::", listen_port: cfg.tuic.port,
      users: [{ uuid: cfg.tuic.uuid, password: cfg.tuic.password }],
      congestion_control: "bbr",
      tls: { ...tlsSelfSigned(), alpn: ["h3"] },
    });
  }
  if (isEnabled(cfg, "reality")) {
    inbounds.push({
      type: "vless", tag: "vless-in", listen: "::", listen_port: cfg.reality.port,
      users: [{ uuid: cfg.reality.uuid, flow: "xtls-rprx-vision" }],
      tls: {
        enabled: true,
        server_name: cfg.reality.sni,
        reality: {
          enabled: true,
          handshake: { server: cfg.reality.sni, server_port: 443 },
          private_key: cfg.reality.private_key,
          short_id: [cfg.reality.short_id],
        },
      },
    });
  }
  if (isEnabled(cfg, "socks5")) {
    inbounds.push({
      type: "socks", tag: "socks-in", listen: "::", listen_port: cfg.socks5.port,
      users: [{ username: cfg.socks5.username, password: cfg.socks5.password }],
    });
  }
  if (isEnabled(cfg, "anytls")) {
    inbounds.push({
      type: "anytls", tag: "anytls-in", listen: "::", listen_port: cfg.anytls.port,
      users: [{ password: cfg.anytls.password }],
      padding_scheme: [],
      tls: tlsSelfSigned(),
    });
  }
  if (isEnabled(cfg, "trojan")) {
    inbounds.push({
      type: "trojan", tag: "trojan-in", listen: "::", listen_port: cfg.trojan.port,
      users: [{ password: cfg.trojan.password }],
      tls: tlsSelfSigned(),
    });
  }

  const vmess = (
    tag: string, port: number,
    extra: Partial<{ tls: unknown; transport: unknown }>,
  ) => inbounds.push({
    type: "vmess", tag, listen: "::", listen_port: port,
    users: [{ uuid: cfg.vmess.uuid, alterId: 0 }],
    ...extra,
  });
  const wsTransport = { type: "ws", path: tp, early_data_header_name: "Sec-WebSocket-Protocol" };
  const hutTransport = { type: "httpupgrade", path: tp };

  if (isEnabled(cfg, "vmess_tcp")) vmess("vmess-tcp-in", cfg.vmess.tcp_port, {});
  if (isEnabled(cfg, "vmess_ws")) vmess("vmess-ws-in", cfg.vmess.ws_port, { transport: wsTransport });
  if (isEnabled(cfg, "vmess_http")) vmess("vmess-http-in", cfg.vmess.http_port, { transport: { type: "http", path: tp } });
  if (isEnabled(cfg, "vmess_quic")) {
    vmess("vmess-quic-in", cfg.vmess.quic_port, {
      tls: { ...tlsSelfSigned(), alpn: ["h3"] },
      transport: { type: "quic" },
    });
  }
  if (isEnabled(cfg, "vmess_wst")) {
    vmess("vmess-wst-in", cfg.vmess.wst_port, { tls: tlsSelfSigned(), transport: wsTransport });
  }
  if (isEnabled(cfg, "vmess_hut")) {
    vmess("vmess-hut-in", cfg.vmess.hut_port, {
      tls: { ...tlsSelfSigned(), alpn: ["http/1.1"] },
      transport: hutTransport,
    });
  }

  const vlessTLS = (
    tag: string, port: number, transport: unknown, isHut: boolean,
  ) => inbounds.push({
    type: "vless", tag, listen: "::", listen_port: port,
    users: [{ uuid: cfg.vless_tls.uuid }],
    tls: isHut ? { ...tlsSelfSigned(), alpn: ["http/1.1"] } : tlsSelfSigned(),
    transport,
  });
  if (isEnabled(cfg, "vless_wst")) vlessTLS("vless-wst-in", cfg.vless_tls.wst_port, wsTransport, false);
  if (isEnabled(cfg, "vless_hut")) vlessTLS("vless-hut-in", cfg.vless_tls.hut_port, hutTransport, true);

  const trojanTLS = (
    tag: string, port: number, transport: unknown, isHut: boolean,
  ) => inbounds.push({
    type: "trojan", tag, listen: "::", listen_port: port,
    users: [{ password: cfg.trojan_tls.password }],
    tls: isHut ? { ...tlsSelfSigned(), alpn: ["http/1.1"] } : tlsSelfSigned(),
    transport,
  });
  if (isEnabled(cfg, "trojan_wst")) trojanTLS("trojan-wst-in", cfg.trojan_tls.wst_port, wsTransport, false);
  if (isEnabled(cfg, "trojan_hut")) trojanTLS("trojan-hut-in", cfg.trojan_tls.hut_port, hutTransport, true);

  return {
    log: { level: "info", timestamp: true },
    inbounds,
    outbounds: [{ type: "direct", tag: "direct-out" }],
  };
}

// ---------------------------------------------------------------------------
// Share-link generation (internal/agent/links/*.go)
// ---------------------------------------------------------------------------

function linkHost(cfg: ProtocolConfig, hostIP: string): string {
  const ip = cfg.custom_ip || hostIP;
  return ip.includes(":") && !ip.startsWith("[") ? `[${ip}]` : ip;
}

function rawHost(cfg: ProtocolConfig, hostIP: string): string {
  const ip = cfg.custom_ip || hostIP;
  return ip.startsWith("[") && ip.endsWith("]") ? ip.slice(1, -1) : ip;
}

const enc = (s: string) => encodeURIComponent(s);

export function generateLinks(cfg: ProtocolConfig, hostIP: string, suffix: string): GeneratedLink[] {
  const host = linkHost(cfg, hostIP);
  const raw = rawHost(cfg, hostIP);
  const name = (proto: string) => suffix || proto;
  const tp = transportPath(cfg);
  const out: GeneratedLink[] = [];
  const push = (protocol: string, uri: string) => out.push({ protocol, name: name(protocol), uri });

  for (const proto of ALL_PROTOCOLS) {
    if (!isEnabled(cfg, proto)) continue;
    switch (proto) {
      case "ss": {
        if (cfg.ss.port > 0 && cfg.ss.password) {
          const userInfo = b64EncodeText(`${cfg.ss.method}:${cfg.ss.password}`);
          push(proto, `ss://${userInfo}@${host}:${cfg.ss.port}#${enc(name(proto))}`);
        }
        break;
      }
      case "hy2": {
        if (cfg.hy2.port > 0 && cfg.hy2.password) {
          const sni = cfg.hy2.sni || "www.bing.com";
          push(proto, `hy2://${enc(cfg.hy2.password)}@${host}:${cfg.hy2.port}/?sni=${sni}&alpn=h3&insecure=1#${enc(name(proto))}`);
        }
        break;
      }
      case "tuic": {
        if (cfg.tuic.port > 0 && cfg.tuic.uuid && cfg.tuic.password) {
          const sni = cfg.tuic.sni || "www.bing.com";
          push(proto, `tuic://${cfg.tuic.uuid}:${enc(cfg.tuic.password)}@${host}:${cfg.tuic.port}/?congestion_control=bbr&alpn=h3&sni=${sni}&insecure=1#${enc(name(proto))}`);
        }
        break;
      }
      case "reality": {
        if (cfg.reality.port > 0 && cfg.reality.uuid && cfg.reality.public_key) {
          const sni = cfg.reality.sni || "addons.mozilla.org";
          push(proto, `vless://${cfg.reality.uuid}@${host}:${cfg.reality.port}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${sni}&fp=chrome&pbk=${cfg.reality.public_key}&sid=${cfg.reality.short_id}#${enc(name(proto))}`);
        }
        break;
      }
      case "socks5": {
        if (cfg.socks5.port > 0 && cfg.socks5.username && cfg.socks5.password) {
          push(proto, `socks5://${enc(cfg.socks5.username)}:${enc(cfg.socks5.password)}@${host}:${cfg.socks5.port}#${enc(name(proto))}`);
        }
        break;
      }
      case "trojan": {
        if (cfg.trojan.port > 0 && cfg.trojan.password) {
          const sni = cfg.trojan.sni || "www.bing.com";
          push(proto, `trojan://${enc(cfg.trojan.password)}@${host}:${cfg.trojan.port}?sni=${sni}&allowInsecure=1#${enc(name(proto))}`);
        }
        break;
      }
      case "anytls": {
        if (cfg.anytls.port > 0 && cfg.anytls.password) {
          const sni = cfg.anytls.sni || "addons.mozilla.org";
          push(proto, `anytls://${enc(cfg.anytls.password)}@${host}:${cfg.anytls.port}?security=tls&sni=${sni}&fp=firefox&insecure=1&allowInsecure=1&type=tcp#${enc(name(proto))}`);
        }
        break;
      }
      case "vmess_tcp": case "vmess_ws": case "vmess_http":
      case "vmess_quic": case "vmess_wst": case "vmess_hut": {
        const netMap: Record<string, string> = {
          vmess_tcp: "tcp", vmess_ws: "ws", vmess_http: "http",
          vmess_quic: "quic", vmess_wst: "ws", vmess_hut: "httpupgrade",
        };
        const portMap: Record<string, number> = {
          vmess_tcp: cfg.vmess.tcp_port, vmess_ws: cfg.vmess.ws_port,
          vmess_http: cfg.vmess.http_port, vmess_quic: cfg.vmess.quic_port,
          vmess_wst: cfg.vmess.wst_port, vmess_hut: cfg.vmess.hut_port,
        };
        const useTLS = ["vmess_quic", "vmess_wst", "vmess_hut"].includes(proto);
        const port = portMap[proto];
        if (port > 0 && cfg.vmess.uuid) {
          const net = netMap[proto];
          const sni = useTLS ? cfg.vmess.tls_sni || "www.bing.com" : "";
          const json = {
            v: "2", ps: name(proto), add: raw, port: String(port), id: cfg.vmess.uuid, aid: "0",
            net, type: "none",
            host: useTLS && sni ? sni : raw,
            path: net === "ws" || net === "http" || net === "httpupgrade" ? tp : "",
            tls: useTLS ? "tls" : "", sni,
            alpn: net === "quic" ? "h3" : "",
            allowInsecure: useTLS,
          };
          push(proto, `vmess://${b64EncodeText(JSON.stringify(json))}`);
        }
        break;
      }
      case "vless_wst": case "vless_hut": {
        const port = proto === "vless_wst" ? cfg.vless_tls.wst_port : cfg.vless_tls.hut_port;
        const transport = proto === "vless_wst" ? "ws" : "httpupgrade";
        if (port > 0 && cfg.vless_tls.uuid) {
          const sni = cfg.vless_tls.tls_sni || "www.bing.com";
          push(proto, `vless://${cfg.vless_tls.uuid}@${host}:${port}?security=tls&sni=${sni}&type=${transport}&path=${enc(tp)}&allowInsecure=1&host=${sni}#${enc(name(proto))}`);
        }
        break;
      }
      case "trojan_wst": case "trojan_hut": {
        const port = proto === "trojan_wst" ? cfg.trojan_tls.wst_port : cfg.trojan_tls.hut_port;
        const transport = proto === "trojan_wst" ? "ws" : "httpupgrade";
        if (port > 0 && cfg.trojan_tls.password) {
          const sni = cfg.trojan_tls.tls_sni || "www.bing.com";
          push(proto, `trojan://${enc(cfg.trojan_tls.password)}@${host}:${port}?sni=${sni}&type=${transport}&path=${enc(tp)}&allowInsecure=1&host=${sni}#${enc(name(proto))}`);
        }
        break;
      }
    }
  }
  return out;
}

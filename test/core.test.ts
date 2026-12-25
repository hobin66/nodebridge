import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { test } from "node:test";
import {
  parseLinkToClashNode,
  renameNodeLink,
  detectProtocolFromLink,
} from "../src/lib/links.js";
import {
  b64EncodeText,
  defaultProtocolConfig,
  ensureSecrets,
  generateLinks,
  generateRealityKeyPair,
  generateSingboxConfig,
} from "../src/lib/singbox.js";
import {
  parseBase64Sub,
  parseClashYAML,
  parseSubscriptionUserinfo,
} from "../src/lib/airport.js";
import {
  buildClashProxies,
  generateV2RayBase64,
  renderRawProviderYaml,
  selfNodeLinks,
} from "../src/lib/subscription.js";
import { parseCustomRules, renderClashConfig } from "../src/lib/clash.js";
import { defaultState, ensureManagedNode } from "../src/lib/state.js";
import { deployScript, installScript, probeScript, statusScript } from "../src/lib/scripts.js";
import type { KomariNodeInfo } from "../src/lib/types.js";

const VMESS_JSON = {
  v: "2", ps: "测试节点", add: "1.2.3.4", port: "443", id: "11111111-2222-3333-4444-555555555555",
  aid: "0", scy: "auto", net: "ws", type: "none", host: "example.com", path: "/ray", tls: "tls", sni: "example.com",
};
const vmessLink = `vmess://${b64EncodeText(JSON.stringify(VMESS_JSON))}`;
const vlessRealityLink =
  "vless://11111111-2222-3333-4444-555555555555@5.6.7.8:20004?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.bing.com&fp=chrome&pbk=AAAA&sid=abcd#HK-Reality";
const ssLink = `ss://${b64EncodeText("aes-256-gcm:secretpass")}@9.9.9.9:8388#SSNode`;

test("parse vmess link and rename", () => {
  const node = parseLinkToClashNode(vmessLink);
  assert.ok(node);
  assert.equal(node.type, "vmess");
  assert.equal(node.name, "测试节点");
  assert.equal(node.server, "1.2.3.4");
  assert.equal(node.port, 443);
  assert.equal(node.tls, true);
  assert.equal(node.wsOpts?.path, "/ray");

  const renamed = renameNodeLink(vmessLink, "新名字");
  const reparsed = parseLinkToClashNode(renamed);
  assert.equal(reparsed?.name, "新名字");
});

test("parse vless reality link", () => {
  const node = parseLinkToClashNode(vlessRealityLink);
  assert.ok(node);
  assert.equal(node.type, "vless");
  assert.equal(node.flow, "xtls-rprx-vision");
  assert.equal(node.tls, true);
  assert.equal(node.realityOpts?.["public-key"], "AAAA");
  assert.equal(node.realityOpts?.["short-id"], "abcd");
});

test("parse ss / hy2 / tuic / anytls links", () => {
  const ss = parseLinkToClashNode(ssLink);
  assert.equal(ss?.type, "ss");
  assert.equal(ss?.cipher, "aes-256-gcm");
  assert.equal(ss?.password, "secretpass");
  assert.equal(ss?.port, 8388);

  const hy2 = parseLinkToClashNode("hy2://pass123@hk.example.com:443/?sni=www.bing.com&insecure=1#HY2");
  assert.equal(hy2?.type, "hysteria2");
  assert.equal(hy2?.skipCertVerify, true);

  const tuic = parseLinkToClashNode("tuic://11111111-2222-3333-4444-555555555555:pw@h:8443/?sni=x&alpn=h3#TUIC");
  assert.equal(tuic?.type, "tuic");
  assert.equal(tuic?.uuid, "11111111-2222-3333-4444-555555555555");

  const anytls = parseLinkToClashNode("anytls://pw@h:443?sni=addons.mozilla.org&insecure=1#AT");
  assert.equal(anytls?.type, "anytls");
  assert.equal(anytls?.password, "pw");

  assert.equal(detectProtocolFromLink("hy2://x"), "hysteria2");
  assert.equal(detectProtocolFromLink(vmessLink), "vmess");
});

test("reality keypair format (raw base64url, 43 chars, unique)", () => {
  const a = generateRealityKeyPair();
  const b = generateRealityKeyPair();
  assert.match(a.privateKey, /^[A-Za-z0-9_-]{43}$/);
  assert.match(a.publicKey, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(a.privateKey, b.privateKey);
  assert.notEqual(a.publicKey, b.publicKey);
});

test("sing-box config + links round-trip", () => {
  const cfg = defaultProtocolConfig();
  cfg.enabled_protocols = { reality: true, hy2: true, ss: true };
  ensureSecrets(cfg);
  const config = generateSingboxConfig(cfg) as { inbounds: { tag: string }[] };
  const tags = config.inbounds.map((i) => i.tag);
  assert.deepEqual(tags.sort(), ["hy2-in", "ss-in", "vless-in"]);

  const links = generateLinks(cfg, "203.0.113.7", "HK1");
  assert.equal(links.length, 3);
  const reality = links.find((l) => l.protocol === "reality");
  assert.ok(reality?.uri.includes(`pbk=${cfg.reality.public_key}`));
  const parsed = parseLinkToClashNode(reality!.uri);
  assert.equal(parsed?.server, "203.0.113.7");
  assert.equal(parsed?.realityOpts?.["public-key"], cfg.reality.public_key);
});

test("airport base64 + clash yaml parsing", () => {
  const b64 = Buffer.from([vlessRealityLink, ssLink].join("\n"), "utf8").toString("base64");
  const items = parseBase64Sub(b64);
  assert.equal(items.length, 2);
  assert.equal(items[0].name, "HK-Reality");

  const yaml = [
    "proxies:",
    "  - {name: Y-SS, type: ss, server: 1.1.1.2, port: 8388, cipher: aes-256-gcm, password: pw}",
    "  - {name: Y-HY2, type: hysteria2, server: hy.example.com, port: 443, password: pass, sni: www.bing.com}",
    "  - {name: Y-VLESS, type: vless, server: v.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: tcp, tls: true, servername: www.bing.com}",
  ].join("\n");
  const parsed = parseClashYAML(yaml);
  assert.equal(parsed.length, 3);
  const reparsed = parsed.map((p) => parseLinkToClashNode(p.link));
  assert.equal(reparsed[0]?.type, "ss");
  assert.equal(reparsed[1]?.type, "hysteria2");
  assert.equal(reparsed[2]?.type, "vless");
});

test("subscription userinfo parsing", () => {
  const t = parseSubscriptionUserinfo("upload=1024; download=2048; total=100000; expire=1893456000");
  assert.equal(t.upload, 1024);
  assert.equal(t.download, 2048);
  assert.equal(t.total, 100000);
});

test("self node links use client IP and flag; empty buckets fall back to direct", () => {
  const state = defaultState();
  const clients = new Map<string, KomariNodeInfo>([
    ["u1", { uuid: "u1", name: "HK-1", ipv4: "203.0.113.9", region: "HK" }],
  ]);
  const managed = ensureManagedNode(state, "u1");
  managed.role = 1;

  const entries = selfNodeLinks(clients.get("u1"), managed, state);
  assert.ok(entries.length >= 1);
  assert.ok(entries[0].displayName.startsWith("🇭🇰"));
  const parsed = parseLinkToClashNode(entries[0].uri);
  assert.equal(parsed?.server, "203.0.113.9");

  // direct bucket has the node; landing bucket is empty -> direct fallback
  const direct = buildClashProxies(state, clients, 1);
  assert.ok(direct.length >= 1 && direct[0].name !== "⚠️ 无落地-自动直连");
  const landing = buildClashProxies(state, clients, 2);
  assert.equal(landing[0].type, "direct");
  assert.match(landing[0].name, /无落地/);
});

test("custom landing node lands in raw/2 and v2ray output", () => {
  const state = defaultState();
  state.customNodes.push({
    id: "c1", link: ssLink, name: "SSNode", protocol: "ss", routingType: 2,
    createdAt: "2026-01-01T00:00:00.000Z",
  });
  const clients = new Map<string, KomariNodeInfo>();
  const raw2 = renderRawProviderYaml(state, clients, 2);
  assert.match(raw2, /SSNode/);
  const raw1 = renderRawProviderYaml(state, clients, 1);
  assert.match(raw1, /无中转-自动直连/);

  const b64 = generateV2RayBase64(state, clients);
  const decoded = Buffer.from(b64, "base64").toString("utf8");
  assert.ok(decoded.includes("ss://"));
});

test("clash config rendering wires providers, rules and custom groups", () => {
  const state = defaultState();
  state.clash.activeModules = ["Telegram", "OpenAI"];
  state.clash.customProxyRules = [
    { id: "rule1", name: "我的组", icon: "🎯", content: "example.org\n1.2.3.4\n" },
  ];
  const yaml = renderClashConfig(state, { baseUrl: "https://komari.example.com", token: "tok123" });
  assert.match(yaml, /proxy-providers:/);
  assert.match(yaml, /中转机场:/);
  assert.match(yaml, /落地机场:/);
  assert.ok(yaml.includes("https://komari.example.com/nodebridge/sub/raw/1?token=tok123"));
  assert.ok(yaml.includes("https://komari.example.com/nodebridge/sub/raw/2?token=tok123"));
  assert.match(yaml, /dialer-proxy: '💠 中转选择'/);
  assert.ok(yaml.includes('- name: "Telegram"'));
  assert.ok(yaml.includes("RULE-SET,我的组_自定义分流,我的组"));
  assert.match(yaml, /RULE-SET,CN_域,🇨🇳 大陆/);
  assert.match(yaml, /MATCH,漏网之鱼/);
});

test("parseCustomRules converts domains, IPs and URLs, keeps raw rules", () => {
  const out = parseCustomRules([
    "# comment",
    "example.com/path?x=1",
    "10.0.0.5",
    "2001:db8::1",
    "https://foo.example.org/bar",
    "DOMAIN,raw.example.net",
    "",
  ].join("\n"));
  assert.ok(out.includes("DOMAIN-SUFFIX,example.com"));
  assert.ok(out.includes("IP-CIDR,10.0.0.5/32"));
  assert.ok(out.includes("IP-CIDR6,2001:db8::1/128"));
  assert.ok(out.includes("DOMAIN-SUFFIX,foo.example.org"));
  assert.ok(out.includes("DOMAIN,raw.example.net"));
});

test("generated shell scripts are syntactically valid sh", () => {
  const scripts = [probeScript(), installScript(""), deployScript(true), deployScript(false), statusScript()];
  for (const script of scripts) {
    execFileSync("/bin/sh", ["-n"], { input: script, stdio: ["pipe", "pipe", "pipe"] });
  }
  assert.match(deployScript(true), /nodebridge-singbox\.service/);
  assert.match(deployScript(true), /openssl req -x509/);
  assert.match(installScript(""), /sing-box\/releases\/download/);
});

// --- Regression tests from independent audit (links + airport) ---

test("IPv6 servers are bracket-stripped in URL branches (audit S3)", () => {
  const v = parseLinkToClashNode("vless://11111111-2222-3333-4444-555555555555@[2001:db8::5]:443?security=tls&sni=x#V6");
  assert.equal(v?.server, "2001:db8::5");
  const t = parseLinkToClashNode("trojan://pw@[2001:db8::6]:443?sni=x#V6");
  assert.equal(t?.server, "2001:db8::6");
  const s = parseLinkToClashNode(`ss://${b64EncodeText("aes-256-gcm:pw")}@[2001:db8::7]:8388#V6`);
  assert.equal(s?.server, "2001:db8::7");
});

test("SS plugin param parsed; fragment colon no longer corrupts host (audit S1/S2)", () => {
  const auth = b64EncodeText("aes-256-gcm:secretpass");
  const obfs = parseLinkToClashNode(`ss://${auth}@hk.example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#ObfsNode`);
  assert.equal(obfs?.plugin, "obfs");
  assert.equal(obfs?.pluginOpts?.mode, "http");
  assert.equal(obfs?.pluginOpts?.host, "cdn.example.com");
  assert.equal(obfs?.port, 8388);

  const colonName = parseLinkToClashNode(`ss://${auth}@hk.example.com:8388#HK:01-node`);
  assert.equal(colonName?.server, "hk.example.com");
  assert.equal(colonName?.port, 8388);
  assert.equal(colonName?.name, "HK:01-node");

  const renamed = renameNodeLink(`ss://${auth}@hk.example.com:8388#Old`, "新名字 HK:01");
  const reparsed = parseLinkToClashNode(renamed);
  assert.equal(reparsed?.server, "hk.example.com");
  assert.equal(reparsed?.port, 8388);
  assert.equal(reparsed?.name, "新名字 HK:01");
});

test("SSR right-split handles IPv6 host; rename emits raw base64url (audit I3/I5)", () => {
  const pw = Buffer.from("secretpw", "utf8").toString("base64url");
  const remarks = Buffer.from("SSR节点", "utf8").toString("base64url");
  const body = Buffer.from(`2001:db8::5:8388:origin:aes-128-ctr:plain:${pw}/?remarks=${remarks}`, "utf8").toString("base64url");
  const node = parseLinkToClashNode(`ssr://${body}`);
  assert.equal(node?.server, "2001:db8::5");
  assert.equal(node?.port, 8388);
  assert.equal(node?.password, "secretpw");
  assert.equal(node?.name, "SSR节点");

  const renamed = renameNodeLink(`ssr://${body}`, "改名:节点");
  const outer = renamed.slice("ssr://".length);
  assert.match(outer, /^[A-Za-z0-9_-]+$/);
  assert.equal(parseLinkToClashNode(renamed)?.name, "改名:节点");
});

test("HY2 port hopping and default ports (audit I4)", () => {
  const hop = parseLinkToClashNode("hysteria2://letmein@example.com:123,5000-6000/?insecure=1&obfs=salamander&obfs-password=gawr&sni=www.bing.com#Hop");
  assert.ok(hop);
  assert.equal(hop.ports, "123,5000-6000");
  assert.equal(hop.port, 123);
  assert.equal(hop.obfs, "salamander");
  assert.equal(parseLinkToClashNode("trojan://pw@h.example.com?sni=x#T")?.port, 443);
  assert.equal(parseLinkToClashNode("vless://11111111-2222-3333-4444-555555555555@h.example.com#V")?.port, 443);
});

test("transport mapping xhttp/h2/http/mkcp and insecure aliases (audit I2/I6)", () => {
  const x = parseLinkToClashNode("vless://11111111-2222-3333-4444-555555555555@h:443?type=xhttp&path=/xhttp&host=cdn.example.com&mode=packet-up&sni=x#X");
  assert.equal(x?.network, "xhttp");
  assert.equal(x?.xhttpOpts?.path, "/xhttp");
  assert.equal(x?.xhttpOpts?.host, "cdn.example.com");
  assert.equal(x?.xhttpOpts?.mode, "packet-up");

  const h2 = parseLinkToClashNode("trojan://pw@h:443?type=h2&path=/h2path&host=cdn.example.com&insecure=1#H");
  assert.equal(h2?.network, "h2");
  assert.equal(h2?.h2Opts?.path, "/h2path");
  assert.equal(h2?.skipCertVerify, true);

  const vmessKcp = Buffer.from(JSON.stringify({ v: "2", ps: "K", add: "1.2.3.4", port: "443", id: "11111111-2222-3333-4444-555555555555", aid: 0, scy: "auto", net: "kcp", type: "none", host: "", path: "", tls: "", sni: "" }), "utf8").toString("base64");
  const kcp = parseLinkToClashNode(`vmess://${vmessKcp}`);
  assert.equal(kcp?.network, "mkcp");
});

test("airport converter keeps transport/plugin fields (audit M1)", () => {
  const yaml = [
    "proxies:",
    "  - {name: T-GRPC, type: trojan, server: t.example.com, port: 443, password: pw, network: grpc, grpc-opts: {grpc-service-name: myservice}}",
    "  - {name: V-GRPC, type: vless, server: v.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: grpc, grpc-opts: {grpc-service-name: svc2}}",
    "  - {name: H-OBFS, type: hysteria2, server: h.example.com, port: 443, password: pw, obfs: salamander, obfs-password: gawr}",
    "  - {name: S-PLUG, type: ss, server: s.example.com, port: 8388, cipher: aes-256-gcm, password: pw, plugin: obfs, plugin-opts: {mode: http, host: cdn.example.com}}",
    "  - {name: R-SSR, type: ssr, server: r.example.com, port: 8388, cipher: aes-128-ctr, password: pw, protocol: origin, obfs: plain}",
    '  - {name: S-PORTSTR, type: ss, server: s2.example.com, port: "8389", cipher: aes-256-gcm, password: pw}',
  ].join("\n");
  const items = parseClashYAML(yaml);
  assert.equal(items.length, 6);
  const byName = new Map(items.map((i) => [i.name, i]));
  assert.equal(parseLinkToClashNode(byName.get("T-GRPC")!.link)?.grpcOpts?.["grpc-service-name"], "myservice");
  assert.equal(parseLinkToClashNode(byName.get("V-GRPC")!.link)?.grpcOpts?.["grpc-service-name"], "svc2");
  const hy = parseLinkToClashNode(byName.get("H-OBFS")!.link);
  assert.equal(hy?.obfs, "salamander");
  assert.equal(hy?.obfsPassword, "gawr");
  const ss = parseLinkToClashNode(byName.get("S-PLUG")!.link);
  assert.equal(ss?.plugin, "obfs");
  assert.equal(ss?.pluginOpts?.host, "cdn.example.com");
  const ssr = parseLinkToClashNode(byName.get("R-SSR")!.link);
  assert.equal(ssr?.type, "ssr");
  assert.equal(ssr?.server, "r.example.com");
  assert.equal(byName.get("S-PORTSTR")?.port, 8389);
});

test("traffic merge is presence-based; sync falls back to first response body (audit M2/M3)", async () => {
  const partial = parseSubscriptionUserinfo("total=5000");
  assert.equal(partial.total, 5000);
  assert.equal(partial.upload, undefined);

  const { syncAirportSubscription } = await import("../src/lib/airport.js");
  let call = 0;
  const fakeFetch = (async () => {
    call++;
    if (call === 1) {
      return new Response("proxies:\n  - {name: F1, type: ss, server: f.example.com, port: 8388, cipher: aes-256-gcm, password: pw}\n", {
        status: 200,
        headers: { "Subscription-Userinfo": "upload=10; download=20; total=1000; expire=1893456000" },
      });
    }
    return new Response("blocked", { status: 403 });
  }) as typeof fetch;
  const synced = await syncAirportSubscription("https://example.com/sub", fakeFetch);
  assert.equal(synced.items.length, 1);
  assert.equal(synced.items[0].name, "F1");
  assert.equal(synced.traffic.total, 1000);
});

test("deploy/install scripts carry audit hardening markers", () => {
  assert.match(installScript('v1.0.0"; echo INJECTED; #'), /invalid version tag/);
  const deploy = deployScript(true);
  assert.match(deploy, /config\.json\.new/);
  assert.match(deploy, /StartLimitBurst=5/);
  assert.match(deploy, /respawn_max=5/);
  assert.match(deploy, /CONFIG_RESTORED/);
});

// --- Regression tests from Clash/Mihomo audit ---

test("fake-ip-filter only references GoogleFCM_域 when module active (audit S1)", () => {
  const without = defaultState();
  without.clash.activeModules = ["Telegram"];
  const yamlWithout = renderClashConfig(without, { baseUrl: "https://k.example.com", token: "t" });
  assert.ok(!yamlWithout.includes("RULE-SET:GoogleFCM_域"));
  assert.ok(!yamlWithout.includes("global-client-fingerprint"));

  const withGcm = defaultState();
  withGcm.clash.activeModules = ["GoogleFCM"];
  const yamlWith = renderClashConfig(withGcm, { baseUrl: "https://k.example.com", token: "t" });
  assert.ok(yamlWith.includes("RULE-SET:GoogleFCM_域"));
});

test("rendered clash config parses as YAML even with hostile group names (audit S2)", async () => {
  const { load } = await import("js-yaml");
  const state = defaultState();
  state.clash.customProxyRules = [
    { id: "r1", name: "bad:name #hash,comma", icon: 'x"y', content: "example.com\n" },
  ];
  const yaml = renderClashConfig(state, { baseUrl: "https://k.example.com", token: "t" });
  const parsed = load(yaml) as any;
  assert.ok(parsed["proxy-groups"]);
  assert.ok(parsed["rule-providers"]);
  const names = parsed["proxy-groups"].map((g: any) => g.name);
  assert.ok(names.some((n: string) => n.includes("bad_name")));
  assert.ok(!yaml.includes("bad:name"));
});

test("port-0 outbound nodes are dropped from buckets (audit M1)", () => {
  const state = defaultState();
  state.customNodes.push({
    id: "c0", link: `ss://${b64EncodeText("aes-256-gcm:pw")}@h.example.com#NoPort`,
    name: "NoPort", protocol: "ss", routingType: 1, createdAt: "2026-01-01T00:00:00.000Z",
  });
  const proxies = buildClashProxies(state, new Map(), 1);
  assert.equal(proxies.length, 1);
  assert.match(proxies[0].name, /无中转/);
});

test("subscription userinfo uses traffic map when provided (audit M2)", async () => {
  const { subscriptionUserinfo } = await import("../src/lib/subscription.js");
  const state = defaultState();
  const managed = ensureManagedNode(state, "u1");
  managed.role = 1;
  const traffic = new Map([["u1", { up: 100, down: 200, limit: 1000 }]]);
  assert.equal(subscriptionUserinfo(state, new Map(), traffic), "upload=100; download=200; total=1000");
});

test("parseCustomRules drops comments and invalid IP literals (audit L5)", () => {
  const out = parseCustomRules("# comment\n999.1.1.1\nexample.com\n*.foo.example.org\n");
  assert.equal(out, "DOMAIN-SUFFIX,example.com\nDOMAIN-SUFFIX,foo.example.org");
});

test("SS rename preserves base64 padding instead of %3D (audit L3)", () => {
  const auth = b64EncodeText("aes-256-gcm:p");
  const renamed = renameNodeLink(`ss://${auth}@h.example.com:8388#old`, "New Name");
  assert.ok(!renamed.includes("%3D"));
  assert.equal(parseLinkToClashNode(renamed)?.name, "New Name");
  assert.equal(parseLinkToClashNode(renamed)?.password, "p");
});

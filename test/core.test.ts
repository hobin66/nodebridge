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
  assert.ok(yaml.includes("- name: Telegram"));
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

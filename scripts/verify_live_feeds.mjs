#!/usr/bin/env node
/**
 * BlueGuard VPN live feed and protocol parser verifier.
 * Zero external dependencies (Node 20-26 compatible).
 *
 * 1. Runs strict unit tests for WireGuard .conf, vless://, ss:// (SIP002 & legacy), and VPNGate CSV.
 * 2. Fetches live https://www.vpngate.net/api/iphone/ (15s timeout), parses Base64 .ovpn configs,
 *    and prints relay count, top countries, and sample nodes.
 * 3. Runs real TCP connect RTT probes (1800ms timeout) against up to 8 live relays.
 * 4. Exits 0 only if unit tests pass and live feed yields parsed relays; never fabricates data.
 */

import assert from "node:assert/strict";
import net from "node:net";

const VPNGATE_URL = "https://www.vpngate.net/api/iphone/";
const FETCH_TIMEOUT_MS = 15_000;
const PROBE_TIMEOUT_MS = 1_800;
const MAX_PROBES = 8;

function decodeBase64Utf8(input) {
  const clean = String(input || "").trim().replace(/\s+/g, "");
  if (!clean) {
    return "";
  }
  const normalized = clean.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, "base64").toString("utf8");
}

function splitHostPort(hostPort) {
  const trimmed = hostPort.trim();
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx === -1) {
      throw new Error(`Invalid IPv6 host:port: ${trimmed}`);
    }
    const host = trimmed.slice(1, closeIdx);
    const rest = trimmed.slice(closeIdx + 1);
    if (!rest.startsWith(":")) {
      throw new Error(`Missing port in host:port: ${trimmed}`);
    }
    const port = Number(rest.slice(1));
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid port in host:port: ${trimmed}`);
    }
    return { host, port };
  }
  const colonIdx = trimmed.lastIndexOf(":");
  if (colonIdx === -1) {
    throw new Error(`Missing port in host:port: ${trimmed}`);
  }
  const host = trimmed.slice(0, colonIdx).trim();
  const port = Number(trimmed.slice(colonIdx + 1).trim());
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid host:port: ${trimmed}`);
  }
  return { host, port };
}

export function parseWireGuardConf(raw) {
  const lines = String(raw || "").split(/\r?\n/);
  let section = "";
  const iface = {};
  const peer = {};

  for (const rawLine of lines) {
    const line = rawLine.split("#")[0].trim();
    if (!line) {
      continue;
    }
    if (line.startsWith("[") && line.endsWith("]")) {
      section = line.slice(1, -1).trim().toLowerCase();
      continue;
    }
    const eqIdx = line.indexOf("=");
    if (eqIdx === -1) {
      continue;
    }
    const key = line.slice(0, eqIdx).trim().toLowerCase();
    const val = line.slice(eqIdx + 1).trim();
    if (section === "interface") {
      iface[key] = val;
    } else if (section === "peer") {
      peer[key] = val;
    }
  }

  if (!iface.privatekey || !peer.publickey || !peer.endpoint) {
    throw new Error("WireGuard config missing PrivateKey, PublicKey, or Endpoint");
  }
  const { host, port } = splitHostPort(peer.endpoint);
  return {
    protocol: "WG",
    host,
    port,
    address: iface.address || null,
    dns: iface.dns || null,
    publicKey: peer.publickey,
    allowedIps: peer.allowedips || null,
  };
}

export function parseVlessUri(uri) {
  const trimmed = String(uri || "").trim();
  if (!trimmed.toLowerCase().startsWith("vless://")) {
    throw new Error("Not a vless:// URI");
  }
  const parsed = new URL(trimmed);
  const uuid = decodeURIComponent(parsed.username);
  const host = parsed.hostname;
  const port = parsed.port ? Number(parsed.port) : 443;
  if (!uuid || !host || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Invalid vless:// URI fields");
  }
  return {
    protocol: "VLESS",
    uuid,
    host,
    port,
    security: parsed.searchParams.get("security") || "none",
    type: parsed.searchParams.get("type") || "tcp",
    sni: parsed.searchParams.get("sni") || null,
    flow: parsed.searchParams.get("flow") || null,
    name: parsed.hash ? decodeURIComponent(parsed.hash.slice(1)) : `${host}:${port}`,
  };
}

export function parseShadowsocksUri(uri) {
  const trimmed = String(uri || "").trim();
  if (!trimmed.toLowerCase().startsWith("ss://")) {
    throw new Error("Not an ss:// URI");
  }
  const withoutScheme = trimmed.slice(5);
  const hashIdx = withoutScheme.indexOf("#");
  const name = hashIdx === -1 ? "" : decodeURIComponent(withoutScheme.slice(hashIdx + 1));
  const body = hashIdx === -1 ? withoutScheme : withoutScheme.slice(0, hashIdx);
  const cleanBody = body.split("?")[0];

  const atIdx = cleanBody.lastIndexOf("@");
  if (atIdx !== -1) {
    // SIP002: ss://method:pass@host:port OR ss://base64(method:pass)@host:port
    const rawUserInfo = cleanBody.slice(0, atIdx);
    const serverPart = cleanBody.slice(atIdx + 1);
    const { host, port } = splitHostPort(serverPart);

    let decodedInfo = decodeURIComponent(rawUserInfo);
    if (!decodedInfo.includes(":")) {
      decodedInfo = decodeBase64Utf8(rawUserInfo);
    }
    const colonIdx = decodedInfo.indexOf(":");
    if (colonIdx === -1) {
      throw new Error("Invalid SIP002 ss:// userinfo");
    }
    const method = decodedInfo.slice(0, colonIdx);
    const password = decodedInfo.slice(colonIdx + 1);
    if (!method || !password) {
      throw new Error("Empty method or password in SIP002 ss:// URI");
    }
    return {
      protocol: "SS",
      format: "sip002",
      method,
      password,
      host,
      port,
      name: name || `${host}:${port}`,
    };
  }

  // Legacy: ss://base64(method:password@host:port)
  const decoded = decodeBase64Utf8(cleanBody);
  const legacyAtIdx = decoded.lastIndexOf("@");
  if (legacyAtIdx === -1) {
    throw new Error("Invalid legacy ss:// payload");
  }
  const userInfo = decoded.slice(0, legacyAtIdx);
  const serverPart = decoded.slice(legacyAtIdx + 1);
  const colonIdx = userInfo.indexOf(":");
  if (colonIdx === -1) {
    throw new Error("Invalid legacy ss:// credentials");
  }
  const method = userInfo.slice(0, colonIdx);
  const password = userInfo.slice(colonIdx + 1);
  const { host, port } = splitHostPort(serverPart);
  if (!method || !password) {
    throw new Error("Empty method or password in legacy ss:// URI");
  }
  return {
    protocol: "SS",
    format: "legacy",
    method,
    password,
    host,
    port,
    name: name || `${host}:${port}`,
  };
}

export function parseVpnGateCsv(csvText) {
  const lines = String(csvText || "").split(/\r?\n/);
  const relays = [];
  let header = null;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed === "*vpn_servers" || trimmed === "*") {
      continue;
    }
    if (trimmed.startsWith("#HostName,")) {
      header = trimmed.slice(1).split(",");
      continue;
    }
    if (trimmed.startsWith("#")) {
      continue;
    }
    const cols = trimmed.split(",");
    if (cols.length < 15) {
      continue;
    }
    const get = (name, fallbackIdx) => {
      const idx = header ? header.indexOf(name) : fallbackIdx;
      return idx >= 0 && idx < cols.length ? cols[idx].trim() : "";
    };

    const ovpnBase64 = get("OpenVPN_ConfigData_Base64", 14);
    if (!ovpnBase64) {
      continue;
    }
    const ovpnText = decodeBase64Utf8(ovpnBase64);
    const remoteMatch = ovpnText.match(/^\s*remote\s+([^\s]+)\s+(\d+)/m);
    const protoMatch = ovpnText.match(/^\s*proto\s+([^\s]+)/m);
    if (!remoteMatch) {
      continue;
    }
    const host = remoteMatch[1];
    const port = Number(remoteMatch[2]);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      continue;
    }
    const pingRaw = Number(get("Ping", 3));
    const speedRaw = Number(get("Speed", 4));
    relays.push({
      protocol: "OVPN",
      transport: protoMatch ? protoMatch[1].toLowerCase() : "tcp",
      hostname: get("HostName", 0),
      ip: get("IP", 1),
      host,
      port,
      countryName: get("CountryLong", 5) || "Unknown",
      countryCode: (get("CountryShort", 6) || "XX").toUpperCase(),
      pingMs: Number.isFinite(pingRaw) && pingRaw >= 0 ? pingRaw : null,
      speedMbps: Number.isFinite(speedRaw) && speedRaw > 0 ? Number((speedRaw / 1_000_000).toFixed(2)) : null,
      ovpnBytes: ovpnText.length,
    });
  }
  return relays;
}

function runParserUnitTests() {
  const wgSample = `
[Interface]
PrivateKey = cHJpdmF0ZS1rZXktc2FtcGxlLTAwMDAwMDAwMDAwMDE=
Address = 10.66.66.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = cHVibGljLWtleS1zYW1wbGUtMDAwMDAwMDAwMDAwMDAwMg==
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.10:51820
`;
  const wg = parseWireGuardConf(wgSample);
  assert.equal(wg.protocol, "WG");
  assert.equal(wg.host, "198.51.100.10");
  assert.equal(wg.port, 51820);
  assert.equal(wg.dns, "1.1.1.1");
  assert.throws(() => parseWireGuardConf("[Interface]\nAddress=10.0.0.2/32"));

  const vlessSample =
    "vless://11111111-2222-3333-4444-555555555555@example.net:443?encryption=none&security=tls&sni=example.net&type=ws#DE-Frankfurt";
  const vless = parseVlessUri(vlessSample);
  assert.equal(vless.protocol, "VLESS");
  assert.equal(vless.host, "example.net");
  assert.equal(vless.port, 443);
  assert.equal(vless.sni, "example.net");
  assert.equal(vless.name, "DE-Frankfurt");
  assert.throws(() => parseVlessUri("vless://@bad"));

  const sipPlain = parseShadowsocksUri("ss://aes-256-gcm:secretpass@198.51.100.20:8388#NL-1");
  assert.equal(sipPlain.format, "sip002");
  assert.equal(sipPlain.method, "aes-256-gcm");
  assert.equal(sipPlain.password, "secretpass");
  assert.equal(sipPlain.host, "198.51.100.20");
  assert.equal(sipPlain.port, 8388);

  const userInfoB64 = Buffer.from("chacha20-ietf-poly1305:pw123", "utf8").toString("base64url");
  const sipB64 = parseShadowsocksUri(`ss://${userInfoB64}@198.51.100.21:8443#JP-1`);
  assert.equal(sipB64.method, "chacha20-ietf-poly1305");
  assert.equal(sipB64.password, "pw123");
  assert.equal(sipB64.port, 8443);

  const legacyB64 = Buffer.from("aes-128-gcm:legacy-pw@198.51.100.22:9000", "utf8").toString("base64");
  const legacy = parseShadowsocksUri(`ss://${legacyB64}#US-Legacy`);
  assert.equal(legacy.format, "legacy");
  assert.equal(legacy.method, "aes-128-gcm");
  assert.equal(legacy.password, "legacy-pw");
  assert.equal(legacy.host, "198.51.100.22");
  assert.equal(legacy.port, 9000);
  assert.equal(legacy.name, "US-Legacy");

  const sampleOvpn = Buffer.from("client\nproto tcp\nremote 203.0.113.5 1194\n", "utf8").toString("base64");
  const sampleCsv = [
    "*vpn_servers",
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64",
    `vpn1,203.0.113.5,1000,42,50000000,Germany,DE,10,1000,50,100000,2weeks,op,,${sampleOvpn}`,
    "*",
  ].join("\n");
  const parsedCsv = parseVpnGateCsv(sampleCsv);
  assert.equal(parsedCsv.length, 1);
  assert.equal(parsedCsv[0].countryCode, "DE");
  assert.equal(parsedCsv[0].port, 1194);
  assert.equal(parsedCsv[0].transport, "tcp");

  console.log("[PASS] Parser unit tests: WG .conf, vless://, ss:// (SIP002 plain/b64 & legacy), VPNGate CSV");
}

function probeTcpRtt(host, port, timeoutMs = PROBE_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const start = process.hrtime.bigint();
    let settled = false;
    const finish = (result) => {
      if (settled) {
        return;
      }
      settled = true;
      socket.destroy();
      resolve(result);
    };

    const socket = net.createConnection({ host, port });
    socket.setTimeout(timeoutMs);

    socket.once("connect", () => {
      const rttMs = Number(process.hrtime.bigint() - start) / 1_000_000;
      finish({ ok: true, rttMs: Number(rttMs.toFixed(1)) });
    });
    socket.once("timeout", () => finish({ ok: false, reason: `timeout (${timeoutMs}ms)` }));
    socket.once("error", (err) => finish({ ok: false, reason: err.code || err.message }));
  });
}

function selectProbeTargets(relays, limit = MAX_PROBES) {
  const tcpRelays = relays.filter((r) => r.transport.startsWith("tcp"));
  const pool = tcpRelays.length >= limit ? tcpRelays : relays;
  const chosen = [];
  const seenHosts = new Set();
  const seenCountries = new Set();

  for (const r of pool) {
    if (chosen.length >= limit) break;
    if (!seenCountries.has(r.countryCode) && !seenHosts.has(r.host)) {
      chosen.push(r);
      seenCountries.add(r.countryCode);
      seenHosts.add(r.host);
    }
  }
  for (const r of pool) {
    if (chosen.length >= limit) break;
    if (!seenHosts.has(r.host)) {
      chosen.push(r);
      seenHosts.add(r.host);
    }
  }
  return chosen;
}

async function main() {
  runParserUnitTests();

  console.log(`\nFetching live feed: ${VPNGATE_URL} (timeout ${FETCH_TIMEOUT_MS}ms)`);
  let response;
  try {
    response = await fetch(VPNGATE_URL, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: { "User-Agent": "BlueGuard-VPN-Verifier/1.0" },
    });
  } catch (err) {
    console.error(`[FAIL] Network error fetching VPNGate feed: ${err?.name || "Error"}: ${err?.message || err}`);
    process.exit(1);
  }

  if (!response.ok) {
    console.error(`[FAIL] VPNGate feed returned HTTP ${response.status} ${response.statusText}`);
    process.exit(1);
  }

  const csvText = await response.text();
  const relays = parseVpnGateCsv(csvText);
  if (relays.length === 0) {
    console.error(`[FAIL] VPNGate feed responded (${csvText.length} bytes) but 0 relays parsed.`);
    process.exit(1);
  }

  const countryCounts = new Map();
  for (const r of relays) {
    countryCounts.set(r.countryCode, (countryCounts.get(r.countryCode) || 0) + 1);
  }
  const topCountries = [...countryCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([code, count]) => `${code}:${count}`)
    .join(", ");

  console.log(`[PASS] Parsed ${relays.length} live VPNGate relays (${countryCounts.size} countries)`);
  console.log(`Top countries: ${topCountries}`);
  console.log("Sample nodes:");
  for (const node of relays.slice(0, 5)) {
    console.log(
      `  - ${node.countryCode} (${node.countryName}) ${node.host}:${node.port} [${node.protocol}/${node.transport}] ping=${node.pingMs ?? "?"}ms speed=${node.speedMbps ?? "?"}Mbps ovpn=${node.ovpnBytes}B`
    );
  }

  const targets = selectProbeTargets(relays, MAX_PROBES);
  console.log(`\nTCP connect RTT probes (${targets.length} relays, timeout ${PROBE_TIMEOUT_MS}ms):`);
  let reachable = 0;
  for (const node of targets) {
    const res = await probeTcpRtt(node.host, node.port, PROBE_TIMEOUT_MS);
    if (res.ok) {
      reachable += 1;
      console.log(`  [OPEN] ${node.countryCode} ${node.host}:${node.port} -> ${res.rttMs} ms`);
    } else {
      console.log(`  [MISS] ${node.countryCode} ${node.host}:${node.port} -> ${res.reason}`);
    }
  }
  console.log(`TCP probes reachable: ${reachable}/${targets.length}`);
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/"));
if (isMain || process.argv[1]?.includes("verify_live_feeds.mjs")) {
  main().catch((err) => {
    console.error(`[FAIL] Unhandled error: ${err?.message || err}`);
    process.exit(1);
  });
}

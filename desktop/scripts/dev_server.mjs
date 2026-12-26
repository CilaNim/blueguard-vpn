import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import net from "node:net";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SRC_DIR = path.resolve(__dirname, "..", "src");
const PORT = Number.parseInt(process.env.PORT || "4173", 10);
const STARTED_AT = Date.now();

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".log": "text/plain; charset=utf-8",
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

function sha256Short(input) {
  return crypto.createHash("sha256").update(input).digest("hex").slice(0, 16);
}

async function fetchWithTimeout(url, timeoutMs = 8000, headers = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      signal: controller.signal,
      headers: {
        "User-Agent": "BlueGuard-VPN/1.0",
        ...headers,
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

function tcpPing(host, port, timeoutMs = 1800) {
  return new Promise((resolve) => {
    const start = performance.now();
    const socket = new net.Socket();
    let settled = false;

    const finish = (pingMs) => {
      if (settled) return;
      settled = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve(pingMs);
    };

    socket.setTimeout(timeoutMs);
    socket.once("connect", () => {
      const elapsed = Math.max(1, Math.round(performance.now() - start));
      finish(elapsed);
    });
    socket.once("timeout", () => finish(null));
    socket.once("error", () => finish(null));

    try {
      socket.connect(port, host);
    } catch {
      finish(null);
    }
  });
}

async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let cursor = 0;

  async function next() {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await worker(items[idx], idx);
    }
  }

  const workers = [];
  const count = Math.min(limit, items.length);
  for (let i = 0; i < count; i += 1) {
    workers.push(next());
  }
  await Promise.all(workers);
  return results;
}

function extractOvpnRemote(ovpnText) {
  const lines = ovpnText.split(/\r?\n/);
  let host = "";
  let port = 1194;
  let proto = "udp";

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;

    if (line.startsWith("remote ")) {
      const parts = line.split(/\s+/);
      if (parts.length >= 2) {
        host = parts[1];
      }
      if (parts.length >= 3) {
        const parsedPort = Number.parseInt(parts[2], 10);
        if (Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort <= 65535) {
          port = parsedPort;
        }
      }
      if (parts.length >= 4 && parts[3].toLowerCase().includes("tcp")) {
        proto = "tcp";
      }
    } else if (line.startsWith("proto ")) {
      const val = line.slice(6).trim().toLowerCase();
      if (val.includes("tcp")) proto = "tcp";
    }
  }

  return { host, port, proto };
}

function parseVpnGateCsv(csvText) {
  const lines = csvText.split(/\r?\n/);
  const nodes = [];
  const seen = new Set();

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("*") || trimmed.startsWith("#")) continue;

    const cols = trimmed.split(",");
    if (cols.length < 15) continue;

    const hostName = cols[0].trim();
    const ip = cols[1].trim();
    const pingRaw = Number.parseInt(cols[3], 10);
    const speedRaw = Number.parseFloat(cols[4]);
    const countryLong = cols[5].trim();
    const countryShort = cols[6].trim().toUpperCase();
    const numVpnSessions = Number.parseInt(cols[7], 10);
    const ovpnBase64 = cols[14].trim();

    if (!ovpnBase64 || !countryShort || countryShort.length !== 2) continue;

    let ovpnText = "";
    try {
      ovpnText = Buffer.from(ovpnBase64, "base64").toString("utf-8");
    } catch {
      continue;
    }

    const remote = extractOvpnRemote(ovpnText);
    const host = remote.host || ip;
    if (!host) continue;

    const id = sha256Short(`OVPN|${host}|${remote.port}|${countryShort}`);
    if (seen.has(id)) continue;
    seen.add(id);

    const speedMbps = Number.isFinite(speedRaw) && speedRaw > 0
      ? Number((speedRaw / 1_000_000).toFixed(1))
      : null;

    const loadPct = Number.isFinite(numVpnSessions)
      ? Math.min(100, Math.max(1, Math.round(numVpnSessions)))
      : null;

    nodes.push({
      id,
      name: `${countryLong || countryShort} (${hostName || host})`,
      country_code: countryShort,
      country_name: countryLong || countryShort,
      city: hostName || ip || "Relay",
      host,
      port: remote.port,
      protocol: "OVPN",
      ping_ms: Number.isFinite(pingRaw) && pingRaw > 0 ? pingRaw : null,
      speed_mbps: speedMbps,
      load_pct: loadPct,
      is_favorite: false,
      source: "vpngate",
      raw_config: ovpnText,
      public_key: null,
      last_checked_unix: Math.floor(Date.now() / 1000),
      _proto_hint: remote.proto,
    });
  }

  return nodes;
}

async function handleLiveNodes(res) {
  let response;
  try {
    response = await fetchWithTimeout("https://www.vpngate.net/api/iphone/", 10000);
  } catch (err) {
    sendJson(res, 502, {
      error: `Не удалось подключиться к VPNGate: ${err instanceof Error ? err.message : String(err)}`,
    });
    return;
  }

  if (!response.ok) {
    sendJson(res, 502, {
      error: `VPNGate вернул HTTP ${response.status}`,
    });
    return;
  }

  const csvText = await response.text();
  const parsed = parseVpnGateCsv(csvText);

  if (parsed.length === 0) {
    sendJson(res, 502, {
      error: "Источник VPNGate вернул пустой список узлов.",
    });
    return;
  }

  // Prefer higher-speed diverse nodes for live TCP RTT probing (top 48 candidates)
  const byCountry = new Map();
  for (const node of parsed) {
    const list = byCountry.get(node.country_code) || [];
    if (list.length < 3) {
      list.push(node);
      byCountry.set(node.country_code, list);
    }
  }
  const candidates = Array.from(byCountry.values())
    .flat()
    .sort((a, b) => (b.speed_mbps || 0) - (a.speed_mbps || 0))
    .slice(0, 48);

  const checked = await runWithConcurrency(candidates, 24, async (node) => {
    const rtt = await tcpPing(node.host, node.port, 1800);
    const cleaned = { ...node };
    delete cleaned._proto_hint;
    if (rtt !== null && rtt <= 1500) {
      cleaned.ping_ms = rtt;
      cleaned.last_checked_unix = Math.floor(Date.now() / 1000);
      return cleaned;
    }
    return null;
  });

  const alive = checked
    .filter((item) => item !== null)
    .sort((a, b) => (a.ping_ms ?? 99999) - (b.ping_ms ?? 99999));

  if (alive.length === 0) {
    sendJson(res, 502, {
      error: `Загружено ${parsed.length} узлов VPNGate, но ни один не ответил по TCP за 1.8 с.`,
    });
    return;
  }

  sendJson(res, 200, {
    source: "vpngate",
    fetched: parsed.length,
    checked: candidates.length,
    alive: alive.length,
    nodes: alive,
  });
}

async function handleExternalIp(res) {
  try {
    const resp = await fetchWithTimeout("https://api.ipify.org?format=json", 5000);
    if (resp.ok) {
      const data = await resp.json();
      if (data && typeof data.ip === "string" && data.ip.trim()) {
        sendJson(res, 200, { ip: data.ip.trim(), source: "api.ipify.org" });
        return;
      }
    }
  } catch {
    // Fallback below
  }

  try {
    const resp = await fetchWithTimeout("https://ifconfig.me/ip", 5000);
    if (resp.ok) {
      const text = (await resp.text()).trim();
      if (text && text.length <= 64) {
        sendJson(res, 200, { ip: text, source: "ifconfig.me" });
        return;
      }
    }
  } catch (err) {
    sendJson(res, 502, {
      error: `Не удалось определить внешний IP: ${err instanceof Error ? err.message : String(err)}`,
    });
    return;
  }

  sendJson(res, 502, { error: "Сервисы определения IP недоступны." });
}

async function handlePing(req, res, reqUrl) {
  let host = reqUrl.searchParams.get("host") || "";
  let port = Number.parseInt(reqUrl.searchParams.get("port") || "443", 10);

  if (req.method === "POST") {
    try {
      const chunks = [];
      for await (const chunk of req) {
        chunks.push(chunk);
        if (Buffer.concat(chunks).length > 8192) break;
      }
      const body = JSON.parse(Buffer.concat(chunks).toString("utf-8") || "{}");
      if (typeof body.host === "string") host = body.host.trim();
      if (Number.isInteger(body.port)) port = body.port;
    } catch {
      sendJson(res, 400, { error: "Некорректный JSON-запрос." });
      return;
    }
  }

  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    sendJson(res, 400, { error: "Укажите корректные host и port." });
    return;
  }

  const rtt = await tcpPing(host, port, 1800);
  sendJson(res, 200, {
    host,
    port,
    alive: rtt !== null,
    ping_ms: rtt,
  });
}

async function serveStatic(res, pathname) {
  const cleanPath = pathname === "/" ? "/index.html" : pathname;
  let decoded;
  try {
    decoded = decodeURIComponent(cleanPath);
  } catch {
    res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Bad Request");
    return;
  }

  const resolved = path.resolve(SRC_DIR, `.${decoded}`);
  if (!resolved.startsWith(SRC_DIR)) {
    res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Forbidden");
    return;
  }

  try {
    const stat = await fs.stat(resolved);
    if (!stat.isFile()) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }
    const ext = path.extname(resolved).toLowerCase();
    const contentType = MIME_TYPES[ext] || "application/octet-stream";
    const data = await fs.readFile(resolved);
    res.writeHead(200, {
      "Content-Type": contentType,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
    res.end(data);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not Found");
  }
}

const server = http.createServer(async (req, res) => {
  const reqUrl = new URL(req.url || "/", `http://${req.headers.host || `127.0.0.1:${PORT}`}`);
  const { pathname } = reqUrl;

  if (pathname === "/api/health") {
    sendJson(res, 200, {
      ok: true,
      mode: "preview",
      ram_mb: Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(1)),
      uptime_secs: Math.floor((Date.now() - STARTED_AT) / 1000),
    });
    return;
  }

  if (pathname === "/api/metrics") {
    sendJson(res, 200, {
      ram_mb: Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(1)),
      uptime_secs: Math.floor((Date.now() - STARTED_AT) / 1000),
    });
    return;
  }

  if (pathname === "/api/external-ip") {
    await handleExternalIp(res);
    return;
  }

  if (pathname === "/api/live-nodes") {
    await handleLiveNodes(res);
    return;
  }

  if (pathname === "/api/ping") {
    await handlePing(req, res, reqUrl);
    return;
  }

  await serveStatic(res, pathname);
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`BlueGuard VPN preview server running at http://127.0.0.1:${PORT}`);
});

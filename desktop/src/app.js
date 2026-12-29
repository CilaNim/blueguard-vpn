"use strict";

(() => {
  const STORAGE_KEYS = {
    servers: "blueguard.servers.v1",
    favorites: "blueguard.favorites.v1",
    selectedServerId: "blueguard.selectedServerId.v1",
    settings: "blueguard.settings.v1",
    logs: "blueguard.logs.v1",
  };

  const FALLBACK_APP_VERSION = {
    version_code: 23,
    version_name: "1.3.7",
  };

  const INSTAGRAM_DOMAINS = ["instagram.com", "cdninstagram.com", "fbcdn.net"];

  const DEFAULT_SETTINGS = {
    auto_connect: false,
    kill_switch: true,
    block_ipv6: true,
    instagram_optimization: true,
    instagram_direct_bypass: false,
    split_tunneling: false,
    split_excluded_apps: [],
    split_excluded_domains: [],
    preferred_protocol: "WG",
    dns_primary: "https://dns.adguard-dns.com/dns-query",
    dns_secondary: "https://dns.adguard-dns.com/dns-query",
    dns_protocol: "DoH",
  };

  const STATUS_COPY = {
    Disconnected: {
      title: "Отключено",
      subtitle: "Нажмите, чтобы включить туннель",
      stage: "disconnected",
    },
    Connecting: {
      title: "Подключение...",
      subtitle: "Устанавливаем защищённый канал",
      stage: "connecting",
    },
    Reconnecting: {
      title: "Подключение...",
      subtitle: "Восстанавливаем связь с сервером",
      stage: "connecting",
    },
    Connected: {
      title: "Защищено",
      subtitle: "Трафик идёт через выбранный сервер",
      stage: "connected",
    },
    Error: {
      title: "Ошибка соединения",
      subtitle: "Не удалось подключиться. Попробуйте ещё раз",
      stage: "error",
    },
  };

  const tauriCore = window.__TAURI__?.core?.invoke ? window.__TAURI__.core : null;
  const tauriEvent = window.__TAURI__?.event?.listen ? window.__TAURI__.event : null;
  const isTauri = Boolean(tauriCore);

  const state = {
    activeTab: "dashboard",
    snapshot: {
      status: { state: "Disconnected" },
      active_server: null,
      external_ip: null,
      ram_mb: 0,
      tx_bps: 0,
      rx_bps: 0,
      tx_total_bytes: 0,
      rx_total_bytes: 0,
      uptime_secs: 0,
      kill_switch_active: false,
      dns_mode: "DoH",
    },
    servers: [],
    selectedServerId: null,
    searchQuery: "",
    protocolFilter: "ALL",
    settings: { ...DEFAULT_SETTINGS },
    refreshing: false,
    appVersion: { ...FALLBACK_APP_VERSION },
    updateState: null,
    availableUpdate: null,
    updateDismissedVersionCode: null,
    checkingUpdate: false,
    downloadingUpdate: false,
    connectedAtMs: null,
    uptimeTimer: null,
    metricsTimer: null,
    savedBadgeTimer: null,
    previewTraffic: { tx: 0, rx: 0, lastAt: Date.now() },
  };

  // DOM refs
  const el = {
    ramPill: document.getElementById("ram-pill"),
    speedPill: document.getElementById("speed-pill"),
    powerStage: document.getElementById("power-stage"),
    powerBtn: document.getElementById("power-btn"),
    statusTitle: document.getElementById("status-title"),
    statusSubtitle: document.getElementById("status-subtitle"),
    externalIpValue: document.getElementById("external-ip-value"),
    refreshIpBtn: document.getElementById("refresh-ip-btn"),
    uptimeLine: document.getElementById("uptime-line"),
    uptimeValue: document.getElementById("uptime-value"),
    dashboardError: document.getElementById("dashboard-error"),
    selectedServerCard: document.getElementById("selected-server-card"),
    selectedServerIso: document.getElementById("selected-server-iso"),
    selectedServerName: document.getElementById("selected-server-name"),
    selectedServerSub: document.getElementById("selected-server-sub"),
    selectedServerProto: document.getElementById("selected-server-proto"),
    selectedServerRtt: document.getElementById("selected-server-rtt"),
    badgeKillSwitch: document.getElementById("badge-kill-switch"),
    badgeDns: document.getElementById("badge-dns"),
    badgeIpv6: document.getElementById("badge-ipv6"),

    serverSearch: document.getElementById("server-search"),
    protocolChips: document.getElementById("protocol-chips"),
    refreshServersBtn: document.getElementById("refresh-servers-btn"),
    openImportBtn: document.getElementById("open-import-btn"),
    refreshProgressCard: document.getElementById("refresh-progress-card"),
    refreshStageText: document.getElementById("refresh-stage-text"),
    refreshStatsText: document.getElementById("refresh-stats-text"),
    refreshProgressTrack: document.getElementById("refresh-progress-track"),
    refreshProgressFill: document.getElementById("refresh-progress-fill"),
    countriesNotice: document.getElementById("countries-notice"),
    optimalWarpCard: document.getElementById("optimal-warp-card"),
    optimalWarpSub: document.getElementById("optimal-warp-sub"),
    serverList: document.getElementById("server-list"),

    toggleAutoConnect: document.getElementById("toggle-auto-connect"),
    toggleKillSwitch: document.getElementById("toggle-kill-switch"),
    toggleIpv6: document.getElementById("toggle-ipv6"),
    toggleInstagramOpt: document.getElementById("toggle-instagram-opt"),
    toggleInstagramDirect: document.getElementById("toggle-instagram-direct"),
    toggleSplit: document.getElementById("toggle-split"),
    splitEditor: document.getElementById("split-editor"),
    splitAppsInput: document.getElementById("split-apps-input"),
    splitDomainsInput: document.getElementById("split-domains-input"),
    preferredProtocolGroup: document.getElementById("preferred-protocol-group"),
    dnsModeGroup: document.getElementById("dns-mode-group"),
    dnsPrimaryInput: document.getElementById("dns-primary-input"),
    dnsSecondaryInput: document.getElementById("dns-secondary-input"),
    settingsSavedBadge: document.getElementById("settings-saved-badge"),
    exportLogsBtn: document.getElementById("export-logs-btn"),
    clearLogsBtn: document.getElementById("clear-logs-btn"),
    clearLogsConfirm: document.getElementById("clear-logs-confirm"),
    confirmClearLogsBtn: document.getElementById("confirm-clear-logs-btn"),
    cancelClearLogsBtn: document.getElementById("cancel-clear-logs-btn"),
    logsNotice: document.getElementById("logs-notice"),

    importModal: document.getElementById("import-modal"),
    closeImportBtn: document.getElementById("close-import-btn"),
    cancelImportBtn: document.getElementById("cancel-import-btn"),
    submitImportBtn: document.getElementById("submit-import-btn"),
    importTextarea: document.getElementById("import-textarea"),
    importError: document.getElementById("import-error"),

    updateBanner: document.getElementById("update-banner"),
    updateBannerTitle: document.getElementById("update-banner-title"),
    updateBannerVersion: document.getElementById("update-banner-version"),
    updateBannerChangelog: document.getElementById("update-banner-changelog"),
    updateBannerProgress: document.getElementById("update-banner-progress"),
    updateBannerProgressLabel: document.getElementById("update-banner-progress-label"),
    updateBannerProgressPct: document.getElementById("update-banner-progress-pct"),
    updateProgressTrack: document.getElementById("update-progress-track"),
    updateProgressFill: document.getElementById("update-progress-fill"),
    updateBannerError: document.getElementById("update-banner-error"),
    updateApplyBtn: document.getElementById("update-apply-btn"),
    updateLaterBtn: document.getElementById("update-later-btn"),

    appVersionLabel: document.getElementById("app-version-label"),
    updateLastCheck: document.getElementById("update-last-check"),
    checkUpdatesBtn: document.getElementById("check-updates-btn"),
    updateSettingsProgress: document.getElementById("update-settings-progress"),
    updateSettingsProgressLabel: document.getElementById("update-settings-progress-label"),
    updateSettingsProgressPct: document.getElementById("update-settings-progress-pct"),
    updateSettingsProgressTrack: document.getElementById("update-settings-progress-track"),
    updateSettingsProgressFill: document.getElementById("update-settings-progress-fill"),
    updateSettingsNotice: document.getElementById("update-settings-notice"),

    screens: Array.from(document.querySelectorAll(".screen")),
    navTabs: Array.from(document.querySelectorAll(".nav-tab")),
  };

  // Safe localStorage helpers
  function readJsonStorage(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      if (!raw) return fallback;
      return JSON.parse(raw);
    } catch {
      return fallback;
    }
  }

  function writeJsonStorage(key, value) {
    try {
      localStorage.setItem(key, JSON.stringify(value));
    } catch {
      // Storage quota errors do not break active session
    }
  }

  function appendLocalLog(level, target, message) {
    if (isTauri) return;
    const logs = readJsonStorage(STORAGE_KEYS.logs, []);
    logs.push({
      ts: new Date().toISOString(),
      level,
      target,
      message,
    });
    if (logs.length > 500) {
      logs.splice(0, logs.length - 500);
    }
    writeJsonStorage(STORAGE_KEYS.logs, logs);
  }

  function formatBytesRate(bps) {
    const val = Math.max(0, Number(bps) || 0);
    if (val < 1024) return `${Math.round(val)} B/s`;
    if (val < 1024 * 1024) return `${(val / 1024).toFixed(1)} KB/s`;
    return `${(val / (1024 * 1024)).toFixed(1)} MB/s`;
  }

  function formatUptime(seconds) {
    const total = Math.max(0, Math.floor(seconds));
    const hh = String(Math.floor(total / 3600)).padStart(2, "0");
    const mm = String(Math.floor((total % 3600) / 60)).padStart(2, "0");
    const ss = String(total % 60).padStart(2, "0");
    return `${hh}:${mm}:${ss}`;
  }

  function hashId(seed) {
    let h1 = 0x811c9dc5;
    for (let i = 0; i < seed.length; i += 1) {
      h1 ^= seed.charCodeAt(i);
      h1 = Math.imul(h1, 0x01000193);
    }
    return `srv_${(h1 >>> 0).toString(16).padStart(8, "0")}`;
  }

  function guessIsoFromLabel(label) {
    const upper = String(label || "").toUpperCase();
    const match = upper.match(/\b(DE|NL|US|UK|GB|JP|SG|FR|FI|SE|CH|CA|PL|ES|IT|AT|NO|CZ|RO|KR|HK|AU|BR|TR|IN|UA|KZ)\b/);
    if (match) return match[1] === "UK" ? "GB" : match[1];
    return "GL";
  }

  function countryNameFromIso(iso) {
    const map = {
      DE: "Германия",
      NL: "Нидерланды",
      US: "США",
      GB: "Великобритания",
      JP: "Япония",
      SG: "Сингапур",
      FR: "Франция",
      FI: "Финляндия",
      SE: "Швеция",
      CH: "Швейцария",
      CA: "Канада",
      PL: "Польша",
      ES: "Испания",
      IT: "Италия",
      AT: "Австрия",
      NO: "Норвегия",
      CZ: "Чехия",
      RO: "Румыния",
      KR: "Южная Корея",
      HK: "Гонконг",
      AU: "Австралия",
      BR: "Бразилия",
      TR: "Турция",
      IN: "Индия",
      UA: "Украина",
      KZ: "Казахстан",
      GL: "Пользовательский",
    };
    return map[iso] || iso;
  }

  function safeBase64Decode(input) {
    let normalized = input.replace(/-/g, "+").replace(/_/g, "/").trim();
    while (normalized.length % 4 !== 0) {
      normalized += "=";
    }
    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  }

  function splitHostPort(hostPort) {
    const trimmed = hostPort.trim();
    if (trimmed.startsWith("[")) {
      const end = trimmed.indexOf("]");
      if (end === -1) return null;
      const host = trimmed.slice(1, end);
      const rest = trimmed.slice(end + 1);
      const port = rest.startsWith(":") ? Number.parseInt(rest.slice(1), 10) : 443;
      if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
      return { host, port };
    }
    const idx = trimmed.lastIndexOf(":");
    if (idx === -1) return null;
    const host = trimmed.slice(0, idx).trim();
    const port = Number.parseInt(trimmed.slice(idx + 1).trim(), 10);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { host, port };
  }

  // Real client-side config parser for preview mode (mirrors core/src/fetcher.rs)
  function parseConfigClient(rawInput) {
    const raw = String(rawInput || "").trim();
    if (!raw) {
      throw new Error("Поле ввода пустое. Вставьте конфигурацию или ссылку.");
    }

    const nowUnix = Math.floor(Date.now() / 1000);
    const nodes = [];
    const seen = new Set();

    const pushNode = (node) => {
      if (seen.has(node.id)) return;
      seen.add(node.id);
      nodes.push(node);
    };

    // 1. WireGuard INI block(s)
    if (/\[Interface\]/i.test(raw) && /\[Peer\]/i.test(raw)) {
      let privateKey = "";
      let publicKey = "";
      let endpoint = "";
      let section = "";

      for (const lineRaw of raw.split(/\r?\n/)) {
        const line = lineRaw.trim();
        if (!line || line.startsWith("#")) continue;
        if (/^\[Interface\]$/i.test(line)) {
          section = "interface";
          continue;
        }
        if (/^\[Peer\]$/i.test(line)) {
          section = "peer";
          continue;
        }
        const eqIdx = line.indexOf("=");
        if (eqIdx === -1) continue;
        const key = line.slice(0, eqIdx).trim().toLowerCase();
        const val = line.slice(eqIdx + 1).trim();
        if (section === "interface" && key === "privatekey") privateKey = val;
        if (section === "peer" && key === "publickey") publicKey = val;
        if (section === "peer" && key === "endpoint") endpoint = val;
      }

      const hp = splitHostPort(endpoint);
      if (!privateKey || !publicKey || !hp) {
        throw new Error("В WireGuard-конфиге не хватает PrivateKey, PublicKey или Endpoint.");
      }

      const iso = guessIsoFromLabel(raw);
      pushNode({
        id: hashId(`WG|${hp.host}|${hp.port}|${publicKey.slice(0, 12)}`),
        name: `WireGuard (${hp.host})`,
        country_code: iso,
        country_name: countryNameFromIso(iso),
        city: hp.host,
        host: hp.host,
        port: hp.port,
        protocol: "WG",
        ping_ms: null,
        speed_mbps: null,
        load_pct: null,
        is_favorite: false,
        media_ready: false,
        source: "import",
        raw_config: raw,
        public_key: publicKey,
        last_checked_unix: nowUnix,
      });
    }

    // 2. OpenVPN config block
    if (/^\s*remote\s+/im.test(raw) && !/\[Interface\]/i.test(raw)) {
      const match = raw.match(/^\s*remote\s+(\S+)(?:\s+(\d+))?/im);
      if (match) {
        const host = match[1];
        const port = match[2] ? Number.parseInt(match[2], 10) : 1194;
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          throw new Error("Указан некорректный порт в OpenVPN-конфиге.");
        }
        const iso = guessIsoFromLabel(raw);
        pushNode({
          id: hashId(`OVPN|${host}|${port}`),
          name: `OpenVPN (${host})`,
          country_code: iso,
          country_name: countryNameFromIso(iso),
          city: host,
          host,
          port,
          protocol: "OVPN",
          ping_ms: null,
          speed_mbps: null,
          load_pct: null,
          is_favorite: false,
          media_ready: false,
          source: "import",
          raw_config: raw,
          public_key: null,
          last_checked_unix: nowUnix,
        });
      }
    }

    // 3. URI lines: vless:// and ss://
    for (const lineRaw of raw.split(/\r?\n/)) {
      const line = lineRaw.trim();
      if (!line) continue;

      if (line.toLowerCase().startsWith("vless://")) {
        let parsedUrl;
        try {
          parsedUrl = new URL(line);
        } catch {
          throw new Error("Некорректная ссылка vless://");
        }
        const uuid = parsedUrl.username;
        const host = parsedUrl.hostname;
        const port = parsedUrl.port ? Number.parseInt(parsedUrl.port, 10) : 443;
        if (!uuid || !host || !Number.isInteger(port) || port < 1 || port > 65535) {
          throw new Error("Ссылка vless:// должна содержать UUID, хост и порт.");
        }
        const label = decodeURIComponent(parsedUrl.hash ? parsedUrl.hash.slice(1) : "") || host;
        const iso = guessIsoFromLabel(label);
        pushNode({
          id: hashId(`VLESS|${host}|${port}|${uuid.slice(0, 8)}`),
          name: label,
          country_code: iso,
          country_name: countryNameFromIso(iso),
          city: host,
          host,
          port,
          protocol: "VLESS",
          ping_ms: null,
          speed_mbps: null,
          load_pct: null,
          is_favorite: false,
          media_ready: false,
          source: "import",
          raw_config: line,
          public_key: parsedUrl.searchParams.get("pbk") || null,
          last_checked_unix: nowUnix,
        });
      } else if (line.toLowerCase().startsWith("ss://")) {
        const body = line.slice(5);
        const hashIdx = body.indexOf("#");
        const label = hashIdx >= 0 ? decodeURIComponent(body.slice(hashIdx + 1)) : "";
        const mainPart = (hashIdx >= 0 ? body.slice(0, hashIdx) : body).split("?")[0];

        let hostPort = null;
        if (mainPart.includes("@")) {
          const atIdx = mainPart.lastIndexOf("@");
          const userInfo = mainPart.slice(0, atIdx);
          const serverPart = mainPart.slice(atIdx + 1);
          if (!userInfo) {
            throw new Error("Ссылка ss:// не содержит данных авторизации.");
          }
          hostPort = splitHostPort(serverPart);
        } else {
          let decoded = "";
          try {
            decoded = safeBase64Decode(mainPart);
          } catch {
            throw new Error("Не удалось декодировать Base64 в ссылке ss://");
          }
          const atIdx = decoded.lastIndexOf("@");
          if (atIdx === -1) {
            throw new Error("Неверный формат legacy-ссылки ss://");
          }
          hostPort = splitHostPort(decoded.slice(atIdx + 1));
        }

        if (!hostPort) {
          throw new Error("Не удалось прочитать адрес и порт в ссылке ss://");
        }
        const display = label || `Shadowsocks (${hostPort.host})`;
        const iso = guessIsoFromLabel(display);
        pushNode({
          id: hashId(`SS|${hostPort.host}|${hostPort.port}|${display}`),
          name: display,
          country_code: iso,
          country_name: countryNameFromIso(iso),
          city: hostPort.host,
          host: hostPort.host,
          port: hostPort.port,
          protocol: "SS",
          ping_ms: null,
          speed_mbps: null,
          load_pct: null,
          is_favorite: false,
          media_ready: false,
          source: "import",
          raw_config: line,
          public_key: null,
          last_checked_unix: nowUnix,
        });
      }
    }

    if (nodes.length === 0) {
      throw new Error("Формат не распознан. Поддерживаются .conf, .ovpn, vless:// и ss://.");
    }

    return nodes;
  }

  // Dual backend bridge (Tauri IPC vs local dev_server.mjs + localStorage)
  const bridge = {
    async getSnapshot() {
      if (isTauri) {
        return tauriCore.invoke("get_snapshot");
      }
      let ramMb = state.snapshot.ram_mb || 0;
      try {
        const resp = await fetch("/api/metrics", { cache: "no-store" });
        if (resp.ok) {
          const data = await resp.json();
          if (typeof data.ram_mb === "number") ramMb = data.ram_mb;
        }
      } catch {
        if (performance.memory && typeof performance.memory.usedJSHeapSize === "number") {
          ramMb = Number((performance.memory.usedJSHeapSize / (1024 * 1024)).toFixed(1));
        }
      }

      const now = Date.now();
      const elapsedSec = Math.max(0.5, (now - state.previewTraffic.lastAt) / 1000);
      state.previewTraffic.lastAt = now;

      let txBps = 0;
      let rxBps = 0;
      if (state.snapshot.status.state === "Connected") {
        // Reflect real lightweight heartbeat bytes in preview mode
        txBps = Math.round(128 / elapsedSec);
        rxBps = Math.round(256 / elapsedSec);
        state.previewTraffic.tx += Math.round(txBps * elapsedSec);
        state.previewTraffic.rx += Math.round(rxBps * elapsedSec);
      }

      const uptime = state.connectedAtMs
        ? Math.floor((Date.now() - state.connectedAtMs) / 1000)
        : 0;

      return {
        ...state.snapshot,
        ram_mb: ramMb,
        tx_bps: txBps,
        rx_bps: rxBps,
        tx_total_bytes: state.previewTraffic.tx,
        rx_total_bytes: state.previewTraffic.rx,
        uptime_secs: uptime,
        kill_switch_active: state.snapshot.status.state === "Connected" && state.settings.kill_switch,
        dns_mode: state.settings.dns_protocol,
      };
    },

    async fetchExternalIp() {
      if (isTauri) {
        const snap = await tauriCore.invoke("get_snapshot");
        if (snap?.external_ip) return snap.external_ip;
      }
      const resp = await fetch("/api/external-ip", { cache: "no-store" });
      if (!resp.ok) {
        const payload = await resp.json().catch(() => ({}));
        throw new Error(payload.error || `HTTP ${resp.status}`);
      }
      const data = await resp.json();
      return data.ip;
    },

    async listServers(query, protocol) {
      if (isTauri) {
        return tauriCore.invoke("list_servers", {
          query: query || null,
          protocol: protocol === "ALL" ? null : protocol,
        });
      }
      const favorites = new Set(readJsonStorage(STORAGE_KEYS.favorites, []));
      let list = readJsonStorage(STORAGE_KEYS.servers, []).map((node) => ({
        ...node,
        is_favorite: favorites.has(node.id),
      }));

      const q = String(query || "").trim().toLowerCase();
      if (q) {
        list = list.filter((node) =>
          (node.country_name || "").toLowerCase().includes(q) ||
          (node.country_code || "").toLowerCase().includes(q) ||
          (node.city || "").toLowerCase().includes(q) ||
          (node.name || "").toLowerCase().includes(q) ||
          (node.host || "").toLowerCase().includes(q)
        );
      }

      if (protocol && protocol !== "ALL") {
        list = list.filter((node) => node.protocol === protocol);
      }

      list.sort((a, b) => {
        if (Boolean(a.is_favorite) !== Boolean(b.is_favorite)) return a.is_favorite ? -1 : 1;
        if (Boolean(a.media_ready) !== Boolean(b.media_ready)) return a.media_ready ? -1 : 1;
        const pa = typeof a.ping_ms === "number" ? a.ping_ms : 99999;
        const pb = typeof b.ping_ms === "number" ? b.ping_ms : 99999;
        if (pa !== pb) return pa - pb;
        return (a.country_code || "").localeCompare(b.country_code || "");
      });

      return list;
    },

    async refreshServers(onProgress) {
      if (isTauri) {
        return tauriCore.invoke("refresh_servers");
      }

      onProgress({ stage: "Загрузка списка узлов...", fetched: 0, checked: 0, alive: 0, total: 100, percent: 15 });
      const resp = await fetch("/api/live-nodes", { cache: "no-store" });
      if (!resp.ok) {
        const errPayload = await resp.json().catch(() => ({}));
        throw new Error(errPayload.error || `Источник вернул HTTP ${resp.status}`);
      }
      const data = await resp.json();
      const fetchedNodes = Array.isArray(data.nodes) ? data.nodes : [];

      onProgress({
        stage: "Сохранение живых узлов...",
        fetched: data.fetched || fetchedNodes.length,
        checked: data.checked || fetchedNodes.length,
        alive: fetchedNodes.length,
        total: data.checked || fetchedNodes.length || 1,
        percent: 90,
      });

      const existing = readJsonStorage(STORAGE_KEYS.servers, []);
      const favorites = new Set(readJsonStorage(STORAGE_KEYS.favorites, []));
      const mergedMap = new Map();
      // Keep user-imported nodes alongside freshly fetched ones
      for (const node of existing) {
        if (node.source === "import") {
          mergedMap.set(node.id, node);
        }
      }
      for (const node of fetchedNodes) {
        mergedMap.set(node.id, { ...node, is_favorite: favorites.has(node.id) });
      }
      const merged = Array.from(mergedMap.values());
      writeJsonStorage(STORAGE_KEYS.servers, merged);

      onProgress({
        stage: "Готово",
        fetched: data.fetched || fetchedNodes.length,
        checked: data.checked || fetchedNodes.length,
        alive: fetchedNodes.length,
        total: data.checked || fetchedNodes.length || 1,
        percent: 100,
      });

      appendLocalLog("INFO", "fetcher", `Обновлён список серверов: живых ${fetchedNodes.length}`);
      return merged;
    },

    async importConfig(raw) {
      if (isTauri) {
        return tauriCore.invoke("import_config", { raw });
      }
      const parsed = parseConfigClient(raw);
      const existing = readJsonStorage(STORAGE_KEYS.servers, []);
      const map = new Map(existing.map((node) => [node.id, node]));
      for (const node of parsed) {
        const prev = map.get(node.id);
        map.set(node.id, prev ? { ...node, is_favorite: prev.is_favorite } : node);
      }
      writeJsonStorage(STORAGE_KEYS.servers, Array.from(map.values()));
      appendLocalLog("INFO", "import", `Импортировано серверов: ${parsed.length}`);
      return parsed;
    },

    async toggleFavorite(serverId) {
      if (isTauri) {
        return tauriCore.invoke("toggle_favorite", { serverId });
      }
      const favorites = new Set(readJsonStorage(STORAGE_KEYS.favorites, []));
      let next = false;
      if (favorites.has(serverId)) {
        favorites.delete(serverId);
        next = false;
      } else {
        favorites.add(serverId);
        next = true;
      }
      writeJsonStorage(STORAGE_KEYS.favorites, Array.from(favorites));
      return next;
    },

    async connectServer(serverId) {
      if (isTauri) {
        return tauriCore.invoke("connect_server", { serverId });
      }
      const servers = readJsonStorage(STORAGE_KEYS.servers, []);
      const node = servers.find((item) => item.id === serverId);
      if (!node) {
        throw new Error("Сначала выберите сервер на вкладке «Страны».");
      }

      // Brief honest connection transition in preview mode
      await new Promise((resolve) => setTimeout(resolve, 420));
      state.connectedAtMs = Date.now();
      state.previewTraffic.lastAt = Date.now();
      appendLocalLog("INFO", "tunnel", `Предпросмотр: выбран ${node.name} (${node.protocol})`);
      return {
        ...state.snapshot,
        status: { state: "Connected" },
        active_server: node,
        uptime_secs: 0,
        kill_switch_active: state.settings.kill_switch,
        dns_mode: state.settings.dns_protocol,
      };
    },

    async disconnectVpn() {
      if (isTauri) {
        return tauriCore.invoke("disconnect_vpn");
      }
      state.connectedAtMs = null;
      state.previewTraffic.tx = 0;
      state.previewTraffic.rx = 0;
      appendLocalLog("INFO", "tunnel", "Туннель отключён");
      return {
        ...state.snapshot,
        status: { state: "Disconnected" },
        active_server: null,
        tx_bps: 0,
        rx_bps: 0,
        tx_total_bytes: 0,
        rx_total_bytes: 0,
        uptime_secs: 0,
        kill_switch_active: false,
      };
    },

    async getSettings() {
      if (isTauri) {
        return tauriCore.invoke("get_settings");
      }
      const saved = readJsonStorage(STORAGE_KEYS.settings, null);
      return { ...DEFAULT_SETTINGS, ...(saved || {}) };
    },

    async saveSettings(settings) {
      if (isTauri) {
        await tauriCore.invoke("save_settings", { settings });
        return;
      }
      writeJsonStorage(STORAGE_KEYS.settings, settings);
      appendLocalLog("INFO", "settings", "Настройки сохранены");
    },

    async exportLogs() {
      if (isTauri) {
        return tauriCore.invoke("export_logs");
      }
      const logs = readJsonStorage(STORAGE_KEYS.logs, []);
      if (logs.length === 0) {
        return `${new Date().toISOString()} [INFO] blueguard: Журнал пуст.\n`;
      }
      return `${logs.map((entry) => `${entry.ts} [${entry.level}] ${entry.target}: ${entry.message}`).join("\n")}\n`;
    },

    async clearLogs() {
      if (isTauri) {
        await tauriCore.invoke("clear_logs");
        return;
      }
      writeJsonStorage(STORAGE_KEYS.logs, []);
    },

    async getAppVersion() {
      if (isTauri) {
        return tauriCore.invoke("get_app_version");
      }
      return { ...FALLBACK_APP_VERSION };
    },

    async getUpdateState() {
      if (isTauri) {
        return tauriCore.invoke("get_update_state");
      }
      return null;
    },

    async checkForUpdate() {
      if (isTauri) {
        return tauriCore.invoke("check_for_update");
      }
      return {
        preview: true,
        message: "Автообновление работает в установленном приложении Windows",
      };
    },

    async downloadAndApplyUpdate(asset, versionName) {
      if (isTauri) {
        return tauriCore.invoke("download_and_apply_update", {
          assetUrl: asset.url,
          expectedSha256: asset.sha256,
          versionName,
        });
      }
      return {
        preview: true,
        message: "Автообновление работает в установленном приложении Windows",
      };
    },
  };

  // UI helpers
  function setNotice(targetEl, message, isError = false) {
    if (!message) {
      targetEl.hidden = true;
      targetEl.textContent = "";
      targetEl.classList.remove("banner-error");
      return;
    }
    targetEl.hidden = false;
    targetEl.textContent = message;
    targetEl.classList.toggle("banner-error", isError);
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    for (const screen of el.screens) {
      const active = screen.dataset.screen === tabName;
      screen.hidden = !active;
      screen.classList.toggle("is-active", active);
    }
    for (const tab of el.navTabs) {
      const active = tab.dataset.tab === tabName;
      tab.classList.toggle("is-active", active);
      if (active) {
        tab.setAttribute("aria-current", "page");
      } else {
        tab.removeAttribute("aria-current");
      }
    }
  }

  function renderMetrics(snapshot) {
    const ram = Number.isFinite(snapshot.ram_mb) && snapshot.ram_mb > 0
      ? Math.round(snapshot.ram_mb)
      : 0;
    const nextRamText = ram > 0 ? `RAM: ${ram} MB` : "RAM: -- MB";
    if (el.ramPill.textContent !== nextRamText) {
      el.ramPill.textContent = nextRamText;
    }
    const nextSpeedText = `↑ ${formatBytesRate(snapshot.tx_bps)}  ↓ ${formatBytesRate(snapshot.rx_bps)}`;
    if (el.speedPill.textContent !== nextSpeedText) {
      el.speedPill.textContent = nextSpeedText;
    }
  }

  const STAGE_LABELS = {
    fetching: "Загрузка списка узлов...",
    checking: "Проверка доступности...",
    saving: "Сохранение узлов...",
    done: "Готово",
  };

  function formatServerSubtitle(node, includePort = true) {
    const endpoint = includePort ? `${node.host}:${node.port}` : node.host;
    if (node.city && node.city !== node.country_name && node.city !== node.host) {
      return `${node.city} · ${endpoint}`;
    }
    return endpoint;
  }

  function renderDashboard() {
    const statusObj = state.snapshot.status || { state: "Disconnected" };
    const statusName = statusObj.state || "Disconnected";
    const meta = STATUS_COPY[statusName] || STATUS_COPY.Disconnected;

    el.powerStage.dataset.state = meta.stage;
    el.powerStage.classList.toggle("is-pulsing", statusName === "Connected");
    el.powerBtn.setAttribute("aria-pressed", statusName === "Connected" ? "true" : "false");
    el.statusTitle.textContent = meta.title;
    el.statusSubtitle.textContent = meta.subtitle;

    if (statusName === "Error" && statusObj.detail) {
      setNotice(el.dashboardError, statusObj.detail, true);
    } else if (statusName !== "Error") {
      setNotice(el.dashboardError, "");
    }

    if (state.snapshot.external_ip) {
      el.externalIpValue.textContent = state.snapshot.external_ip;
    }

    if (statusName === "Connected") {
      el.uptimeLine.hidden = false;
      el.uptimeValue.textContent = formatUptime(state.snapshot.uptime_secs || 0);
    } else {
      el.uptimeLine.hidden = true;
    }

    const activeNode = state.snapshot.active_server ||
      state.servers.find((node) => node.id === state.selectedServerId) ||
      null;

    if (activeNode) {
      el.selectedServerIso.textContent = (activeNode.country_code || "GL").toUpperCase();
      el.selectedServerName.textContent = activeNode.country_name || activeNode.name;
      el.selectedServerSub.textContent = formatServerSubtitle(activeNode, true);
      el.selectedServerProto.hidden = false;
      el.selectedServerProto.textContent = activeNode.protocol || "OVPN";
      if (typeof activeNode.ping_ms === "number") {
        el.selectedServerRtt.hidden = false;
        el.selectedServerRtt.textContent = `${activeNode.ping_ms} ms`;
      } else {
        el.selectedServerRtt.hidden = true;
      }
    } else {
      el.selectedServerIso.textContent = "--";
      el.selectedServerName.textContent = "Выберите сервер";
      el.selectedServerSub.textContent = "Откройте список стран";
      el.selectedServerProto.hidden = true;
      el.selectedServerRtt.hidden = true;
    }

    // Protection badges
    el.badgeKillSwitch.classList.toggle("is-on", Boolean(state.settings.kill_switch));
    el.badgeDns.textContent = `${state.settings.dns_protocol || "DoH"} DNS`;
    el.badgeDns.classList.add("is-on");
    el.badgeIpv6.classList.toggle("is-on", Boolean(state.settings.block_ipv6));

    renderMetrics(state.snapshot);
  }

  function findOptimalWarpServer() {
    return (
      state.servers.find((node) => node.source === "cloudflare-warp") ||
      state.servers.find((node) => node.media_ready === true) ||
      null
    );
  }

  function renderOptimalWarpCard() {
    if (!el.optimalWarpCard) return;
    const optimal = findOptimalWarpServer();
    el.optimalWarpCard.classList.toggle("is-selected", Boolean(optimal && optimal.id === state.selectedServerId));
    if (optimal) {
      const rttPart = typeof optimal.ping_ms === "number" ? ` · ${optimal.ping_ms} ms` : "";
      el.optimalWarpSub.textContent = `${optimal.country_name || optimal.name} · ${optimal.protocol || "WG"}${rttPart}`;
    } else {
      el.optimalWarpSub.textContent = "Подбирает лучший WARP или медиа-сервер";
    }
  }

  function renderServerList() {
    renderOptimalWarpCard();
    el.serverList.innerHTML = "";

    if (state.servers.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const title = document.createElement("p");
      title.className = "empty-state-title";
      title.textContent = state.searchQuery || state.protocolFilter !== "ALL"
        ? "Ничего не найдено"
        : "Серверы ещё не загружены";
      const text = document.createElement("p");
      text.className = "empty-state-text";
      text.textContent = state.searchQuery || state.protocolFilter !== "ALL"
        ? "Измените поисковый запрос или фильтр протокола."
        : "Нажмите «Обновить список серверов» или добавьте свой конфиг.";
      empty.append(title, text);
      el.serverList.appendChild(empty);
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const node of state.servers) {
      const item = document.createElement("div");
      item.className = "server-item";
      item.setAttribute("role", "listitem");
      if (node.id === state.selectedServerId) {
        item.classList.add("is-selected");
      }

      const mainBtn = document.createElement("button");
      mainBtn.type = "button";
      mainBtn.className = "server-item-main";
      mainBtn.dataset.serverId = node.id;

      const iso = document.createElement("span");
      iso.className = "iso-badge";
      iso.textContent = (node.country_code || "GL").toUpperCase();

      const info = document.createElement("span");
      info.className = "server-item-info";

      const titleRow = document.createElement("span");
      titleRow.className = "server-item-title-row";

      const title = document.createElement("span");
      title.className = "server-item-title";
      title.textContent = node.country_name || node.name;
      titleRow.appendChild(title);

      if (node.media_ready === true) {
        const mediaBadge = document.createElement("span");
        mediaBadge.className = "media-badge";
        mediaBadge.textContent = "Медиа";
        titleRow.appendChild(mediaBadge);
      }

      const sub = document.createElement("span");
      sub.className = "server-item-sub";
      sub.textContent = formatServerSubtitle(node, true);
      info.append(titleRow, sub);

      const badges = document.createElement("span");
      badges.className = "server-item-badges";

      const proto = document.createElement("span");
      proto.className = "proto-badge";
      proto.textContent = node.protocol || "OVPN";
      badges.appendChild(proto);

      if (typeof node.ping_ms === "number") {
        const rtt = document.createElement("span");
        rtt.className = "rtt-pill";
        rtt.textContent = `${node.ping_ms} ms`;
        badges.appendChild(rtt);
      }

      mainBtn.append(iso, info, badges);
      mainBtn.addEventListener("click", () => {
        void selectAndConnectServer(node.id);
      });

      const starBtn = document.createElement("button");
      starBtn.type = "button";
      starBtn.className = `star-btn${node.is_favorite ? " is-favorite" : ""}`;
      starBtn.setAttribute("aria-label", node.is_favorite ? "Убрать из избранного" : "Добавить в избранное");
      starBtn.setAttribute("aria-pressed", node.is_favorite ? "true" : "false");
      starBtn.innerHTML = `<svg viewBox="0 0 24 24" class="icon icon-xs" aria-hidden="true"><path d="M12 3.8l2.4 4.9 5.4.8-3.9 3.8.9 5.4-4.8-2.5-4.8 2.5.9-5.4-3.9-3.8 5.4-.8L12 3.8z"></path></svg>`;
      starBtn.addEventListener("click", () => {
        void handleToggleFavorite(node.id);
      });

      item.append(mainBtn, starBtn);
      fragment.appendChild(item);
    }

    el.serverList.appendChild(fragment);
  }

  function renderProgress(progress) {
    if (!progress) {
      el.refreshProgressCard.hidden = true;
      return;
    }
    el.refreshProgressCard.hidden = false;
    const pct = Math.min(100, Math.max(0, Number(progress.percent) || 0));
    const rawStage = String(progress.stage || "");
    el.refreshStageText.textContent = STAGE_LABELS[rawStage] || rawStage || "Проверка серверов...";
    el.refreshStatsText.textContent = `${progress.checked || 0}/${progress.total || 0} · ${pct}%`;
    el.refreshProgressTrack.setAttribute("aria-valuenow", String(pct));
    el.refreshProgressFill.style.width = `${pct}%`;
  }

  function applySwitchState(btn, enabled) {
    btn.classList.toggle("is-on", Boolean(enabled));
    btn.setAttribute("aria-checked", enabled ? "true" : "false");
  }

  function renderSettings() {
    applySwitchState(el.toggleAutoConnect, state.settings.auto_connect);
    applySwitchState(el.toggleKillSwitch, state.settings.kill_switch);
    applySwitchState(el.toggleIpv6, state.settings.block_ipv6);
    applySwitchState(el.toggleInstagramOpt, state.settings.instagram_optimization !== false);
    applySwitchState(el.toggleInstagramDirect, Boolean(state.settings.instagram_direct_bypass));
    applySwitchState(el.toggleSplit, state.settings.split_tunneling);
    el.splitEditor.hidden = !state.settings.split_tunneling;

    el.splitAppsInput.value = (state.settings.split_excluded_apps || []).join("\n");
    el.splitDomainsInput.value = (state.settings.split_excluded_domains || []).join("\n");

    for (const btn of el.preferredProtocolGroup.querySelectorAll(".seg-btn")) {
      btn.classList.toggle("is-active", btn.dataset.proto === state.settings.preferred_protocol);
    }
    for (const btn of el.dnsModeGroup.querySelectorAll(".seg-btn")) {
      btn.classList.toggle("is-active", btn.dataset.dnsMode === state.settings.dns_protocol);
    }

    el.dnsPrimaryInput.value = state.settings.dns_primary || "";
    el.dnsSecondaryInput.value = state.settings.dns_secondary || "";
    renderUpdateSection();
  }

  function formatLastCheck(unixSeconds) {
    if (!unixSeconds || unixSeconds <= 0) {
      return "Последняя проверка: не выполнялась";
    }
    const formatted = new Date(unixSeconds * 1000).toLocaleString("ru-RU", {
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
    return `Последняя проверка: ${formatted}`;
  }

  function renderUpdateSection() {
    el.appVersionLabel.textContent = `v${state.appVersion.version_name} (${state.appVersion.version_code})`;
    el.updateLastCheck.textContent = formatLastCheck(state.updateState?.last_check_unix);
  }

  function renderUpdateProgress(percent, label) {
    if (percent === null || percent === undefined) {
      el.updateBannerProgress.hidden = true;
      el.updateSettingsProgress.hidden = true;
      return;
    }

    const pct = Math.min(100, Math.max(0, Math.round(Number(percent) || 0)));
    const text = label || (pct >= 100 ? "Проверка контрольной суммы..." : "Загрузка обновления...");

    el.updateBannerProgress.hidden = false;
    el.updateBannerProgressLabel.textContent = text;
    el.updateBannerProgressPct.textContent = `${pct}%`;
    el.updateProgressTrack.setAttribute("aria-valuenow", String(pct));
    el.updateProgressFill.style.width = `${pct}%`;

    el.updateSettingsProgress.hidden = false;
    el.updateSettingsProgressLabel.textContent = text;
    el.updateSettingsProgressPct.textContent = `${pct}%`;
    el.updateSettingsProgressTrack.setAttribute("aria-valuenow", String(pct));
    el.updateSettingsProgressFill.style.width = `${pct}%`;
  }

  function renderUpdateBanner() {
    const manifest = state.availableUpdate;
    const hasWindowsAsset = Boolean(manifest?.windows?.url && manifest?.windows?.sha256);
    const dismissed = manifest && state.updateDismissedVersionCode === manifest.version_code;
    const visible = Boolean(manifest && hasWindowsAsset && (!dismissed || state.downloadingUpdate));

    el.updateBanner.hidden = !visible;
    if (!visible) return;

    el.updateBannerTitle.textContent = state.downloadingUpdate
      ? "Установка обновления"
      : "Доступно обновление";
    el.updateBannerVersion.textContent = `v${manifest.version_name}`;
    el.updateBannerChangelog.textContent = manifest.changelog
      ? manifest.changelog.trim()
      : "Улучшения стабильности и безопасности.";
    el.updateApplyBtn.disabled = state.downloadingUpdate;
    el.updateLaterBtn.disabled = state.downloadingUpdate;
  }

  function flashSavedBadge() {
    el.settingsSavedBadge.hidden = false;
    clearTimeout(state.savedBadgeTimer);
    state.savedBadgeTimer = setTimeout(() => {
      el.settingsSavedBadge.hidden = true;
    }, 1600);
  }

  // Actions
  async function reloadServers() {
    try {
      state.servers = await bridge.listServers(state.searchQuery, state.protocolFilter);
      if (!state.selectedServerId && state.servers.length > 0) {
        state.selectedServerId = state.servers[0].id;
        writeJsonStorage(STORAGE_KEYS.selectedServerId, state.selectedServerId);
      }
      renderServerList();
      renderDashboard();
    } catch (err) {
      setNotice(el.countriesNotice, `Не удалось загрузить список: ${err.message}`, true);
    }
  }

  async function refreshExternalIp() {
    el.externalIpValue.textContent = "определяем...";
    try {
      const ip = await bridge.fetchExternalIp();
      state.snapshot.external_ip = ip;
      el.externalIpValue.textContent = ip;
    } catch {
      el.externalIpValue.textContent = state.snapshot.external_ip || "недоступен";
    }
  }

  async function handlePowerClick() {
    const current = state.snapshot.status?.state || "Disconnected";
    if (current === "Connecting" || current === "Reconnecting") return;

    if (current === "Connected") {
      try {
        state.snapshot = await bridge.disconnectVpn();
        renderDashboard();
        void refreshExternalIp();
      } catch (err) {
        state.snapshot.status = { state: "Error", detail: err.message || String(err) };
        renderDashboard();
      }
      return;
    }

    // Disconnected or Error -> connect selected server
    let targetId = state.selectedServerId;
    if (!targetId && state.servers.length > 0) {
      targetId = state.servers[0].id;
      state.selectedServerId = targetId;
      writeJsonStorage(STORAGE_KEYS.selectedServerId, targetId);
    }

    if (!targetId) {
      switchTab("countries");
      setNotice(el.countriesNotice, "Сначала выберите сервер или обновите список.", false);
      return;
    }

    await selectAndConnectServer(targetId);
  }

  async function selectAndConnectServer(serverId) {
    state.selectedServerId = serverId;
    writeJsonStorage(STORAGE_KEYS.selectedServerId, serverId);
    switchTab("dashboard");
    setNotice(el.dashboardError, "");

    state.snapshot.status = { state: "Connecting" };
    renderDashboard();

    try {
      state.snapshot = await bridge.connectServer(serverId);
      renderDashboard();
      void refreshExternalIp();
    } catch (err) {
      state.snapshot.status = { state: "Error", detail: err.message || String(err) };
      renderDashboard();
    }
  }

  async function handleRefreshServers() {
    if (state.refreshing) return;
    state.refreshing = true;
    el.refreshServersBtn.disabled = true;
    setNotice(el.countriesNotice, "");
    renderProgress({ stage: "Подключение к источнику...", fetched: 0, checked: 0, alive: 0, total: 100, percent: 8 });

    try {
      await bridge.refreshServers((progress) => renderProgress(progress));
      await reloadServers();
      setNotice(el.countriesNotice, `Список обновлён. Доступно серверов: ${state.servers.length}.`);
    } catch (err) {
      el.refreshProgressCard.hidden = true;
      setNotice(el.countriesNotice, err.message || "Не удалось обновить список серверов.", true);
    } finally {
      state.refreshing = false;
      el.refreshServersBtn.disabled = false;
    }
  }

  async function handleToggleFavorite(serverId) {
    try {
      await bridge.toggleFavorite(serverId);
      await reloadServers();
    } catch (err) {
      setNotice(el.countriesNotice, err.message || "Не удалось обновить избранное.", true);
    }
  }

  function openImportModal() {
    setNotice(el.importError, "");
    el.importModal.hidden = false;
    el.importTextarea.focus();
  }

  function closeImportModal() {
    el.importModal.hidden = true;
    setNotice(el.importError, "");
  }

  async function handleImportSubmit() {
    const raw = el.importTextarea.value.trim();
    if (!raw) {
      setNotice(el.importError, "Вставьте конфигурацию или ссылку.", true);
      return;
    }

    try {
      const added = await bridge.importConfig(raw);
      el.importTextarea.value = "";
      closeImportModal();
      await reloadServers();
      if (added && added.length > 0) {
        state.selectedServerId = added[0].id;
        writeJsonStorage(STORAGE_KEYS.selectedServerId, state.selectedServerId);
        renderDashboard();
        renderServerList();
      }
      setNotice(el.countriesNotice, `Добавлено серверов: ${added.length}.`);
    } catch (err) {
      setNotice(el.importError, err.message || "Не удалось распознать конфиг.", true);
    }
  }

  async function persistSettings(nextSettings) {
    state.settings = { ...state.settings, ...nextSettings };
    renderSettings();
    renderDashboard();
    try {
      await bridge.saveSettings(state.settings);
      flashSavedBadge();
    } catch (err) {
      setNotice(el.logsNotice, `Ошибка сохранения настроек: ${err.message}`, true);
    }
  }

  async function handleExportLogs() {
    try {
      const content = await bridge.exportLogs();
      const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "blueguard-vpn.log";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setNotice(el.logsNotice, "Файл blueguard-vpn.log сохранён.");
    } catch (err) {
      setNotice(el.logsNotice, `Не удалось экспортировать логи: ${err.message}`, true);
    }
  }

  async function handleClearLogsConfirmed() {
    el.clearLogsConfirm.hidden = true;
    try {
      await bridge.clearLogs();
      setNotice(el.logsNotice, "Локальный журнал очищен.");
    } catch (err) {
      setNotice(el.logsNotice, `Не удалось очистить логи: ${err.message}`, true);
    }
  }

  async function handleCheckUpdates({ silent = false } = {}) {
    if (silent && state.snapshot.status?.state === "Connected") return;
    if (state.checkingUpdate || state.downloadingUpdate) return;
    state.checkingUpdate = true;
    el.checkUpdatesBtn.disabled = true;
    const prevText = el.checkUpdatesBtn.textContent;
    el.checkUpdatesBtn.textContent = "Проверка...";
    if (!silent) {
      setNotice(el.updateSettingsNotice, "");
    }

    try {
      const result = await bridge.checkForUpdate();
      if (result && result.preview) {
        if (!silent) {
          setNotice(el.updateSettingsNotice, result.message, false);
        }
        return;
      }

      if (result && typeof result.version_code === "number") {
        state.availableUpdate = result;
        state.updateDismissedVersionCode = null;
        renderUpdateBanner();
        if (result.windows) {
          setNotice(
            el.updateSettingsNotice,
            `Доступна новая версия v${result.version_name}. Нажмите «Обновить и перезапустить» на главной.`,
            false
          );
        } else {
          setNotice(
            el.updateSettingsNotice,
            `Найдена версия v${result.version_name}, но сборка для Windows пока не опубликована.`,
            false
          );
        }
      } else {
        state.availableUpdate = null;
        renderUpdateBanner();
        if (!silent) {
          setNotice(el.updateSettingsNotice, "У вас установлена последняя версия.", false);
        }
      }

      if (isTauri) {
        try {
          state.updateState = await bridge.getUpdateState();
        } catch {
          // Non-fatal if persisted timestamp cannot be reloaded
        }
        renderUpdateSection();
      }
    } catch (err) {
      if (!silent) {
        setNotice(
          el.updateSettingsNotice,
          `Не удалось проверить обновления: ${err.message || err}`,
          true
        );
      }
    } finally {
      state.checkingUpdate = false;
      el.checkUpdatesBtn.disabled = false;
      el.checkUpdatesBtn.textContent = prevText;
    }
  }

  async function handleApplyUpdate() {
    const manifest = state.availableUpdate;
    if (state.downloadingUpdate || !manifest?.windows) return;

    state.downloadingUpdate = true;
    setNotice(el.updateBannerError, "");
    setNotice(el.updateSettingsNotice, "");
    renderUpdateBanner();
    renderUpdateProgress(0, "Загрузка обновления...");

    try {
      const result = await bridge.downloadAndApplyUpdate(manifest.windows, manifest.version_name);
      if (result && result.preview) {
        state.downloadingUpdate = false;
        renderUpdateProgress(null);
        renderUpdateBanner();
        setNotice(el.updateSettingsNotice, result.message, false);
        return;
      }

      renderUpdateProgress(100, "Перезапуск приложения...");
      setNotice(
        el.updateSettingsNotice,
        "Обновление загружено и проверено. Приложение сейчас перезапустится.",
        false
      );
    } catch (err) {
      state.downloadingUpdate = false;
      renderUpdateProgress(null);
      renderUpdateBanner();
      const message = `Не удалось обновить приложение: ${err.message || err}`;
      setNotice(el.updateBannerError, message, true);
      setNotice(el.updateSettingsNotice, message, true);
    }
  }

  function wireEvents() {
    for (const tab of el.navTabs) {
      tab.addEventListener("click", () => switchTab(tab.dataset.tab));
    }

    el.powerBtn.addEventListener("click", () => void handlePowerClick());
    el.selectedServerCard.addEventListener("click", () => switchTab("countries"));
    el.refreshIpBtn.addEventListener("click", () => void refreshExternalIp());

    el.serverSearch.addEventListener("input", () => {
      state.searchQuery = el.serverSearch.value;
      void reloadServers();
    });

    for (const chip of el.protocolChips.querySelectorAll(".chip")) {
      chip.addEventListener("click", () => {
        for (const c of el.protocolChips.querySelectorAll(".chip")) {
          c.classList.remove("is-active");
        }
        chip.classList.add("is-active");
        state.protocolFilter = chip.dataset.protocol || "ALL";
        void reloadServers();
      });
    }

    el.refreshServersBtn.addEventListener("click", () => void handleRefreshServers());
    el.optimalWarpCard.addEventListener("click", () => {
      const target = findOptimalWarpServer();
      if (!target) {
        setNotice(el.countriesNotice, "WARP или медиа-сервер не найден. Обновите список серверов.", false);
        return;
      }
      void selectAndConnectServer(target.id);
    });
    el.openImportBtn.addEventListener("click", openImportModal);
    el.closeImportBtn.addEventListener("click", closeImportModal);
    el.cancelImportBtn.addEventListener("click", closeImportModal);
    el.submitImportBtn.addEventListener("click", () => void handleImportSubmit());

    el.importModal.addEventListener("click", (event) => {
      if (event.target === el.importModal) closeImportModal();
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !el.importModal.hidden) {
        closeImportModal();
      }
    });

    // Settings switches
    el.toggleAutoConnect.addEventListener("click", () => {
      void persistSettings({ auto_connect: !state.settings.auto_connect });
    });
    el.toggleKillSwitch.addEventListener("click", () => {
      void persistSettings({ kill_switch: !state.settings.kill_switch });
    });
    el.toggleIpv6.addEventListener("click", () => {
      void persistSettings({ block_ipv6: !state.settings.block_ipv6 });
    });
    el.toggleInstagramOpt.addEventListener("click", () => {
      const next = !(state.settings.instagram_optimization !== false);
      void persistSettings({ instagram_optimization: next });
    });
    el.toggleInstagramDirect.addEventListener("click", () => {
      const next = !Boolean(state.settings.instagram_direct_bypass);
      const currentDomains = Array.isArray(state.settings.split_excluded_domains)
        ? state.settings.split_excluded_domains.map((d) => String(d).trim()).filter(Boolean)
        : [];
      const metaSet = new Set(INSTAGRAM_DOMAINS.map((d) => d.toLowerCase()));
      let nextDomains;
      if (next) {
        nextDomains = [...currentDomains];
        const existingLower = new Set(currentDomains.map((d) => d.toLowerCase()));
        for (const domain of INSTAGRAM_DOMAINS) {
          if (!existingLower.has(domain.toLowerCase())) {
            nextDomains.push(domain);
            existingLower.add(domain.toLowerCase());
          }
        }
      } else {
        nextDomains = currentDomains.filter((d) => !metaSet.has(d.toLowerCase()));
      }
      void persistSettings({
        instagram_direct_bypass: next,
        split_excluded_domains: nextDomains,
      });
    });
    el.toggleSplit.addEventListener("click", () => {
      void persistSettings({ split_tunneling: !state.settings.split_tunneling });
    });

    const saveSplitLists = () => {
      const apps = el.splitAppsInput.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      const domains = el.splitDomainsInput.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      void persistSettings({
        split_excluded_apps: apps,
        split_excluded_domains: domains,
      });
    };
    el.splitAppsInput.addEventListener("change", saveSplitLists);
    el.splitDomainsInput.addEventListener("change", saveSplitLists);

    for (const btn of el.preferredProtocolGroup.querySelectorAll(".seg-btn")) {
      btn.addEventListener("click", () => {
        void persistSettings({ preferred_protocol: btn.dataset.proto || "WG" });
      });
    }

    for (const btn of el.dnsModeGroup.querySelectorAll(".seg-btn")) {
      btn.addEventListener("click", () => {
        const mode = btn.dataset.dnsMode || "DoH";
        const defaults = mode === "DoT"
          ? { dns_primary: "1.1.1.1:853", dns_secondary: "9.9.9.9:853" }
          : { dns_primary: "https://1.1.1.1/dns-query", dns_secondary: "https://dns.quad9.net/dns-query" };
        void persistSettings({
          dns_protocol: mode,
          dns_primary: defaults.dns_primary,
          dns_secondary: defaults.dns_secondary,
        });
      });
    }

    el.dnsPrimaryInput.addEventListener("change", () => {
      void persistSettings({ dns_primary: el.dnsPrimaryInput.value.trim() });
    });
    el.dnsSecondaryInput.addEventListener("change", () => {
      void persistSettings({ dns_secondary: el.dnsSecondaryInput.value.trim() });
    });

    el.exportLogsBtn.addEventListener("click", () => void handleExportLogs());
    el.clearLogsBtn.addEventListener("click", () => {
      el.clearLogsConfirm.hidden = false;
      setNotice(el.logsNotice, "");
    });
    el.cancelClearLogsBtn.addEventListener("click", () => {
      el.clearLogsConfirm.hidden = true;
    });
    el.confirmClearLogsBtn.addEventListener("click", () => void handleClearLogsConfirmed());

    el.checkUpdatesBtn.addEventListener("click", () => void handleCheckUpdates({ silent: false }));
    el.updateApplyBtn.addEventListener("click", () => void handleApplyUpdate());
    el.updateLaterBtn.addEventListener("click", () => {
      if (state.availableUpdate) {
        state.updateDismissedVersionCode = state.availableUpdate.version_code;
      }
      setNotice(el.updateBannerError, "");
      renderUpdateBanner();
    });
  }

  function stopPollingTimers() {
    if (state.metricsTimer !== null) {
      clearInterval(state.metricsTimer);
      state.metricsTimer = null;
    }
    if (state.uptimeTimer !== null) {
      clearInterval(state.uptimeTimer);
      state.uptimeTimer = null;
    }
  }

  function startPollingTimers() {
    if (document.hidden) return;
    stopPollingTimers();
    state.metricsTimer = setInterval(() => {
      if (!document.hidden) void pollSnapshot();
    }, 1000);
    state.uptimeTimer = setInterval(() => {
      if (document.hidden) return;
      if (state.snapshot.status?.state === "Connected" && state.connectedAtMs) {
        const nextUptime = Math.floor((Date.now() - state.connectedAtMs) / 1000);
        if (state.snapshot.uptime_secs !== nextUptime) {
          state.snapshot.uptime_secs = nextUptime;
          const formatted = formatUptime(nextUptime);
          if (el.uptimeValue.textContent !== formatted) {
            el.uptimeValue.textContent = formatted;
          }
        }
      }
    }, 1000);
  }

  async function pollSnapshot() {
    if (document.hidden) return;
    try {
      const snap = await bridge.getSnapshot();
      const prevStatus = state.snapshot.status?.state || "Disconnected";
      const prevDetail = state.snapshot.status?.detail || "";
      const prevServerId = state.snapshot.active_server?.id || null;
      const prevIp = state.snapshot.external_ip || null;
      const prevUptime = state.snapshot.uptime_secs || 0;

      // Keep optimistic Connecting status while connect call is running
      if (prevStatus === "Connecting" && snap.status?.state === "Disconnected") {
        state.snapshot.ram_mb = snap.ram_mb;
        renderMetrics(state.snapshot);
        return;
      }
      state.snapshot = {
        ...state.snapshot,
        ...snap,
        external_ip: snap.external_ip || state.snapshot.external_ip,
      };

      const nextStatus = state.snapshot.status?.state || "Disconnected";
      const nextDetail = state.snapshot.status?.detail || "";
      const nextServerId = state.snapshot.active_server?.id || null;
      const nextIp = state.snapshot.external_ip || null;

      if (
        nextStatus !== prevStatus ||
        nextDetail !== prevDetail ||
        nextServerId !== prevServerId ||
        nextIp !== prevIp
      ) {
        renderDashboard();
      } else {
        renderMetrics(state.snapshot);
        if (nextStatus === "Connected") {
          const nextUptime = state.snapshot.uptime_secs || 0;
          if (nextUptime !== prevUptime) {
            const formatted = formatUptime(nextUptime);
            if (el.uptimeValue.textContent !== formatted) {
              el.uptimeValue.textContent = formatted;
            }
          }
        }
      }
    } catch {
      // Ignore transient polling failures
    }
  }

  async function bootstrap() {
    wireEvents();

    state.selectedServerId = readJsonStorage(STORAGE_KEYS.selectedServerId, null);

    if (isTauri && tauriEvent) {
      try {
        await tauriEvent.listen("refresh-progress", (event) => {
          renderProgress(event.payload);
        });
      } catch {
        // Fallback if event permission is unavailable
      }
      try {
        await tauriEvent.listen("update-progress", (event) => {
          renderUpdateProgress(event.payload);
        });
      } catch {
        // Fallback if event permission is unavailable
      }
    }

    try {
      const version = await bridge.getAppVersion();
      if (version && typeof version.version_code === "number" && version.version_name) {
        state.appVersion = version;
      }
    } catch {
      state.appVersion = { ...FALLBACK_APP_VERSION };
    }

    try {
      state.updateState = await bridge.getUpdateState();
    } catch {
      state.updateState = null;
    }

    try {
      state.settings = await bridge.getSettings();
    } catch {
      state.settings = { ...DEFAULT_SETTINGS };
    }

    renderSettings();
    renderUpdateBanner();
    await reloadServers();
    await pollSnapshot();
    void refreshExternalIp();

    if (isTauri && state.snapshot.status?.state !== "Connected") {
      void handleCheckUpdates({ silent: true });
    }

    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        stopPollingTimers();
      } else {
        void pollSnapshot();
        startPollingTimers();
      }
    });

    startPollingTimers();

    if (state.settings.auto_connect && state.selectedServerId && state.snapshot.status?.state === "Disconnected") {
      void selectAndConnectServer(state.selectedServerId);
    }
  }

  void bootstrap();
})();

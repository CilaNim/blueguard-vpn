# BlueGuard VPN — persistent memory

## Architecture
- Monorepo: `core/` (Rust 2021 `blueguard-core`), `desktop/` (Tauri v2 + offline HTML/CSS/JS), `android/` (Kotlin 2.0 + Compose Material 3 + `VpnService`), `ios/` (Swift + `NEPacketTunnelProvider` + XcodeGen), `.github/workflows/`, `scripts/`, `docs/`.
- Single core crate compiled as `rlib`, `cdylib`, `staticlib`. Desktop links via Cargo path dep; Android loads `libblueguard_core.so` (`arm64-v8a`) over JNI (`org.blueguard.vpn.core.NativeBridge`).
- Protocols: `WG` (boringtun + x25519-dalek), `VLESS` (v0 TCP), `SS` (SIP002 + legacy), `OVPN` (VPNGate CSV + Base64 `.ovpn`).
- Storage: local SQLite WAL (`PRAGMA journal_mode=WAL; synchronous=NORMAL; cache_size=-2000; temp_store=MEMORY`), bounded `local_logs` (5000 rows).
- No fake server IPs: live fetch from `https://www.vpngate.net/api/iphone/`, configurable GitHub raw lists, Cloudflare WARP registration, manual config import.

## Strict Palette (Blue & White only)
- Backgrounds: `#FFFFFF`, `#F4F8FC`
- Primary / active: `#0F52BA`, `#1D4ED8`
- Secondary / hover / badges: `#3B82F6`, `#DBEAFE`
- Text on white: `#0F172A`, `#1E3A8A`
- Error / disconnect: `#FFFFFF` fill + `#1E40AF` border, or `#1E3A8A` fill + `#FFFFFF` text
- Soft blue borders/shadows only: `#BFDBFE`, `#93C5FD`, `#EBF3FB`, `rgba(15, 82, 186, 0.12)`
- Forbidden: `#000000`, red, green, yellow, orange, purple, neutral greys (`#333`, `#666`, `#888`, `#ccc`).

## RAM Budgets
- Desktop active window: `25–38 MB`
- Desktop tray idle: `12–18 MB`
- Android active service + UI: `35–55 MB`
- iOS `PacketTunnelExtension`: `< 50 MB` limit (`< 30 MB` target, `current_thread` Tokio runtime)

## v1.3.7 Performance, Zero-Stall & Release Pipeline (ADR-012)
- Version: `1.3.7` / Android `versionCode 23` / iOS `CFBundleVersion 23`.
- Android Zero-Stall default: `KEY_AUTO_PAUSE_ENABLED = false` uses native `addDisallowedApplication(pkg)` with 0 ms entry and no TUN teardown; auto-pause remains optional.
- Core hot path (`core/src/{dns_filter,tunnel,checker,ios_engine,lib}.rs`): `PacketSlab` (128x4KB zero-alloc), 2-tier `QosTxQueue` (High for `<=128B`, DNS:53, TCP SYN/FIN/RST, pure ACK, TLS handshake; bulk head-drop), `DnsLruCache` (1024 entries on Desktop/Android, 256 on iOS), `socket2` buffers (4/2/1 MB fallback) + `TCP_NODELAY` + `SO_LINGER(0)` fast RST teardown, `recvmmsg`/`sendmmsg` batching on Linux/Android, `150ms` disconnect join timeout before `abort()`.
- Guarded probes & failover: `NodeChecker::check_all_guarded` skips all probes while `tunnel_active`; `DegradationMonitor` triggers auto-failover after `5s` at `>10%` loss (preferring `media_ready` nodes) while keeping exact `3s` reconnect backoff.
- Background UI hygiene: telemetry timers pause when backgrounded/hidden (Android `onStart`/`onStop`, Desktop `visibilitychange`, iOS `didEnterBackground`/`willEnterForeground`), and automatic background update checks skip while connected.
- Release automation: `.github/workflows/release.yml` adds optional R2 publish step gated on all 4 secrets (`R2_BUCKET`, `R2_PUBLIC_URL`, `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`) and calls `scripts/publish_telegram.sh` (mirrored by PS 5.1 `scripts/publish_telegram.ps1`). Telegram delivery NEVER uploads `SHA256SUMS.txt` (hashes embedded in text/caption), always uses `--form-string` for `chat_id`/`caption`/`reply_markup`, attaches inline button «Открыть GitHub Release», keeps APK caption `<=950` chars with `sendMessage` fallback, uploads EXE/IPA separately, and logs `message_id=` without leaking tokens.

## Instagram & Meta CDN Optimization (ADR-011)
- Defaults: `instagram_optimization = true` (MTU 1280, TCP MSS 1240 in core, Reels/Stories/Meta CDN), `instagram_direct_bypass = false`.
- Direct bypass preset (`instagram.com`, `cdninstagram.com`, `fbcdn.net`): Desktop syncs `split_excluded_domains`; iOS syncs `bg_instagram_direct` / `bg_instagram_opt` via App Group and merges Meta domains into bounded IPv4 `excludedRoutes` (`maxDomainLookups = 8`).
- UI (strict blue-and-white): pinned `Оптимальный (WARP / Медиа)` card on Servers/Countries screen, `Медиа` badge (`#DBEAFE` bg, `#1D4ED8` text) when `media_ready == true`, sorting `is_favorite -> media_ready -> ping_ms -> country_code`.
- `ServerProfile` / `TunnelSettings` use `decodeIfPresent` defaults in Swift so persisted profiles/settings remain backward-compatible.

## Reconnect Policy & Unified Artifacts (ADR-010)
- Auto-reconnect policy: `3s` reconnect backoff on tunnel drop.
- Unified binary & release artifact naming: `BlueGuardVPN` across all platforms (`BlueGuardVPN.apk`, `BlueGuardVPN.exe`, unsigned arm64 `BlueGuardVPN.ipa`).
- iOS CI (`.github/workflows/ios.yml` + `build-ios` in `release.yml`): `macos-latest` builds `libblueguard_core.a` (`aarch64-apple-ios`), packages `ios/Frameworks/BlueGuardCore.xcframework`, runs `xcodegen generate`, builds unsigned `BlueGuardVPN.app`, zips `Payload/BlueGuardVPN.app` to `BlueGuardVPN.ipa`, and verifies `PlugIns/PacketTunnelExtension.appex`.

## Cargo Release Profile
- `opt-level = "z"`
- `lto = true`
- `codegen-units = 1`
- `strip = true`
- `panic = "abort"`

## Security & Privacy Defaults
- Zero telemetry, zero analytics, zero ads, zero trackers, zero external UI CDNs/fonts.
- `kill_switch = true` (RAII `KillSwitchGuard`; dry-run honored via `BLUEGUARD_DRY_RUN=1`).
- `block_ipv6 = true` (firewall rule + Android IPv6 blackhole route).
- DNS: `DoH` (`https://1.1.1.1/dns-query`, `https://dns.quad9.net/dns-query`) or `DoT` (TCP:853).
- Split Tunneling: domain suffix + app package exclusion list.
- Zero secrets/PATs committed (`.github/mcp-github.json` uses `<YOUR_GITHUB_PAT>`).
- Zero `.unwrap()` / `.expect()` in prod Rust; JNI wrapped in `std::panic::catch_unwind`.

## Auto-Updater (Cloudflare R2)
- Manifest URL: `BLUEGUARD_VERSION_JSON_URL` (default `https://pub-blueguard.r2.dev/version.json`), served with `no-cache, no-store, must-revalidate` and Cloudflare Cache Rule bypass for `/version.json`.
- Versioned immutable objects: `releases/v<name>/BlueGuardVPN.apk`, `releases/v<name>/BlueGuardVPN.exe`, and optional `releases/v<name>/BlueGuardVPN.ipa` (`Cache-Control: public, max-age=31536000, immutable`, `Content-Disposition: attachment; filename="BlueGuardVPN.<ext>"`).
- `version.json` includes `ios: { url, sha256 }` when `-IpaPath`/`--ipa` is provided, or `ios: null` when omitted.
- Release scripts: `scripts/publish_r2.ps1` (PS 5.1+, UTF-8 no BOM, pure ASCII) and `scripts/publish_r2.sh` (Bash, LF, `jq` or `python3`), uploading binaries before `version.json`.
- Setup guide: `docs/R2_UPDATER_SETUP.md`.
- Core streams via `reqwest` (`rustls-tls`, zero OpenSSL), verifies constant-time SHA-256 before atomic rename.

## Local Environment Notes
- Node `v26.15.0` available locally (`scripts/verify_live_feeds.mjs`, `desktop/scripts/dev_server.mjs`).
- `rustc`/`cargo`, `python`, `java`/`gradle`/Android SDK, `graphify` CLI not installed locally; CI workflows run full checks on GitHub Actions.
- Headroom runs offline (`HEADROOM_OFFLINE=1`) via `scripts/compress_logs.py`.

## Active Skills (16)
1. `rust-pro` — idiomatic Rust 2021 core, types, lifetimes, zero prod unwrap.
2. `rust-async-patterns` — Tokio runtime, semaphore RTT probes, watch shutdown.
3. `database-optimizer` — SQLite WAL, indexes, bounded memory cache, parameterized SQL.
4. `security-auditor` — leak guards, kill switch RAII, CSP/capabilities, secret scan.
5. `tauri-development` — Tauri v2 tray, IPC commands, minimal window capabilities.
6. `android-jetpack-compose-expert` — Compose Material 3, MVI StateFlow, VpnService.
7. `playwright-cli` — E2E flow checks, `getComputedStyle` palette audit, screenshots.
8. `everything-claude-code` — TDD, E2E verification, security review workflow.
9. `humanizer` — plain Russian docs and UI labels without AI filler.
10. `caveman` — concise high-signal memory notes and status updates.
11. `headroom` — offline log compression keeping ERROR/FATAL/PANIC lines.
12. `claude-mem` — `.claude-mem/memory.md` and `decisions.json` persistence.
13. `graphify` — `scripts/build_graph.ps1` + `docs/architecture-graph.json`.
14. `github-mcp-server` — `.github/mcp-github.json` remote MCP config template.
15. `claude-skills` — unified engineering pack backing specialist standards.
16. `skill-visibility` — active skill surfacing in focus updates and summaries.

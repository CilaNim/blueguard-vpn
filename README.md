# BlueGuard VPN

Легковесный VPN-клиент для Windows, Linux и Android с общим ядром на Rust (`blueguard-core`), десктопной оболочкой на Tauri v2 и нативным Android-интерфейсом на Jetpack Compose. Проект работает без рекламы, аналитики, телеметрии и внешних CDN.

## Возможности

- Протоколы `WG` (WireGuard через `boringtun` и `x25519-dalek`), `VLESS` (v0 TCP), `SS` (Shadowsocks SIP002 и legacy) и `OVPN` (OpenVPN-профили).
- Загрузка живых публичных узлов из VPNGate API (`https://www.vpngate.net/api/iphone/`) с декодированием Base64 `.ovpn` и проверкой доступности через параллельный TCP/UDP probe.
- Ручной импорт конфигов `.conf`, `.ovpn`, `vless://`, `ss://` и регистрация WireGuard-ключа, совместимая с Cloudflare WARP.
- Локальная база SQLite в режиме WAL с сохранением избранных серверов, настроек и кольцевым журналом (последние 5000 записей).
- Три экрана на Desktop и Android: «Главная» (кнопка питания, внешний IP, индикаторы RAM и скорости), «Страны» (поиск, фильтры протоколов, прогресс обновления, импорт) и «Настройки» (тумблеры защиты, DNS, экспорт/очистка логов).
- Системный трей на Desktop (`Показать`, `Отключить`, `Выход`) и foreground `VpnService` на Android.

## Палитра интерфейса

Во всех экранах Desktop и Android используется только сине-белая палитра. Чёрный (`#000000`), красный, зелёный, жёлтый и нейтральный серый запрещены; соблюдение проверяет автоматический аудит `getComputedStyle` в `desktop/tests/ui.spec.mjs`.

| Назначение | Hex |
|---|---|
| Основной фон | `#FFFFFF` |
| Вторичный фон и карточки | `#F4F8FC` |
| Основной акцент / активное подключение | `#0F52BA` |
| Активное нажатие | `#1D4ED8` |
| Вторичный акцент / бейджи | `#3B82F6` |
| Подложка бейджей и кнопок | `#DBEAFE` |
| Основной текст на белом | `#0F172A` |
| Акцентный текст и иконки | `#1E3A8A` |
| Контур состояния ошибки / отключения | `#1E40AF` |
| Мягкие рамки | `#BFDBFE`, `#93C5FD` |

## Структура монорепозитория

```text
blueguard-vpn/
├── Cargo.toml                         # Workspace Rust и профиль release
├── core/
│   ├── Cargo.toml                     # blueguard-core (rlib, cdylib, staticlib)
│   └── src/
│       ├── lib.rs                     # Фасад BlueGuardEngine
│       ├── models.rs                  # Типы протоколов, узлов, настроек, ошибок
│       ├── fetcher.rs                 # VPNGate CSV/Base64, VLESS/SS, WARP, импорт
│       ├── checker.rs                 # Параллельный замер TCP/UDP RTT
│       ├── metrics.rs                 # Чтение RSS и атомарные счётчики трафика
│       ├── db.rs                      # SQLite WAL, настройки, журнал
│       ├── tunnel.rs                  # WireGuard, TUN, VLESS/SS/OVPN, Kill Switch, DoH/DoT
│       └── jni_bridge.rs              # JNI-экспорты для Android
├── desktop/
│   ├── package.json
│   ├── src/                           # Офлайн HTML/CSS/JS (3 экрана)
│   ├── src-tauri/                     # Tauri v2, трей, IPC-команды, capabilities
│   ├── scripts/dev_server.mjs         # Предпросмотр в браузере с живым VPNGate
│   └── tests/ui.spec.mjs              # Playwright E2E и аудит палитры
├── android/
│   ├── settings.gradle.kts
│   ├── build.gradle.kts
│   └── app/                           # Compose Material 3, VpnService, NativeBridge
├── .github/
│   ├── workflows/ci.yml               # Rust check, Desktop E2E, Android NDK + lintDebug
│   ├── workflows/release.yml          # Сборка .exe, .AppImage, .apk и GitHub Release
│   └── mcp-github.json                # Шаблон удалённого GitHub MCP Server
├── scripts/
│   ├── verify_live_feeds.mjs          # Тесты парсеров + живой VPNGate + TCP RTT
│   ├── compress_logs.py               # Офлайн-сжатие логов через headroom-ai
│   └── build_graph.ps1                # Пересборка графа Graphify
├── .claude-mem/
│   ├── memory.md                      # Краткая память проекта
│   └── decisions.json                 # Архитектурные решения (ADR)
└── docs/
    ├── architecture-graph.json        # Граф модулей, протоколов и FFI/JNI-границ
    └── SECURITY_REVIEW.md             # Отчёт аудита безопасности
```

## Цели по памяти и оптимизация Cargo

Целевой бюджет RSS:

- Desktop (активное окно): `25–38 MB`
- Desktop (свёрнут в трей): `12–18 MB`
- Android (активный сервис и UI): `35–55 MB`

В корневом `Cargo.toml` для релизных сборок задан профиль минимального размера:

```toml
[profile.release]
opt-level = "z"
lto = true
codegen-units = 1
strip = true
panic = "abort"
```

Для SQLite выставлены `PRAGMA journal_mode = WAL`, `synchronous = NORMAL`, `cache_size = -2000` (лимит кеша около 2 МБ) и `temp_store = MEMORY`.

## Сборка

### Тесты Rust-ядра

```bash
cargo fmt --all -- --check
cargo clippy --package blueguard-core --all-targets -- -D warnings
cargo test --package blueguard-core
```

### Windows (`.exe`)

Нужны Rust toolchain, Node.js 22 и официальный `wintun.dll` с `https://www.wintun.net/` (положить `amd64/wintun.dll` в `desktop/src-tauri/` и сверить SHA-256).

```powershell
npm --prefix desktop install --no-save @tauri-apps/cli@^2
cd desktop/src-tauri
npx --prefix .. tauri build --bundles nsis
```

### Linux (`.AppImage`)

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libssl-dev librsvg2-dev patchelf libfuse2 pkg-config
npm --prefix desktop install --no-save @tauri-apps/cli@^2
cd desktop/src-tauri
npx --prefix .. tauri build --bundles appimage
```

### Android (`arm64-v8a` `.apk`)

Нужны JDK 17, Android SDK/NDK, цель Rust `aarch64-linux-android` и `cargo-ndk`.

```bash
rustup target add aarch64-linux-android
cargo install cargo-ndk
cargo ndk -t arm64-v8a -o android/app/src/main/jniLibs build --release --manifest-path core/Cargo.toml
cd android
gradle :app:assembleRelease
```

Если в репозитории добавлен `gradle-wrapper.jar`, используйте `./gradlew :app:assembleRelease`.

## Проверка живых источников и парсеров

Скрипт не имеет внешних зависимостей (работает на Node.js 20–26). Он прогоняет unit-тесты для WireGuard `.conf`, `vless://`, `ss://` (SIP002 и legacy) и VPNGate CSV, затем запрашивает живой фид `https://www.vpngate.net/api/iphone/` и измеряет TCP RTT до 8 узлов.

```bash
node scripts/verify_live_feeds.mjs
```

Если фид недоступен или заблокирован сетью, скрипт завершается с ненулевым кодом и выводит причину. Фальшивые узлы не подставляются.

## Предпросмотр Desktop UI и E2E-тесты

```bash
node desktop/scripts/dev_server.mjs
node desktop/tests/ui.spec.mjs
```

В CI переменная `SCREENSHOT_DIR` указывает каталог сохранения скриншотов.

## Сжатие логов (Headroom)

Скрипт запускает `headroom-ai` в офлайн-режиме (`HEADROOM_OFFLINE=1`), передаёт лог в `tool`-сообщении и печатает точные значения `tokens_before`, `tokens_after`, `tokens_saved`, проверяя сохранность строк с `ERROR`, `FATAL` и `PANIC`.

```bash
pip install headroom-ai
python scripts/compress_logs.py exported.log --output compressed.log
```

## Граф архитектуры (Graphify)

Снимок модулей, протоколов и FFI/JNI-границ хранится в `docs/architecture-graph.json`. Для пересборки через `graphify`:

```powershell
uv tool install graphifyy
.\scripts\build_graph.ps1
.\scripts\build_graph.ps1 -Update
```

## Настройки безопасности по умолчанию

- **Kill Switch (`kill_switch = true`)**: при обрыве туннеля блокирует исходящий трафик вне VPN (`netsh advfirewall` на Windows, `nftables` таблица `inet blueguard` на Linux, `VpnService.Builder.setBlocking(true)` на Android). Ресурс освобождается через `Drop`. Для непривилегированных тестов предусмотрен `BLUEGUARD_DRY_RUN=1`.
- **DNS (`DoH`)**: запросы по умолчанию идут на `https://1.1.1.1/dns-query` с резервом `https://dns.quad9.net/dns-query` (поддерживается переключение на `DoT` поверх TCP:853).
- **Защита от утечек IPv6 (`block_ipv6 = true`)**: правило файрвола на десктопе и blackhole-маршрут в `VpnService` на Android.
- **Split Tunneling (`split_tunneling = false`)**: исключение приложений и доменных суффиксов из туннеля.
- **Приватность**: телеметрия, реклама и сторонние счётчики отсутствуют. Пароли и токены не хранятся в репозитории.

## CI/CD и GitHub MCP

- `.github/workflows/ci.yml` — запускается на push/PR в `main`: `rust-check`, `desktop-ui-e2e`, `android-check`.
- `.github/workflows/release.yml` — запускается по тегу `v*` или вручную (`workflow_dispatch`): собирает Windows `.exe` (с проверкой хеша `wintun.dll`), Linux `.AppImage`, Android `.apk`, формирует `SHA256SUMS.txt` и публикует GitHub Release.
- `.github/mcp-github.json` — шаблон подключения официального удалённого GitHub MCP Server (`https://api.githubcopilot.com/mcp/`). Подставьте собственный PAT локально вместо `<YOUR_GITHUB_PAT>` и не коммитьте реальный токен.

# Настройка автообновлений через Cloudflare R2

Клиенты BlueGuardVPN проверяют обновления по HTTPS через `version.json`, скачивают сборку потоком и сверяют SHA-256 до замены или установки файла.

## 1. Установите Wrangler и авторизуйтесь

Требуется Node.js 18+ и аккаунт Cloudflare с включённым R2.

```bash
npm install -g wrangler
npx wrangler login
```

## 2. Создайте R2-бакет

```bash
npx wrangler r2 bucket create blueguard-releases
```

## 3. Включите публичный доступ и задайте URL манифеста

В панели Cloudflare откройте созданный бакет (`R2 -> blueguard-releases -> Settings`):

- Для теста включите поддомен `r2.dev` (получится адрес вида `https://pub-xxxx.r2.dev`).
- Для продакшена подключите свой домен, например `https://releases.example.com`.

Задайте переменную окружения для сборки клиентов (локально или в секретах CI):

```bash
BLUEGUARD_VERSION_JSON_URL=https://pub-xxxx.r2.dev/version.json
```

Без этой переменной клиенты обращаются к адресу по умолчанию `https://pub-blueguard.r2.dev/version.json`.

## 4. Отключите кеширование `/version.json`

Если используете свой домен за Cloudflare, добавьте правило в `Caching -> Cache Rules`:

- Условие: `URI Path` `equals` `/version.json`
- Действие: `Bypass cache`

Версионированные бинарники в `releases/v<version>/` (`BlueGuardVPN.apk`, `BlueGuardVPN.exe`, `BlueGuardVPN.ipa`) отдаются с `Cache-Control: public, max-age=31536000, immutable` и `Content-Disposition: attachment; filename="BlueGuardVPN.<ext>"`, поэтому их можно кешировать без риска отдать старый файл.

## 5. Опубликуйте релиз

Скрипты сначала загружают `BlueGuardVPN.apk`, `BlueGuardVPN.exe` и (если передан) `BlueGuardVPN.ipa`, и только после этого обновляют `version.json`. Если IPA не передан, поле `ios` в `version.json` записывается как `null`. Перед реальной выгрузкой можно проверить JSON и хеши флагом `-DryRun` / `--dry-run`.

Windows (PowerShell 5.1+):

```powershell
.\scripts\publish_r2.ps1 `
    -VersionCode 2 `
    -VersionName "1.0.1" `
    -Changelog "Исправлен переподключатель и ускорена проверка узлов" `
    -ApkPath "android\app\build\outputs\apk\release\BlueGuardVPN.apk" `
    -ExePath "dist-win\BlueGuardVPN.exe" `
    -IpaPath "dist-ios\BlueGuardVPN.ipa" `
    -Bucket "blueguard-releases" `
    -PublicUrl "https://pub-xxxx.r2.dev"
```

Linux / macOS (Bash):

```bash
./scripts/publish_r2.sh \
  --version-code 2 \
  --version-name "1.0.1" \
  --changelog "Исправлен переподключатель и ускорена проверка узлов" \
  --apk "android/app/build/outputs/apk/release/BlueGuardVPN.apk" \
  --exe "dist-win/BlueGuardVPN.exe" \
  --ipa "dist-ios/BlueGuardVPN.ipa" \
  --bucket "blueguard-releases" \
  --public-url "https://pub-xxxx.r2.dev"
```

## Формат `version.json`

```json
{
  "version_code": 2,
  "version_name": "1.0.1",
  "changelog": "Исправлен переподключатель и ускорена проверка узлов",
  "android": {
    "url": "https://pub-xxxx.r2.dev/releases/v1.0.1/BlueGuardVPN.apk",
    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  },
  "windows": {
    "url": "https://pub-xxxx.r2.dev/releases/v1.0.1/BlueGuardVPN.exe",
    "sha256": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
  },
  "ios": {
    "url": "https://pub-xxxx.r2.dev/releases/v1.0.1/BlueGuardVPN.ipa",
    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  }
}
```

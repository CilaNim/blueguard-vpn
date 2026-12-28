#!/usr/bin/env bash
set -euo pipefail

VERSION_CODE=""
VERSION_NAME=""
CHANGELOG=""
APK_PATH=""
EXE_PATH=""
IPA_PATH=""
BUCKET=""
PUBLIC_URL=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: publish_r2.sh [options]

Options:
  --version-code <int>    Integer build/version code (> 0) [required]
  --version-name <str>    Release version string, e.g. 1.0.1 [required]
  --changelog <str>       Release changelog text (default: "")
  --apk <path>            Path to Android BlueGuardVPN.apk [required]
  --exe <path>            Path to Windows BlueGuardVPN.exe [required]
  --ipa <path>            Path to iOS BlueGuardVPN.ipa [optional]
  --bucket <name>         Cloudflare R2 bucket name [required]
  --public-url <url>      Public HTTPS base URL for the bucket [required]
  --dry-run               Print keys, URLs, hashes, and version.json without uploading
  -h, --help              Show this help message and exit
EOF
}

require_value() {
  local flag="$1"
  if [[ $# -lt 2 ]]; then
    echo "Error: missing value for $flag" >&2
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version-code)
      require_value "$@"
      VERSION_CODE="$2"
      shift 2
      ;;
    --version-name)
      require_value "$@"
      VERSION_NAME="$2"
      shift 2
      ;;
    --changelog)
      require_value "$@"
      CHANGELOG="$2"
      shift 2
      ;;
    --apk)
      require_value "$@"
      APK_PATH="$2"
      shift 2
      ;;
    --exe)
      require_value "$@"
      EXE_PATH="$2"
      shift 2
      ;;
    --ipa)
      require_value "$@"
      IPA_PATH="$2"
      shift 2
      ;;
    --bucket)
      require_value "$@"
      BUCKET="$2"
      shift 2
      ;;
    --public-url)
      require_value "$@"
      PUBLIC_URL="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$VERSION_CODE" || -z "$VERSION_NAME" || -z "$APK_PATH" || -z "$EXE_PATH" || -z "$BUCKET" || -z "$PUBLIC_URL" ]]; then
  echo "Error: missing required arguments." >&2
  usage >&2
  exit 1
fi

if [[ ! "$VERSION_CODE" =~ ^[0-9]+$ ]] || [[ "$VERSION_CODE" -le 0 ]]; then
  echo "Error: --version-code must be an integer greater than 0 (got '$VERSION_CODE')." >&2
  exit 1
fi

if [[ "$VERSION_NAME" =~ [/\\[:space:]] ]]; then
  echo "Error: --version-name must not contain spaces or path separators (got '$VERSION_NAME')." >&2
  exit 1
fi

PUBLIC_URL="${PUBLIC_URL%/}"
PUBLIC_URL_LOWER="$(printf '%s' "$PUBLIC_URL" | tr '[:upper:]' '[:lower:]')"
if [[ "$PUBLIC_URL_LOWER" != https://* ]]; then
  echo "Error: --public-url must start with https:// (got '$PUBLIC_URL')." >&2
  exit 1
fi

if [[ ! -f "$APK_PATH" ]]; then
  echo "Error: APK file not found: $APK_PATH" >&2
  exit 1
fi
if [[ ! -f "$EXE_PATH" ]]; then
  echo "Error: EXE file not found: $EXE_PATH" >&2
  exit 1
fi
if [[ -n "$IPA_PATH" && ! -f "$IPA_PATH" ]]; then
  echo "Error: IPA file not found: $IPA_PATH" >&2
  exit 1
fi

sha256_file() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print tolower($1)}'
  else
    echo "Error: neither sha256sum nor shasum found in PATH." >&2
    exit 1
  fi
}

APK_SHA256="$(sha256_file "$APK_PATH")"
EXE_SHA256="$(sha256_file "$EXE_PATH")"

APK_KEY="releases/v${VERSION_NAME}/BlueGuardVPN.apk"
EXE_KEY="releases/v${VERSION_NAME}/BlueGuardVPN.exe"

APK_URL="${PUBLIC_URL}/${APK_KEY}"
EXE_URL="${PUBLIC_URL}/${EXE_KEY}"
MANIFEST_URL="${PUBLIC_URL}/version.json"

IPA_SHA256=""
IPA_KEY=""
IPA_URL=""
if [[ -n "$IPA_PATH" ]]; then
  IPA_SHA256="$(sha256_file "$IPA_PATH")"
  IPA_KEY="releases/v${VERSION_NAME}/BlueGuardVPN.ipa"
  IPA_URL="${PUBLIC_URL}/${IPA_KEY}"
fi

MANIFEST_PATH=""
cleanup() {
  if [[ -n "$MANIFEST_PATH" && -f "$MANIFEST_PATH" ]]; then
    rm -f "$MANIFEST_PATH"
  fi
}
trap cleanup EXIT

MANIFEST_PATH="$(mktemp "${TMPDIR:-/tmp}/blueguard-version.XXXXXX")"

if command -v jq >/dev/null 2>&1; then
  jq -n \
    --argjson version_code "$VERSION_CODE" \
    --arg version_name "$VERSION_NAME" \
    --arg changelog "$CHANGELOG" \
    --arg android_url "$APK_URL" \
    --arg android_sha256 "$APK_SHA256" \
    --arg windows_url "$EXE_URL" \
    --arg windows_sha256 "$EXE_SHA256" \
    --arg ios_url "$IPA_URL" \
    --arg ios_sha256 "$IPA_SHA256" \
    '{
      version_code: $version_code,
      version_name: $version_name,
      changelog: $changelog,
      android: {
        url: $android_url,
        sha256: $android_sha256
      },
      windows: {
        url: $windows_url,
        sha256: $windows_sha256
      },
      ios: (if $ios_url != "" then { url: $ios_url, sha256: $ios_sha256 } else null end)
    }' > "$MANIFEST_PATH"
elif command -v python3 >/dev/null 2>&1 && python3 -c "import json, sys" >/dev/null 2>&1; then
  python3 - "$VERSION_CODE" "$VERSION_NAME" "$CHANGELOG" "$APK_URL" "$APK_SHA256" "$EXE_URL" "$EXE_SHA256" "$IPA_URL" "$IPA_SHA256" "$MANIFEST_PATH" <<'PYEOF'
import json
import sys

(
    version_code,
    version_name,
    changelog,
    android_url,
    android_sha256,
    windows_url,
    windows_sha256,
    ios_url,
    ios_sha256,
    out_path,
) = sys.argv[1:11]

manifest = {
    "version_code": int(version_code),
    "version_name": version_name,
    "changelog": changelog,
    "android": {
        "url": android_url,
        "sha256": android_sha256,
    },
    "windows": {
        "url": windows_url,
        "sha256": windows_sha256,
    },
    "ios": {
        "url": ios_url,
        "sha256": ios_sha256,
    } if ios_url else None,
}

with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(manifest, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
PYEOF
else
  echo "Error: neither jq nor python3 found in PATH; cannot safely generate version.json." >&2
  exit 1
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[DRY RUN] No files uploaded to Cloudflare R2."
  echo "Bucket:        $BUCKET"
  echo "APK key:       $APK_KEY"
  echo "APK URL:       $APK_URL"
  echo "APK SHA-256:   $APK_SHA256"
  echo "EXE key:       $EXE_KEY"
  echo "EXE URL:       $EXE_URL"
  echo "EXE SHA-256:   $EXE_SHA256"
  if [[ -n "$IPA_PATH" ]]; then
    echo "IPA key:       $IPA_KEY"
    echo "IPA URL:       $IPA_URL"
    echo "IPA SHA-256:   $IPA_SHA256"
  else
    echo "IPA:           (omitted)"
  fi
  echo "Manifest URL:  $MANIFEST_URL"
  echo "Generated version.json:"
  cat "$MANIFEST_PATH"
  exit 0
fi

if ! command -v wrangler >/dev/null 2>&1; then
  echo "Error: wrangler CLI not found in PATH. Install it (e.g. 'npm install -g wrangler') and run 'wrangler login'." >&2
  exit 1
fi

echo "Uploading APK to ${BUCKET}/${APK_KEY}..."
wrangler r2 object put "${BUCKET}/${APK_KEY}" \
  --file="${APK_PATH}" \
  --cache-control="public, max-age=31536000, immutable" \
  --content-type="application/vnd.android.package-archive" \
  --content-disposition='attachment; filename="BlueGuardVPN.apk"' \
  --remote

echo "Uploading EXE to ${BUCKET}/${EXE_KEY}..."
wrangler r2 object put "${BUCKET}/${EXE_KEY}" \
  --file="${EXE_PATH}" \
  --cache-control="public, max-age=31536000, immutable" \
  --content-type="application/octet-stream" \
  --content-disposition='attachment; filename="BlueGuardVPN.exe"' \
  --remote

if [[ -n "$IPA_PATH" ]]; then
  echo "Uploading IPA to ${BUCKET}/${IPA_KEY}..."
  wrangler r2 object put "${BUCKET}/${IPA_KEY}" \
    --file="${IPA_PATH}" \
    --cache-control="public, max-age=31536000, immutable" \
    --content-type="application/octet-stream" \
    --content-disposition='attachment; filename="BlueGuardVPN.ipa"' \
    --remote
fi

echo "Uploading manifest to ${BUCKET}/version.json..."
wrangler r2 object put "${BUCKET}/version.json" \
  --file="${MANIFEST_PATH}" \
  --cache-control="no-cache, no-store, must-revalidate" \
  --content-type="application/json" \
  --remote

echo "Release published successfully."
echo "APK URL:       $APK_URL"
echo "APK SHA-256:   $APK_SHA256"
echo "EXE URL:       $EXE_URL"
echo "EXE SHA-256:   $EXE_SHA256"
if [[ -n "$IPA_PATH" ]]; then
  echo "IPA URL:       $IPA_URL"
  echo "IPA SHA-256:   $IPA_SHA256"
fi
echo "Manifest URL:  $MANIFEST_URL"

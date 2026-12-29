#!/usr/bin/env bash
set -euo pipefail

VERSION=""
NOTES_PATH=""
APK_PATH=""
EXE_PATH=""
IPA_PATH=""
RELEASE_URL=""
DRY_RUN=0

MAX_UPLOAD_BYTES=50331648
MAX_CAPTION_CHARS=950
MAX_MESSAGE_CHARS=4000
BUTTON_TEXT="Открыть GitHub Release"

usage() {
  cat <<'EOF'
Usage: publish_telegram.sh [options]

Options:
  --version <str>       Release tag/version, e.g. v1.3.7 [required]
  --notes <path>        Optional path to RELEASE_NOTES.md
  --apk <path>          Optional path to BlueGuardVPN.apk
  --exe <path>          Optional path to BlueGuardVPN.exe
  --ipa <path>          Optional path to BlueGuardVPN.ipa
  --release-url <url>   GitHub Release URL for inline button and direct links
  --dry-run             Print payload preview, caption length, and plan without network calls
  -h, --help            Show this help message and exit

Environment:
  TELEGRAM_BOT_TOKEN    Telegram Bot API token (never logged)
  TELEGRAM_CHAT_ID      Target chat ID or @channel handle
EOF
}

require_value() {
  local flag="$1"
  if [[ $# -lt 2 ]]; then
    echo "Error: missing value for $flag" >&2
    exit 1
  fi
}

log_warn() {
  local msg="$1"
  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    echo "::warning::${msg}"
  else
    echo "WARNING: ${msg}" >&2
  fi
}

redact_secret() {
  local text="$1"
  if [[ -n "${TELEGRAM_BOT_TOKEN:-}" ]]; then
    printf '%s' "${text//"${TELEGRAM_BOT_TOKEN}"/[REDACTED]}"
  else
    printf '%s' "$text"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      require_value "$@"
      VERSION="$2"
      shift 2
      ;;
    --notes)
      require_value "$@"
      NOTES_PATH="$2"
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
    --release-url)
      require_value "$@"
      RELEASE_URL="$2"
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

if [[ -z "$VERSION" ]]; then
  echo "Error: --version is required." >&2
  usage >&2
  exit 1
fi

if [[ -z "$RELEASE_URL" && -n "${GITHUB_REPOSITORY:-}" ]]; then
  RELEASE_URL="https://github.com/${GITHUB_REPOSITORY}/releases/tag/${VERSION}"
fi

if [[ -n "$NOTES_PATH" && ! -f "$NOTES_PATH" ]]; then
  echo "Error: release notes file not found: $NOTES_PATH" >&2
  exit 1
fi

if [[ -z "$NOTES_PATH" && -f "RELEASE_NOTES.md" ]]; then
  NOTES_PATH="RELEASE_NOTES.md"
fi

check_asset() {
  local label="$1"
  local path="$2"
  if [[ -z "$path" ]]; then
    return 0
  fi
  if [[ ! -f "$path" ]]; then
    echo "Error: ${label} file not found: ${path}" >&2
    exit 1
  fi
  local base
  base="$(basename "$path")"
  if [[ "$base" == SHA256SUMS* || "$base" == sha256sums* ]]; then
    echo "Error: refusing to upload checksum file to Telegram: ${base}" >&2
    exit 1
  fi
}

check_asset "APK" "$APK_PATH"
check_asset "EXE" "$EXE_PATH"
check_asset "IPA" "$IPA_PATH"

file_size_bytes() {
  local target="$1"
  if stat -c%s "$target" >/dev/null 2>&1; then
    stat -c%s "$target"
  else
    wc -c < "$target" | tr -d '[:space:]'
  fi
}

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

direct_base_url() {
  local url="${1%/}"
  if [[ "$url" =~ ^(https://github\.com/[^/]+/[^/]+/releases)/tag/(.+)$ ]]; then
    printf '%s/download/%s' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
  fi
}

has_python3() {
  command -v python3 >/dev/null 2>&1 && python3 -c "import json, sys" >/dev/null 2>&1
}

DIRECT_BASE="$(direct_base_url "$RELEASE_URL")"

APK_SIZE=0
APK_SHA=""
APK_NAME=""
APK_URL=""
if [[ -n "$APK_PATH" ]]; then
  APK_SIZE="$(file_size_bytes "$APK_PATH")"
  APK_SHA="$(sha256_file "$APK_PATH")"
  APK_NAME="$(basename "$APK_PATH")"
  if [[ -n "$DIRECT_BASE" ]]; then
    APK_URL="${DIRECT_BASE}/${APK_NAME}"
  fi
fi

EXE_SIZE=0
EXE_SHA=""
EXE_NAME=""
EXE_URL=""
if [[ -n "$EXE_PATH" ]]; then
  EXE_SIZE="$(file_size_bytes "$EXE_PATH")"
  EXE_SHA="$(sha256_file "$EXE_PATH")"
  EXE_NAME="$(basename "$EXE_PATH")"
  if [[ -n "$DIRECT_BASE" ]]; then
    EXE_URL="${DIRECT_BASE}/${EXE_NAME}"
  fi
fi

IPA_SIZE=0
IPA_SHA=""
IPA_NAME=""
IPA_URL=""
if [[ -n "$IPA_PATH" ]]; then
  IPA_SIZE="$(file_size_bytes "$IPA_PATH")"
  IPA_SHA="$(sha256_file "$IPA_PATH")"
  IPA_NAME="$(basename "$IPA_PATH")"
  if [[ -n "$DIRECT_BASE" ]]; then
    IPA_URL="${DIRECT_BASE}/${IPA_NAME}"
  fi
fi

extract_top_notes() {
  if [[ -z "$NOTES_PATH" ]]; then
    return 0
  fi
  awk 'BEGIN{first=1} /^---[[:space:]]*$/{exit} {print}' "$NOTES_PATH" | sed -e 's/\r$//'
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

build_reply_markup() {
  if [[ -z "$RELEASE_URL" ]]; then
    return 0
  fi
  if has_python3; then
    python3 - "$BUTTON_TEXT" "$RELEASE_URL" <<'PYEOF'
import json, sys
print(json.dumps({"inline_keyboard": [[{"text": sys.argv[1], "url": sys.argv[2]}]]}, ensure_ascii=False, separators=(",", ":")))
PYEOF
  else
    printf '{"inline_keyboard":[[{"text":"%s","url":"%s"}]]}' "$(json_escape "$BUTTON_TEXT")" "$(json_escape "$RELEASE_URL")"
  fi
}

build_bounded_text() {
  local max_len="$1"
  local notes_text="$2"
  if has_python3; then
    python3 - "$VERSION" "$RELEASE_URL" "$max_len" "$notes_text" \
      "$APK_NAME" "$APK_URL" "$APK_SHA" \
      "$EXE_NAME" "$EXE_URL" "$EXE_SHA" \
      "$IPA_NAME" "$IPA_URL" "$IPA_SHA" <<'PYEOF'
import sys

version, rel_url, max_len_s, notes = sys.argv[1:5]
max_len = int(max_len_s)
raw_assets = [
    ("APK", sys.argv[5], sys.argv[6], sys.argv[7]),
    ("EXE", sys.argv[8], sys.argv[9], sys.argv[10]),
    ("IPA", sys.argv[11], sys.argv[12], sys.argv[13]),
]
assets = [a for a in raw_assets if a[1]]

def limit_text(text, limit):
    if limit <= 0 or not text:
        return ""
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    slice_len = limit - 3
    cut = text[:slice_len]
    brk = max(cut.rfind("\n"), cut.rfind(" "))
    if brk > int(slice_len * 0.5):
        cut = cut[:brk].rstrip()
    else:
        cut = cut.rstrip()
    return cut + "..."

def build_footer(short_hash=False):
    lines = []
    if assets:
        links = [f"{label}: {url}" for label, _name, url, _sha in assets if url]
        if links:
            lines.extend(links)
        elif rel_url:
            lines.append(f"Релиз: {rel_url}")
        lines.append("SHA-256:")
        for label, _name, _url, sha in assets:
            lines.append(f"{label}: {sha[:16] if short_hash else sha}")
    elif rel_url:
        lines.append(f"Релиз: {rel_url}")
    return "\n".join(lines)

header = f"BlueGuardVPN {version}"
notes = notes.strip()
footer = build_footer(short_hash=False)
overhead = len(header) + (2 + len(footer) if footer else 0)
notes_budget = max_len - overhead - 2
if notes_budget < 40 and assets:
    footer_short = build_footer(short_hash=True)
    overhead_short = len(header) + (2 + len(footer_short) if footer_short else 0)
    budget_short = max_len - overhead_short - 2
    if budget_short > notes_budget:
        footer = footer_short
        notes_budget = budget_short

parts = [header]
if notes and notes_budget > 20:
    parts.append(limit_text(notes, notes_budget))
if footer:
    parts.append(footer)

out = "\n\n".join(parts)
if len(out) > max_len:
    out = limit_text(out, max_len)
sys.stdout.write(out)
PYEOF
  else
    local header="BlueGuardVPN ${VERSION}"
    local footer=""
    [[ -n "$APK_URL" ]] && footer+="APK: ${APK_URL}"$'\n'
    [[ -n "$EXE_URL" ]] && footer+="EXE: ${EXE_URL}"$'\n'
    [[ -n "$IPA_URL" ]] && footer+="IPA: ${IPA_URL}"$'\n'
    if [[ -z "$footer" && -n "$RELEASE_URL" ]]; then
      footer+="Релиз: ${RELEASE_URL}"$'\n'
    fi
    if [[ -n "$APK_SHA" || -n "$EXE_SHA" || -n "$IPA_SHA" ]]; then
      footer+="SHA-256:"$'\n'
      [[ -n "$APK_SHA" ]] && footer+="APK: ${APK_SHA}"$'\n'
      [[ -n "$EXE_SHA" ]] && footer+="EXE: ${EXE_SHA}"$'\n'
      [[ -n "$IPA_SHA" ]] && footer+="IPA: ${IPA_SHA}"$'\n'
    fi
    footer="${footer%$'\n'}"
    local combined="${header}"
    if [[ -n "$notes_text" ]]; then
      local overhead=$(( ${#header} + 2 + (${#footer} > 0 ? ${#footer} + 2 : 0) ))
      local budget=$(( max_len - overhead ))
      if [[ "$budget" -gt 20 ]]; then
        local trimmed_notes="${notes_text:0:$budget}"
        if [[ "${#notes_text}" -gt "$budget" && "$budget" -gt 3 ]]; then
          trimmed_notes="${notes_text:0:$((budget - 3))}..."
        fi
        combined+=$'\n\n'"${trimmed_notes}"
      fi
    fi
    if [[ -n "$footer" ]]; then
      combined+=$'\n\n'"${footer}"
    fi
    printf '%s' "${combined:0:$max_len}"
  fi
}

build_secondary_caption() {
  local name="$1"
  local size_bytes="$2"
  local sha="$3"
  local url="$4"
  local size_mb
  size_mb="$(awk -v b="$size_bytes" 'BEGIN{printf "%.2f", b/1048576}')"
  local text="BlueGuardVPN ${VERSION} - ${name} (${size_mb} MB)"$'\n'"SHA-256: ${sha}"
  if [[ -n "$url" ]]; then
    text+=$'\n'"${url}"
  fi
  printf '%s' "${text:0:$MAX_CAPTION_CHARS}"
}

parse_telegram_response() {
  local raw="$1"
  local safe_raw
  safe_raw="$(redact_secret "$raw")"
  local http_code
  http_code="$(printf '%s\n' "$safe_raw" | tail -n 1 | tr -d '\r[:space:]')"
  local body
  body="$(printf '%s\n' "$safe_raw" | sed '$d')"
  if [[ "$http_code" != "200" ]]; then
    echo "HTTP ${http_code}: ${body}" >&2
    return 1
  fi
  if has_python3; then
    python3 -c '
import json, sys
try:
    data = json.loads(sys.stdin.read())
except Exception as exc:
    print(f"invalid JSON: {exc}", file=sys.stderr)
    sys.exit(1)
if not data.get("ok"):
    print(f"Telegram ok=false: {data}", file=sys.stderr)
    sys.exit(1)
msg_id = (data.get("result") or {}).get("message_id")
print(f"message_id={msg_id}")
' <<< "$body"
  else
    if printf '%s' "$body" | grep -q '"ok"[[:space:]]*:[[:space:]]*true'; then
      local msg_id
      msg_id="$(printf '%s' "$body" | sed -nE 's/.*"message_id"[[:space:]]*:[[:space:]]*([0-9]+).*/\1/p' | head -n 1)"
      echo "message_id=${msg_id:-unknown}"
    else
      echo "Telegram ok=false: ${body}" >&2
      return 1
    fi
  fi
}

send_message() {
  local text="$1"
  local api_url="https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage"
  local args=(
    -sS
    --connect-timeout 20
    --max-time 60
    -w $'\n%{http_code}'
    -X POST
    --form-string "chat_id=${TELEGRAM_CHAT_ID}"
    --form-string "text=${text}"
    --form-string "disable_web_page_preview=true"
  )
  if [[ -n "$REPLY_MARKUP" ]]; then
    args+=(--form-string "reply_markup=${REPLY_MARKUP}")
  fi
  local resp
  if ! resp="$(curl "${args[@]}" "$api_url" 2>&1)"; then
    echo "$(redact_secret "$resp")" >&2
    return 1
  fi
  parse_telegram_response "$resp"
}

send_document() {
  local file_path="$1"
  local caption="$2"
  chmod a+r "$file_path" >/dev/null 2>&1 || true
  local api_url="https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendDocument"
  local args=(
    -sS
    --connect-timeout 20
    --max-time 120
    -w $'\n%{http_code}'
    -X POST
    --form-string "chat_id=${TELEGRAM_CHAT_ID}"
    -F "document=@${file_path}"
    --form-string "caption=${caption}"
  )
  if [[ -n "$REPLY_MARKUP" ]]; then
    args+=(--form-string "reply_markup=${REPLY_MARKUP}")
  fi
  local resp
  if ! resp="$(curl "${args[@]}" "$api_url" 2>&1)"; then
    echo "$(redact_secret "$resp")" >&2
    return 1
  fi
  parse_telegram_response "$resp"
}

NOTES_TEXT="$(extract_top_notes)"
REPLY_MARKUP="$(build_reply_markup)"
APK_CAPTION="$(build_bounded_text "$MAX_CAPTION_CHARS" "$NOTES_TEXT")"
FALLBACK_MESSAGE="$(build_bounded_text "$MAX_MESSAGE_CHARS" "$NOTES_TEXT")"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[DRY RUN] No requests sent to Telegram API."
  echo "Version:          ${VERSION}"
  echo "Release URL:      ${RELEASE_URL}"
  echo "Direct Base URL:  ${DIRECT_BASE}"
  echo "Chat ID set:      $( [[ -n "${TELEGRAM_CHAT_ID:-}" ]] && echo true || echo false )"
  echo "Bot token set:    $( [[ -n "${TELEGRAM_BOT_TOKEN:-}" ]] && echo true || echo false )"
  echo "Checksum file:    NEVER uploaded (hashes embedded in text/caption only)"
  echo "reply_markup:     ${REPLY_MARKUP}"
  echo "APK caption len:  ${#APK_CAPTION} / ${MAX_CAPTION_CHARS}"
  echo "--- APK CAPTION / PRIMARY PREVIEW ---"
  printf '%s\n' "$APK_CAPTION"
  echo "--- PLAN ---"
  if [[ -n "$APK_PATH" ]]; then
    if [[ "$APK_SIZE" -le "$MAX_UPLOAD_BYTES" ]]; then
      echo "1. sendDocument APK: ${APK_NAME} (${APK_SIZE} bytes, sha256=${APK_SHA})"
    else
      echo "1. sendMessage fallback (APK exceeds ${MAX_UPLOAD_BYTES} bytes): ${APK_SIZE} bytes"
    fi
  else
    echo "1. sendMessage (no APK provided)"
  fi
  step=2
  if [[ -n "$EXE_PATH" ]]; then
    EXE_CAPTION="$(build_secondary_caption "$EXE_NAME" "$EXE_SIZE" "$EXE_SHA" "$EXE_URL")"
    if [[ "$EXE_SIZE" -le "$MAX_UPLOAD_BYTES" ]]; then
      echo "${step}. sendDocument EXE: ${EXE_NAME} (${EXE_SIZE} bytes, caption_len=${#EXE_CAPTION}/${MAX_CAPTION_CHARS})"
    else
      echo "${step}. SKIP EXE: ${EXE_NAME} exceeds ${MAX_UPLOAD_BYTES} bytes (${EXE_SIZE} bytes)"
    fi
    step=$((step + 1))
  fi
  if [[ -n "$IPA_PATH" ]]; then
    IPA_CAPTION="$(build_secondary_caption "$IPA_NAME" "$IPA_SIZE" "$IPA_SHA" "$IPA_URL")"
    if [[ "$IPA_SIZE" -le "$MAX_UPLOAD_BYTES" ]]; then
      echo "${step}. sendDocument IPA: ${IPA_NAME} (${IPA_SIZE} bytes, caption_len=${#IPA_CAPTION}/${MAX_CAPTION_CHARS})"
    else
      echo "${step}. SKIP IPA: ${IPA_NAME} exceeds ${MAX_UPLOAD_BYTES} bytes (${IPA_SIZE} bytes)"
    fi
  fi
  exit 0
fi

if [[ -z "${TELEGRAM_BOT_TOKEN:-}" || -z "${TELEGRAM_CHAT_ID:-}" ]]; then
  log_warn "TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is not set — skipping Telegram delivery."
  exit 0
fi

PRIMARY_SENT=0
if [[ -n "$APK_PATH" ]]; then
  if [[ "$APK_SIZE" -le "$MAX_UPLOAD_BYTES" ]]; then
    echo "Sending ${APK_NAME} (${APK_SIZE} bytes) via sendDocument..."
    if OUT="$(send_document "$APK_PATH" "$APK_CAPTION")"; then
      echo "OK sendDocument ${APK_NAME} ${OUT}"
      PRIMARY_SENT=1
    else
      log_warn "APK sendDocument failed; falling back to sendMessage."
    fi
  else
    log_warn "${APK_NAME} (${APK_SIZE} bytes) exceeds ${MAX_UPLOAD_BYTES} byte limit; falling back to sendMessage."
  fi
fi

if [[ "$PRIMARY_SENT" -eq 0 ]]; then
  echo "Sending release announcement via sendMessage..."
  OUT="$(send_message "$FALLBACK_MESSAGE")"
  echo "OK sendMessage ${OUT}"
fi

if [[ -n "$EXE_PATH" ]]; then
  if [[ "$EXE_SIZE" -le "$MAX_UPLOAD_BYTES" ]]; then
    EXE_CAPTION="$(build_secondary_caption "$EXE_NAME" "$EXE_SIZE" "$EXE_SHA" "$EXE_URL")"
    echo "Sending ${EXE_NAME} (${EXE_SIZE} bytes) via sendDocument..."
    if OUT="$(send_document "$EXE_PATH" "$EXE_CAPTION")"; then
      echo "OK sendDocument ${EXE_NAME} ${OUT}"
    else
      log_warn "Failed to upload ${EXE_NAME}; continuing."
    fi
  else
    log_warn "Skipping ${EXE_NAME} (${EXE_SIZE} bytes > ${MAX_UPLOAD_BYTES} byte limit)."
  fi
fi

if [[ -n "$IPA_PATH" ]]; then
  if [[ "$IPA_SIZE" -le "$MAX_UPLOAD_BYTES" ]]; then
    IPA_CAPTION="$(build_secondary_caption "$IPA_NAME" "$IPA_SIZE" "$IPA_SHA" "$IPA_URL")"
    echo "Sending ${IPA_NAME} (${IPA_SIZE} bytes) via sendDocument..."
    if OUT="$(send_document "$IPA_PATH" "$IPA_CAPTION")"; then
      echo "OK sendDocument ${IPA_NAME} ${OUT}"
    else
      log_warn "Failed to upload ${IPA_NAME}; continuing."
    fi
  else
    log_warn "Skipping ${IPA_NAME} (${IPA_SIZE} bytes > ${MAX_UPLOAD_BYTES} byte limit)."
  fi
fi

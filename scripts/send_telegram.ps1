<#
.SYNOPSIS
    Отправка локально собранного APK / EXE / IPA BlueGuardVPN в Telegram-бот или канал.
.DESCRIPTION
    Использует встроенный в Windows 10/11 curl.exe (без сторонних зависимостей).
    Токен и ID чата берутся из переменных окружения TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID
    либо передаются параметрами. Никогда не коммитьте токен в Git.
.EXAMPLE
    $env:TELEGRAM_BOT_TOKEN = "123456:ABC..."
    $env:TELEGRAM_CHAT_ID   = "-1001234567890"
    .\scripts\send_telegram.ps1 -File "android\app\build\outputs\apk\release\BlueGuardVPN.apk" -Caption "BlueGuardVPN test"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$File,

    [string]$Caption = "BlueGuardVPN — свежая локальная сборка",

    [string]$NotesFile = "RELEASE_NOTES.md",

    [string]$BotToken = $env:TELEGRAM_BOT_TOKEN,

    [string]$ChatId = $env:TELEGRAM_CHAT_ID
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($BotToken)) {
    throw "Не задан TELEGRAM_BOT_TOKEN. Передайте -BotToken или задайте `$env:TELEGRAM_BOT_TOKEN."
}
if ([string]::IsNullOrWhiteSpace($ChatId)) {
    throw "Не задан TELEGRAM_CHAT_ID. Передайте -ChatId или задайте `$env:TELEGRAM_CHAT_ID."
}
if (-not (Test-Path -LiteralPath $File)) {
    throw "Файл не найден: $File"
}

$resolved = (Resolve-Path -LiteralPath $File).Path
$sizeBytes = (Get-Item -LiteralPath $resolved).Length
$maxBytes = 50MB
if ($sizeBytes -gt $maxBytes) {
    throw "Файл больше лимита Telegram Bot API (50 МБ): $([math]::Round($sizeBytes / 1MB, 2)) МБ."
}

$curl = Get-Command curl.exe -ErrorAction SilentlyContinue
if (-not $curl) {
    throw "Не найден curl.exe (обычно встроен в Windows 10/11)."
}

$apiUrl = "https://api.telegram.org/bot$BotToken/sendDocument"
Write-Host "Отправляю $(Split-Path $resolved -Leaf) ($([math]::Round($sizeBytes / 1MB, 2)) МБ) в chat_id=$ChatId..."

if (-not [string]::IsNullOrWhiteSpace($NotesFile) -and (Test-Path -LiteralPath $NotesFile)) {
    $notesText = Get-Content -LiteralPath $NotesFile -Raw -Encoding UTF8
    if (-not [string]::IsNullOrWhiteSpace($notesText)) {
        $msgUrl = "https://api.telegram.org/bot$BotToken/sendMessage"
        $null = & $curl.Source -sS -X POST $msgUrl `
            --data-urlencode "chat_id=$ChatId" `
            --data-urlencode "text=$Caption`n`n$notesText" `
            --data-urlencode "disable_web_page_preview=true"
    }
}

$response = & $curl.Source -sS -w "`n%{http_code}" -X POST $apiUrl `
    -F "chat_id=$ChatId" `
    -F "document=@$resolved" `
    -F "caption=$Caption"

$lines = $response -split "`n"
$httpCode = $lines[-1].Trim()
$body = ($lines[0..($lines.Length - 2)] -join "`n")

if ($httpCode -ne "200") {
    throw "Telegram API вернул HTTP $httpCode : $body"
}

$parsed = $body | ConvertFrom-Json
if (-not $parsed.ok) {
    throw "Telegram API ошибка: $body"
}

Write-Host "OK: файл отправлен (message_id=$($parsed.result.message_id))."

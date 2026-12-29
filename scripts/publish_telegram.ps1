<#
.SYNOPSIS
    Publish BlueGuardVPN release builds and notes to Telegram with inline button and SHA-256 in text.
.DESCRIPTION
    Windows PowerShell 5.1+ compatible publisher using built-in curl.exe.
    Never uploads SHA256SUMS.txt as a file; checksums are included in caption/text only.
    Always uses --form-string for chat_id, caption, text, and reply_markup so @channel handles work.
    Never prints, logs, or echoes the Telegram bot token.
.EXAMPLE
    .\scripts\publish_telegram.ps1 `
        -Version "v1.3.7" `
        -ReleaseNotesPath "RELEASE_NOTES.md" `
        -ApkPath "dist\BlueGuardVPN.apk" `
        -ExePath "dist\BlueGuardVPN.exe" `
        -ReleaseUrl "https://github.com/org/blueguard-vpn/releases/tag/v1.3.7" `
        -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [string]$ReleaseNotesPath = "",

    [string]$ApkPath = "",

    [string]$ExePath = "",

    [string]$IpaPath = "",

    [string]$ReleaseUrl = "",

    [string]$BotToken = $env:TELEGRAM_BOT_TOKEN,

    [string]$ChatId = $env:TELEGRAM_CHAT_ID,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$MAX_UPLOAD_BYTES = 50331648L
$MAX_CAPTION_CHARS = 950
$MAX_MESSAGE_CHARS = 4000
$BUTTON_TEXT = [System.Text.RegularExpressions.Regex]::Unescape('\u041e\u0442\u043a\u0440\u044b\u0442\u044c GitHub Release')
$RELEASES_FALLBACK_LABEL = [System.Text.RegularExpressions.Regex]::Unescape('\u0420\u0435\u043b\u0438\u0437:')

function Protect-Secret {
    param(
        [string]$Text,
        [string]$Secret
    )
    if ([string]::IsNullOrEmpty($Text)) {
        return ""
    }
    if (-not [string]::IsNullOrEmpty($Secret)) {
        return $Text.Replace($Secret, "[REDACTED]")
    }
    return $Text
}

function Format-CurlFormString {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Value
    )
    $nativeModeVar = Get-Variable -Name PSNativeCommandArgumentPassing -ErrorAction SilentlyContinue
    if ($nativeModeVar -and $nativeModeVar.Value -eq "Standard") {
        return "$Name=$Value"
    }
    # In Windows PowerShell 5.1 legacy argument passing, escape quotes per CommandLineToArgvW rules.
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return "$Name=$escaped"
}

function Get-AssetInfo {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$Path,
        [AllowEmptyString()][string]$DirectBaseUrl = ""
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Asset file not found: $Path"
    }
    $resolved = (Resolve-Path -LiteralPath $Path).Path
    $leaf = Split-Path -Path $resolved -Leaf
    if ($leaf -match '(?i)^SHA256SUMS') {
        throw "Refusing to upload checksum file to Telegram: $leaf"
    }
    $item = Get-Item -LiteralPath $resolved
    $sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $resolved).Hash.ToLowerInvariant()
    $shortSha = $sha256.Substring(0, 16)
    $downloadUrl = ""
    if (-not [string]::IsNullOrWhiteSpace($DirectBaseUrl)) {
        $downloadUrl = "$DirectBaseUrl/$leaf"
    }
    return [pscustomobject]@{
        Label       = $Label
        FileName    = $leaf
        Path        = $resolved
        SizeBytes   = [int64]$item.Length
        SizeMb      = [math]::Round($item.Length / 1MB, 2)
        Sha256      = $sha256
        ShortSha    = $shortSha
        DownloadUrl = $downloadUrl
    }
}

function Get-DirectDownloadBaseUrl {
    param([string]$RelUrl)
    if ([string]::IsNullOrWhiteSpace($RelUrl)) {
        return ""
    }
    $trimmed = $RelUrl.Trim().TrimEnd('/')
    if ($trimmed -match '^(https://github\.com/[^/]+/[^/]+/releases)/tag/(.+)$') {
        return "$($Matches[1])/download/$($Matches[2])"
    }
    return ""
}

function Get-ReleaseNotesSection {
    param([string]$Path)
    $target = $Path
    if ([string]::IsNullOrWhiteSpace($target)) {
        if (Test-Path -LiteralPath "RELEASE_NOTES.md" -PathType Leaf) {
            $target = "RELEASE_NOTES.md"
        } else {
            return ""
        }
    } else {
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
            throw "Release notes file not found: $target"
        }
    }
    $raw = Get-Content -LiteralPath $target -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return ""
    }
    $normalized = $raw -replace "`r`n", "`n"
    $parts = $normalized -split "(?m)^---\s*$"
    return $parts[0].Trim()
}

function Limit-Text {
    param(
        [string]$Text,
        [int]$MaxLen
    )
    if ($MaxLen -le 0 -or [string]::IsNullOrEmpty($Text)) {
        return ""
    }
    if ($Text.Length -le $MaxLen) {
        return $Text
    }
    if ($MaxLen -le 3) {
        return $Text.Substring(0, $MaxLen)
    }
    $sliceLen = $MaxLen - 3
    $cut = $Text.Substring(0, $sliceLen)
    $lastNl = $cut.LastIndexOf("`n")
    $lastSpace = $cut.LastIndexOf(" ")
    $breakAt = [math]::Max($lastNl, $lastSpace)
    if ($breakAt -gt [int]($sliceLen * 0.5)) {
        $cut = $cut.Substring(0, $breakAt).TrimEnd()
    } else {
        $cut = $cut.TrimEnd()
    }
    return ($cut + "...")
}

function Build-ReplyMarkupJson {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) {
        return ""
    }
    $button = [ordered]@{
        text = $BUTTON_TEXT
        url  = $Url.Trim()
    }
    $row = @($button)
    $payload = [ordered]@{
        inline_keyboard = @(,$row)
    }
    return ($payload | ConvertTo-Json -Compress -Depth 5)
}

function Build-FooterBlock {
    param(
        [object[]]$Assets,
        [string]$RelUrl,
        [switch]$ShortHash
    )
    $lines = New-Object System.Collections.Generic.List[string]
    if ($Assets.Count -gt 0) {
        $linkLines = New-Object System.Collections.Generic.List[string]
        foreach ($asset in $Assets) {
            if (-not [string]::IsNullOrWhiteSpace($asset.DownloadUrl)) {
                $linkLines.Add("$($asset.Label): $($asset.DownloadUrl)")
            }
        }
        if ($linkLines.Count -gt 0) {
            foreach ($line in $linkLines) {
                $lines.Add($line)
            }
        } elseif (-not [string]::IsNullOrWhiteSpace($RelUrl)) {
            $lines.Add("$RELEASES_FALLBACK_LABEL $RelUrl")
        }

        $lines.Add("SHA-256:")
        foreach ($asset in $Assets) {
            $hashValue = $asset.Sha256
            if ($ShortHash) {
                $hashValue = $asset.ShortSha
            }
            $lines.Add("$($asset.Label): $hashValue")
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($RelUrl)) {
        $lines.Add("$RELEASES_FALLBACK_LABEL $RelUrl")
    }
    return ($lines -join "`n")
}

function Build-BoundedText {
    param(
        [string]$Header,
        [string]$Notes,
        [object[]]$Assets,
        [string]$RelUrl,
        [int]$MaxLen
    )
    $footer = Build-FooterBlock -Assets $Assets -RelUrl $RelUrl
    $overhead = $Header.Length
    if (-not [string]::IsNullOrEmpty($footer)) {
        $overhead += 2 + $footer.Length
    }
    $notesBudget = $MaxLen - $overhead - 2
    if ($notesBudget -lt 40 -and $Assets.Count -gt 0) {
        $footerShort = Build-FooterBlock -Assets $Assets -RelUrl $RelUrl -ShortHash
        $overheadShort = $Header.Length + 2 + $footerShort.Length
        $budgetShort = $MaxLen - $overheadShort - 2
        if ($budgetShort -gt $notesBudget) {
            $footer = $footerShort
            $notesBudget = $budgetShort
        }
    }

    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add($Header)
    if (-not [string]::IsNullOrWhiteSpace($Notes) -and $notesBudget -gt 20) {
        $parts.Add((Limit-Text -Text $Notes -MaxLen $notesBudget))
    }
    if (-not [string]::IsNullOrEmpty($footer)) {
        $parts.Add($footer)
    }
    $combined = ($parts -join "`n`n")
    if ($combined.Length -gt $MaxLen) {
        $combined = Limit-Text -Text $combined -MaxLen $MaxLen
    }
    return $combined
}

function Build-SecondaryCaption {
    param(
        [string]$Ver,
        [object]$Asset
    )
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("BlueGuardVPN $Ver - $($Asset.FileName) ($($Asset.SizeMb) MB)")
    $lines.Add("SHA-256: $($Asset.Sha256)")
    if (-not [string]::IsNullOrWhiteSpace($Asset.DownloadUrl)) {
        $lines.Add($Asset.DownloadUrl)
    }
    return (Limit-Text -Text ($lines -join "`n") -MaxLen $MAX_CAPTION_CHARS)
}

function Invoke-TelegramSendMessage {
    param(
        [string]$CurlExe,
        [string]$Token,
        [string]$TargetChatId,
        [string]$Text,
        [string]$ReplyMarkupJson
    )
    $url = "https://api.telegram.org/bot$Token/sendMessage"
    $argsList = @(
        "-sS",
        "--connect-timeout", "20",
        "--max-time", "60",
        "-w", "`n%{http_code}",
        "-X", "POST",
        "--form-string", (Format-CurlFormString -Name "chat_id" -Value $TargetChatId),
        "--form-string", (Format-CurlFormString -Name "text" -Value $Text),
        "--form-string", "disable_web_page_preview=true"
    )
    if (-not [string]::IsNullOrWhiteSpace($ReplyMarkupJson)) {
        $argsList += "--form-string"
        $argsList += (Format-CurlFormString -Name "reply_markup" -Value $ReplyMarkupJson)
    }
    $argsList += $url

    $raw = (& $CurlExe @argsList 2>&1) | Out-String
    if ($LASTEXITCODE -ne 0) {
        $safeErr = Protect-Secret -Text $raw.Trim() -Secret $Token
        return [pscustomobject]@{ Ok = $false; MessageId = $null; Error = "curl exit ${LASTEXITCODE}: $safeErr" }
    }
    return (Parse-TelegramResponse -Raw $raw -Token $Token)
}

function Invoke-TelegramSendDocument {
    param(
        [string]$CurlExe,
        [string]$Token,
        [string]$TargetChatId,
        [string]$FilePath,
        [string]$Caption,
        [string]$ReplyMarkupJson
    )
    $url = "https://api.telegram.org/bot$Token/sendDocument"
    $argsList = @(
        "-sS",
        "--connect-timeout", "20",
        "--max-time", "120",
        "-w", "`n%{http_code}",
        "-X", "POST",
        "--form-string", (Format-CurlFormString -Name "chat_id" -Value $TargetChatId),
        "-F", "document=@$FilePath",
        "--form-string", (Format-CurlFormString -Name "caption" -Value $Caption)
    )
    if (-not [string]::IsNullOrWhiteSpace($ReplyMarkupJson)) {
        $argsList += "--form-string"
        $argsList += (Format-CurlFormString -Name "reply_markup" -Value $ReplyMarkupJson)
    }
    $argsList += $url

    $raw = (& $CurlExe @argsList 2>&1) | Out-String
    if ($LASTEXITCODE -ne 0) {
        $safeErr = Protect-Secret -Text $raw.Trim() -Secret $Token
        return [pscustomobject]@{ Ok = $false; MessageId = $null; Error = "curl exit ${LASTEXITCODE}: $safeErr" }
    }
    return (Parse-TelegramResponse -Raw $raw -Token $Token)
}

function Parse-TelegramResponse {
    param(
        [string]$Raw,
        [string]$Token
    )
    $clean = Protect-Secret -Text $Raw -Secret $Token
    $lines = $clean.TrimEnd() -split "`r?`n"
    if ($lines.Count -lt 2) {
        return [pscustomobject]@{ Ok = $false; MessageId = $null; Error = "unexpected Telegram response: $clean" }
    }
    $httpCode = $lines[-1].Trim()
    $body = ($lines[0..($lines.Count - 2)] -join "`n").Trim()
    if ($httpCode -ne "200") {
        return [pscustomobject]@{ Ok = $false; MessageId = $null; Error = "HTTP $httpCode : $body" }
    }
    try {
        $parsed = $body | ConvertFrom-Json
    } catch {
        return [pscustomobject]@{ Ok = $false; MessageId = $null; Error = "invalid JSON response: $body" }
    }
    if (-not $parsed.ok) {
        return [pscustomobject]@{ Ok = $false; MessageId = $null; Error = "Telegram ok=false: $body" }
    }
    $msgId = $null
    if ($parsed.result -and ($parsed.result.PSObject.Properties.Name -contains "message_id")) {
        $msgId = $parsed.result.message_id
    }
    return [pscustomobject]@{ Ok = $true; MessageId = $msgId; Error = "" }
}

$Version = $Version.Trim()
if ([string]::IsNullOrWhiteSpace($Version)) {
    throw "Version must not be empty."
}

$directBaseUrl = Get-DirectDownloadBaseUrl -RelUrl $ReleaseUrl
$assets = New-Object System.Collections.Generic.List[object]
$apkAsset = $null
$secondaryAssets = New-Object System.Collections.Generic.List[object]

if (-not [string]::IsNullOrWhiteSpace($ApkPath)) {
    $apkAsset = Get-AssetInfo -Label "APK" -Path $ApkPath -DirectBaseUrl $directBaseUrl
    $assets.Add($apkAsset)
}
if (-not [string]::IsNullOrWhiteSpace($ExePath)) {
    $exeAsset = Get-AssetInfo -Label "EXE" -Path $ExePath -DirectBaseUrl $directBaseUrl
    $assets.Add($exeAsset)
    $secondaryAssets.Add($exeAsset)
}
if (-not [string]::IsNullOrWhiteSpace($IpaPath)) {
    $ipaAsset = Get-AssetInfo -Label "IPA" -Path $IpaPath -DirectBaseUrl $directBaseUrl
    $assets.Add($ipaAsset)
    $secondaryAssets.Add($ipaAsset)
}

$notesText = Get-ReleaseNotesSection -Path $ReleaseNotesPath
$header = "BlueGuardVPN $Version"
$apkCaption = Build-BoundedText -Header $header -Notes $notesText -Assets $assets.ToArray() -RelUrl $ReleaseUrl -MaxLen $MAX_CAPTION_CHARS
$fallbackMessage = Build-BoundedText -Header $header -Notes $notesText -Assets $assets.ToArray() -RelUrl $ReleaseUrl -MaxLen $MAX_MESSAGE_CHARS
$replyMarkupJson = Build-ReplyMarkupJson -Url $ReleaseUrl

if ($DryRun) {
    Write-Host "[DRY RUN] No requests sent to Telegram API."
    Write-Host "Version:          $Version"
    Write-Host "Release URL:      $ReleaseUrl"
    Write-Host "Direct Base URL:  $directBaseUrl"
    Write-Host "Chat ID set:      $(-not [string]::IsNullOrWhiteSpace($ChatId))"
    Write-Host "Bot token set:    $(-not [string]::IsNullOrWhiteSpace($BotToken))"
    Write-Host "Checksum file:    NEVER uploaded (hashes embedded in text/caption only)"
    Write-Host "reply_markup:     $replyMarkupJson"
    Write-Host "APK caption len:  $($apkCaption.Length) / $MAX_CAPTION_CHARS"
    Write-Host "--- APK CAPTION / PRIMARY PREVIEW ---"
    Write-Host $apkCaption
    Write-Host "--- PLAN ---"
    if ($null -ne $apkAsset) {
        if ($apkAsset.SizeBytes -le $MAX_UPLOAD_BYTES) {
            Write-Host "1. sendDocument BlueGuardVPN APK: $($apkAsset.FileName) ($($apkAsset.SizeMb) MB, sha256=$($apkAsset.Sha256))"
        } else {
            Write-Host "1. sendMessage fallback (APK exceeds $MAX_UPLOAD_BYTES bytes): $($apkAsset.SizeBytes) bytes"
        }
    } else {
        Write-Host "1. sendMessage (no APK provided)"
    }
    $step = 2
    foreach ($sec in $secondaryAssets) {
        $secCaption = Build-SecondaryCaption -Ver $Version -Asset $sec
        if ($sec.SizeBytes -le $MAX_UPLOAD_BYTES) {
            Write-Host "$step. sendDocument $($sec.Label): $($sec.FileName) ($($sec.SizeMb) MB, caption_len=$($secCaption.Length)/$MAX_CAPTION_CHARS)"
        } else {
            Write-Host "$step. SKIP $($sec.Label): $($sec.FileName) exceeds $MAX_UPLOAD_BYTES bytes ($($sec.SizeBytes) bytes)"
        }
        $step++
    }
    exit 0
}

if ([string]::IsNullOrWhiteSpace($BotToken) -or [string]::IsNullOrWhiteSpace($ChatId)) {
    Write-Warning "TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is not set - skipping Telegram delivery."
    exit 0
}

$curl = Get-Command curl.exe -ErrorAction SilentlyContinue
if (-not $curl) {
    throw "curl.exe not found in PATH."
}

$primarySent = $false
if ($null -ne $apkAsset) {
    if ($apkAsset.SizeBytes -le $MAX_UPLOAD_BYTES) {
        Write-Host "Sending $($apkAsset.FileName) ($($apkAsset.SizeMb) MB) via sendDocument..."
        $apkRes = Invoke-TelegramSendDocument -CurlExe $curl.Source -Token $BotToken -TargetChatId $ChatId -FilePath $apkAsset.Path -Caption $apkCaption -ReplyMarkupJson $replyMarkupJson
        if ($apkRes.Ok) {
            Write-Host "OK sendDocument $($apkAsset.FileName) message_id=$($apkRes.MessageId)"
            $primarySent = $true
        } else {
            Write-Warning "APK sendDocument failed ($($apkRes.Error)); falling back to sendMessage."
        }
    } else {
        Write-Warning "$($apkAsset.FileName) exceeds Telegram Bot API upload limit ($($apkAsset.SizeBytes) > $MAX_UPLOAD_BYTES bytes); falling back to sendMessage."
    }
}

if (-not $primarySent) {
    Write-Host "Sending release announcement via sendMessage..."
    $msgRes = Invoke-TelegramSendMessage -CurlExe $curl.Source -Token $BotToken -TargetChatId $ChatId -Text $fallbackMessage -ReplyMarkupJson $replyMarkupJson
    if (-not $msgRes.Ok) {
        throw "Telegram sendMessage failed: $($msgRes.Error)"
    }
    Write-Host "OK sendMessage message_id=$($msgRes.MessageId)"
}

foreach ($sec in $secondaryAssets) {
    if ($sec.SizeBytes -gt $MAX_UPLOAD_BYTES) {
        Write-Warning "Skipping $($sec.FileName) ($($sec.SizeBytes) bytes > $MAX_UPLOAD_BYTES bytes limit)."
        continue
    }
    $secCaption = Build-SecondaryCaption -Ver $Version -Asset $sec
    Write-Host "Sending $($sec.FileName) ($($sec.SizeMb) MB) via sendDocument..."
    $secRes = Invoke-TelegramSendDocument -CurlExe $curl.Source -Token $BotToken -TargetChatId $ChatId -FilePath $sec.Path -Caption $secCaption -ReplyMarkupJson $replyMarkupJson
    if ($secRes.Ok) {
        Write-Host "OK sendDocument $($sec.FileName) message_id=$($secRes.MessageId)"
    } else {
        Write-Warning "Failed to upload $($sec.FileName): $($secRes.Error)"
    }
}

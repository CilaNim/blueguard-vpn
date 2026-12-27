<#
.SYNOPSIS
    Publish BlueGuard VPN Android APK, Windows EXE, and version.json to Cloudflare R2.
.DESCRIPTION
    Computes SHA-256 hashes locally, writes a UTF-8 (no BOM) version.json manifest,
    and uploads versioned binaries followed by version.json using Wrangler CLI.
    Compatible with Windows PowerShell 5.1+ and PowerShell 7+.
.EXAMPLE
    .\scripts\publish_r2.ps1 `
        -VersionCode 2 `
        -VersionName "1.0.1" `
        -Changelog "Bug fixes and faster reconnect" `
        -ApkPath "android\app\build\outputs\apk\release\app-release.apk" `
        -ExePath "target\release\bundle\nsis\BlueGuard VPN_1.0.1_x64-setup.exe" `
        -Bucket "blueguard-releases" `
        -PublicUrl "https://pub-blueguard.r2.dev" `
        -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [int]$VersionCode,

    [Parameter(Mandatory = $true)]
    [string]$VersionName,

    [string]$Changelog = "",

    [Parameter(Mandatory = $true)]
    [string]$ApkPath,

    [Parameter(Mandatory = $true)]
    [string]$ExePath,

    [Parameter(Mandatory = $true)]
    [string]$Bucket,

    [Parameter(Mandatory = $true)]
    [string]$PublicUrl,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($VersionCode -le 0) {
    throw "VersionCode must be greater than 0 (got $VersionCode)."
}

$VersionName = $VersionName.Trim()
if ([string]::IsNullOrWhiteSpace($VersionName)) {
    throw "VersionName must not be empty."
}
if ($VersionName -match '[/\\\s]') {
    throw "VersionName must not contain spaces or path separators: '$VersionName'."
}

$Bucket = $Bucket.Trim()
if ([string]::IsNullOrWhiteSpace($Bucket)) {
    throw "Bucket must not be empty."
}

$PublicUrl = $PublicUrl.Trim().TrimEnd('/')
if (-not $PublicUrl.StartsWith("https://", [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "PublicUrl must start with https:// (got '$PublicUrl')."
}

if (-not (Test-Path -LiteralPath $ApkPath -PathType Leaf)) {
    throw "APK file not found: $ApkPath"
}
if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    throw "EXE file not found: $ExePath"
}

$resolvedApk = (Resolve-Path -LiteralPath $ApkPath).Path
$resolvedExe = (Resolve-Path -LiteralPath $ExePath).Path

$apkSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $resolvedApk).Hash.ToLowerInvariant()
$exeSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $resolvedExe).Hash.ToLowerInvariant()

$apkKey = "releases/v$VersionName/blueguard-vpn-v$VersionName-arm64-v8a.apk"
$exeKey = "releases/v$VersionName/blueguard-vpn-v$VersionName-win-x64.exe"

$apkUrl = "$PublicUrl/$apkKey"
$exeUrl = "$PublicUrl/$exeKey"
$manifestUrl = "$PublicUrl/version.json"

$manifest = [ordered]@{
    version_code = $VersionCode
    version_name = $VersionName
    changelog    = $Changelog
    android      = [ordered]@{
        url    = $apkUrl
        sha256 = $apkSha256
    }
    windows      = [ordered]@{
        url    = $exeUrl
        sha256 = $exeSha256
    }
}

$manifestJson = $manifest | ConvertTo-Json -Depth 4
$manifestPath = Join-Path ([System.IO.Path]::GetTempPath()) ("blueguard-version-" + [guid]::NewGuid().ToString("N") + ".json")

try {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($manifestPath, $manifestJson, $utf8NoBom)

    if ($DryRun) {
        Write-Host "[DRY RUN] No files uploaded to Cloudflare R2."
        Write-Host "Bucket:        $Bucket"
        Write-Host "APK key:       $apkKey"
        Write-Host "APK URL:       $apkUrl"
        Write-Host "APK SHA-256:   $apkSha256"
        Write-Host "EXE key:       $exeKey"
        Write-Host "EXE URL:       $exeUrl"
        Write-Host "EXE SHA-256:   $exeSha256"
        Write-Host "Manifest URL:  $manifestUrl"
        Write-Host "Generated version.json:"
        Write-Host $manifestJson
        return
    }

    $wrangler = Get-Command wrangler -ErrorAction SilentlyContinue
    if (-not $wrangler) {
        throw "wrangler CLI not found in PATH. Install it (e.g. 'npm install -g wrangler') and run 'wrangler login'."
    }

    Write-Host "Uploading APK to $Bucket/$apkKey..."
    & $wrangler.Source r2 object put "$Bucket/$apkKey" `
        --file="$resolvedApk" `
        --cache-control="public, max-age=31536000, immutable" `
        --content-type="application/vnd.android.package-archive" `
        --remote
    if ($LASTEXITCODE -ne 0) {
        throw "wrangler failed uploading APK (exit code $LASTEXITCODE)."
    }

    Write-Host "Uploading EXE to $Bucket/$exeKey..."
    & $wrangler.Source r2 object put "$Bucket/$exeKey" `
        --file="$resolvedExe" `
        --cache-control="public, max-age=31536000, immutable" `
        --content-type="application/octet-stream" `
        --remote
    if ($LASTEXITCODE -ne 0) {
        throw "wrangler failed uploading EXE (exit code $LASTEXITCODE)."
    }

    Write-Host "Uploading manifest to $Bucket/version.json..."
    & $wrangler.Source r2 object put "$Bucket/version.json" `
        --file="$manifestPath" `
        --cache-control="no-cache, no-store, must-revalidate" `
        --content-type="application/json" `
        --remote
    if ($LASTEXITCODE -ne 0) {
        throw "wrangler failed uploading version.json (exit code $LASTEXITCODE)."
    }

    Write-Host "Release published successfully."
    Write-Host "APK URL:       $apkUrl"
    Write-Host "APK SHA-256:   $apkSha256"
    Write-Host "EXE URL:       $exeUrl"
    Write-Host "EXE SHA-256:   $exeSha256"
    Write-Host "Manifest URL:  $manifestUrl"
}
finally {
    if ($manifestPath -and (Test-Path -LiteralPath $manifestPath)) {
        Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
    }
}

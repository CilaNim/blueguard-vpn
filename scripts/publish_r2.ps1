<#
.SYNOPSIS
    Publish BlueGuardVPN Android APK, Windows EXE, optional iOS IPA, and version.json to Cloudflare R2.
.DESCRIPTION
    Computes SHA-256 hashes locally, writes a UTF-8 (no BOM) version.json manifest,
    and uploads versioned binaries followed by version.json using Wrangler CLI.
    Compatible with Windows PowerShell 5.1+ and PowerShell 7+.
.EXAMPLE
    .\scripts\publish_r2.ps1 `
        -VersionCode 2 `
        -VersionName "1.0.1" `
        -Changelog "Bug fixes and faster reconnect" `
        -ApkPath "android\app\build\outputs\apk\release\BlueGuardVPN.apk" `
        -ExePath "dist-win\BlueGuardVPN.exe" `
        -IpaPath "dist-ios\BlueGuardVPN.ipa" `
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

    [string]$IpaPath = "",

    [Parameter(Mandatory = $true)]
    [string]$Bucket,

    [Parameter(Mandatory = $true)]
    [string]$PublicUrl,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Format-ContentDispositionArg {
    param([Parameter(Mandatory = $true)][string]$FileName)
    $value = 'attachment; filename="' + $FileName + '"'
    $nativeModeVar = Get-Variable -Name PSNativeCommandArgumentPassing -ErrorAction SilentlyContinue
    if ($nativeModeVar -and $nativeModeVar.Value -eq "Standard") {
        return "--content-disposition=$value"
    }
    return "--content-disposition=$($value.Replace('"', '\"'))"
}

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

$hasIpa = -not [string]::IsNullOrWhiteSpace($IpaPath)
$resolvedIpa = ""
$ipaSha256 = ""
$ipaKey = ""
$ipaUrl = ""
$iosEntry = $null

if ($hasIpa) {
    if (-not (Test-Path -LiteralPath $IpaPath -PathType Leaf)) {
        throw "IPA file not found: $IpaPath"
    }
    $resolvedIpa = (Resolve-Path -LiteralPath $IpaPath).Path
    $ipaSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $resolvedIpa).Hash.ToLowerInvariant()
    $ipaKey = "releases/v$VersionName/BlueGuardVPN.ipa"
    $ipaUrl = "$PublicUrl/$ipaKey"
    $iosEntry = [ordered]@{
        url    = $ipaUrl
        sha256 = $ipaSha256
    }
}

$resolvedApk = (Resolve-Path -LiteralPath $ApkPath).Path
$resolvedExe = (Resolve-Path -LiteralPath $ExePath).Path

$apkSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $resolvedApk).Hash.ToLowerInvariant()
$exeSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $resolvedExe).Hash.ToLowerInvariant()

$apkKey = "releases/v$VersionName/BlueGuardVPN.apk"
$exeKey = "releases/v$VersionName/BlueGuardVPN.exe"

$apkUrl = "$PublicUrl/$apkKey"
$exeUrl = "$PublicUrl/$exeKey"
$manifestUrl = "$PublicUrl/version.json"

$apkDispositionArg = Format-ContentDispositionArg -FileName "BlueGuardVPN.apk"
$exeDispositionArg = Format-ContentDispositionArg -FileName "BlueGuardVPN.exe"
$ipaDispositionArg = Format-ContentDispositionArg -FileName "BlueGuardVPN.ipa"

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
    ios          = $iosEntry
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
        Write-Host "APK Disp arg:  $apkDispositionArg"
        Write-Host "EXE key:       $exeKey"
        Write-Host "EXE URL:       $exeUrl"
        Write-Host "EXE SHA-256:   $exeSha256"
        Write-Host "EXE Disp arg:  $exeDispositionArg"
        if ($hasIpa) {
            Write-Host "IPA key:       $ipaKey"
            Write-Host "IPA URL:       $ipaUrl"
            Write-Host "IPA SHA-256:   $ipaSha256"
            Write-Host "IPA Disp arg:  $ipaDispositionArg"
        } else {
            Write-Host "IPA:           (omitted)"
        }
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
        $apkDispositionArg `
        --remote
    if ($LASTEXITCODE -ne 0) {
        throw "wrangler failed uploading APK (exit code $LASTEXITCODE)."
    }

    Write-Host "Uploading EXE to $Bucket/$exeKey..."
    & $wrangler.Source r2 object put "$Bucket/$exeKey" `
        --file="$resolvedExe" `
        --cache-control="public, max-age=31536000, immutable" `
        --content-type="application/octet-stream" `
        $exeDispositionArg `
        --remote
    if ($LASTEXITCODE -ne 0) {
        throw "wrangler failed uploading EXE (exit code $LASTEXITCODE)."
    }

    if ($hasIpa) {
        Write-Host "Uploading IPA to $Bucket/$ipaKey..."
        & $wrangler.Source r2 object put "$Bucket/$ipaKey" `
            --file="$resolvedIpa" `
            --cache-control="public, max-age=31536000, immutable" `
            --content-type="application/octet-stream" `
            $ipaDispositionArg `
            --remote
        if ($LASTEXITCODE -ne 0) {
            throw "wrangler failed uploading IPA (exit code $LASTEXITCODE)."
        }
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
    if ($hasIpa) {
        Write-Host "IPA URL:       $ipaUrl"
        Write-Host "IPA SHA-256:   $ipaSha256"
    }
    Write-Host "Manifest URL:  $manifestUrl"
}
finally {
    if ($manifestPath -and (Test-Path -LiteralPath $manifestPath)) {
        Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
    }
}

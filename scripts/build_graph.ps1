<#
.SYNOPSIS
  Build or update the BlueGuard VPN knowledge graph via Graphify.

.DESCRIPTION
  Runs `graphify` against the repository root and writes output to `graphify-out/`.
  When `graphify-out/graph.json` is produced, copies it to `docs/architecture-graph.json`.

.PARAMETER Update
  Run an incremental update (`--update`) for changed files only.

.PARAMETER Deep
  Enable deeper inferred edge extraction (`--mode deep`).
#>
param(
    [switch]$Update,
    [switch]$Deep
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$GraphifyOut = Join-Path $RepoRoot "graphify-out"
$TargetSnapshot = Join-Path $RepoRoot "docs\architecture-graph.json"

$graphifyCmd = Get-Command graphify -ErrorAction SilentlyContinue
if (-not $graphifyCmd) {
    Write-Host "graphify CLI is not installed in PATH." -ForegroundColor Blue
    Write-Host "Install it with one of:"
    Write-Host "  uv tool install graphifyy"
    Write-Host "  pipx install graphifyy"
    Write-Host ""
    Write-Host "Curated architecture snapshot remains available at:"
    Write-Host "  $TargetSnapshot"
    exit 1
}

$argsList = @($RepoRoot.Path)
if ($Update) {
    $argsList += "--update"
}
if ($Deep) {
    $argsList += @("--mode", "deep")
}

Write-Host "Running: graphify $($argsList -join ' ')"
& $graphifyCmd.Source @argsList
if ($LASTEXITCODE -ne 0) {
    Write-Error "graphify failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

$generatedGraph = Join-Path $GraphifyOut "graph.json"
if (Test-Path -LiteralPath $generatedGraph) {
    $targetDir = Split-Path -Parent $TargetSnapshot
    if (-not (Test-Path -LiteralPath $targetDir)) {
        New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
    }
    Copy-Item -LiteralPath $generatedGraph -Destination $TargetSnapshot -Force
    Write-Host "Updated snapshot: $TargetSnapshot"
    Write-Host "Full graph output: $GraphifyOut"
} else {
    Write-Host "graphify finished. Check output directory: $GraphifyOut"
    Write-Host "Existing snapshot unchanged: $TargetSnapshot"
}

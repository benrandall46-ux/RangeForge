# Thin wrapper kept for backwards compatibility - the real build+release logic lives in
# build\publish.ps1 (single source of truth for the version in Directory.Build.props).
# Usage:
#   powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1
#   powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1 -Release
param(
    [switch]$Release,
    [switch]$Force
)
$ErrorActionPreference = "Stop"
$repo = Split-Path $PSScriptRoot -Parent
& (Join-Path $repo "build\publish.ps1") -Release:$Release -Force:$Force

# Builds the RangeForge installer end-to-end (optionally code-signed).
# Usage:
#   powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1
#   ... -PfxPath C:\certs\rangeforge.pfx -PfxPassword secret   (sign with a PFX)
#   ... -Thumbprint <cert-thumbprint>                          (sign with an installed cert)
param(
    [string]$PfxPath,
    [string]$PfxPassword,
    [string]$Thumbprint,
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$iscc = "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"

function Find-SignTool {
    $c = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
         Sort-Object FullName -Descending | Select-Object -First 1
    if ($c) { return $c.FullName }
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Sign-File($file) {
    if ((-not $PfxPath) -and (-not $Thumbprint)) { return }   # no cert supplied: skip signing
    $st = Find-SignTool
    if (-not $st) { Write-Host "signtool.exe not found - skipping signing." -ForegroundColor Yellow; return }
    $stArgs = @("sign", "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256")
    if ($PfxPath) {
        $stArgs += @("/f", $PfxPath)
        if ($PfxPassword) { $stArgs += @("/p", $PfxPassword) }
    }
    elseif ($Thumbprint) { $stArgs += @("/sha1", $Thumbprint) }
    $stArgs += $file
    Write-Host "==> Signing $file" -ForegroundColor Cyan
    & $st @stArgs
}

Write-Host "==> Publishing self-contained app..." -ForegroundColor Cyan
Remove-Item "$root\dist\app" -Recurse -Force -ErrorAction SilentlyContinue
dotnet publish "$root\src\RangeForge.App\RangeForge.App.csproj" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=false -o "$root\dist\app" --nologo | Out-Null

Write-Host "==> Bundling plugins / docs / db..." -ForegroundColor Cyan
Copy-Item "$root\plugins" "$root\dist\app\plugins" -Recurse -Force
Copy-Item "$root\docs"    "$root\dist\app\docs"    -Recurse -Force
Copy-Item "$root\db"      "$root\dist\app\db"      -Recurse -Force
New-Item -ItemType Directory -Force "$root\dist\app\reports\out" | Out-Null

Write-Host "==> Signing app exe (if cert supplied)..." -ForegroundColor Cyan
Sign-File "$root\dist\app\RangeForge.App.exe"

Write-Host "==> Compiling installer..." -ForegroundColor Cyan
& $iscc "$root\installer\rangeforge.iss" | Select-Object -Last 3

Write-Host "==> Signing installer (if cert supplied)..." -ForegroundColor Cyan
Get-ChildItem "$root\dist\RangeForge-Setup-*.exe" | ForEach-Object { Sign-File $_.FullName }

Write-Host "==> Done." -ForegroundColor Green
Get-ChildItem "$root\dist\RangeForge-Setup-*.exe" | ForEach-Object {
    $mb = [math]::Round($_.Length / 1MB, 1)
    Write-Host ("  " + $_.FullName + "  (" + $mb + " MB)")
}

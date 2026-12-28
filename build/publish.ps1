<#
.SYNOPSIS
  Publishes RangeForge (self-contained win-x64) and builds the setup.exe installer.

.DESCRIPTION
  1. Reads the version from Directory.Build.props at the repository root - the one place it
     is set (the assemblies, the installer and the app all take it from there).
  2. Refuses to build a DIFFERENT commit under a version that has already been built: every
     installer gets a build stamp (dist\RangeForge-Setup-<ver>.build.json: version, commit,
     whether the tree had uncommitted changes, time, SHA-256). Rebuilding the same commit
     is fine.
  3. dotnet publish the WPF app as a self-contained x64 build (no .NET runtime needed).
  4. Bundles plugins\, docs\, db\ into the publish folder (same layout the running app
     expects, mirroring installer\build-installer.ps1).
  5. Compile installer\rangeforge.iss with Inno Setup into dist\RangeForge-Setup-<ver>.exe,
     passing /DAppVer=$Version so the installer, assembly and app all agree.
  6. With -Release, publishes a GitHub release tagged v<ver> with the installer attached,
     then updates latest.json at the repo root to point at that release's asset URL.
     The app's Settings > Check for updates reads latest.json; no release = no update offered.

  The release target repo is RepoSlug below. Needs the GitHub CLI (gh) signed in.

.PARAMETER Force
  Overwrite an installer of the same version built from another commit. Prefer bumping
  <Version> in Directory.Build.props instead.

.PARAMETER Release
  Also publish the installer to GitHub as a release and update latest.json.

.EXAMPLE
  powershell -File build\publish.ps1
  powershell -File build\publish.ps1 -Release
#>
param(
    [string]$Configuration = "Release",
    [string]$RepoSlug      = "benrandall46-ux/RangeForge",   # must match Updater.DefaultManifestUrl
    [string]$Branch        = "",   # blank = auto-detect the current branch (git rev-parse)
    [switch]$Force,
    [switch]$Release
)
$ErrorActionPreference = "Stop"
$repo       = Split-Path -Parent $PSScriptRoot          # repo root (build\ is one level down)
$app        = Join-Path $repo "src\RangeForge.App\RangeForge.App.csproj"
$publishDir = Join-Path $repo "dist\app"
$distDir    = Join-Path $repo "dist"
$iss        = Join-Path $repo "installer\rangeforge.iss"

# --- 1. Version: from Directory.Build.props ---------------------------------------------
[xml]$props = Get-Content (Join-Path $repo "Directory.Build.props") -Raw
$Version = ($props.Project.PropertyGroup | ForEach-Object { $_.Version } | Where-Object { $_ } | Select-Object -First 1)
if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Directory.Build.props has no <Version>major.minor.patch</Version> (found '$Version')."
}

Write-Host "== RangeForge $Version publish + installer ==" -ForegroundColor Cyan

# --- 2. Git state (if this is a git repo yet) ---------------------------------------------
$isGit = Test-Path (Join-Path $repo ".git")
$commit = "no-git"
$dirty  = $false
if ($isGit) {
    $commit = (git -C $repo rev-parse --short HEAD).Trim()
    $dirty  = [bool](git -C $repo status --porcelain)
}

$stampPath = Join-Path $distDir "RangeForge-Setup-$Version.build.json"
if (Test-Path $stampPath) {
    $prev = Get-Content $stampPath -Raw | ConvertFrom-Json
    if ($prev.commit -ne $commit -and -not $Force) {
        throw ("RangeForge $Version was already built from commit $($prev.commit) on $($prev.builtUtc); this is $commit. " +
               "Bump <Version> in Directory.Build.props (and add a CHANGELOG entry), or pass -Force to overwrite.")
    }
}
if ($dirty) { Write-Host "Note: the working tree has uncommitted changes; the stamp will say so." -ForegroundColor Yellow }

# --- 3. Publish self-contained ------------------------------------------------------------
if (Test-Path $publishDir) { Remove-Item $publishDir -Recurse -Force }
Write-Host "Publishing self-contained win-x64..." -ForegroundColor Yellow
dotnet publish $app `
    -c $Configuration `
    -r win-x64 `
    --self-contained true `
    -p:PublishSingleFile=false `
    -o $publishDir `
    --nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed." }

$exeVersion = (Get-Item (Join-Path $publishDir "RangeForge.App.exe")).VersionInfo.ProductVersion
# ProductVersion may carry a +commit suffix from InformationalVersion; strip it for the check.
$exeVersionBare = ($exeVersion -split '\+')[0]
if ($exeVersionBare -ne $Version) {
    throw "Published RangeForge.App.exe says '$exeVersionBare', expected '$Version' - Directory.Build.props was not applied."
}

# --- 4. Bundle plugins / docs / db (same layout the installer expects) --------------------
Write-Host "Bundling plugins / docs / db..." -ForegroundColor Yellow
Copy-Item (Join-Path $repo "plugins") (Join-Path $publishDir "plugins") -Recurse -Force
Copy-Item (Join-Path $repo "docs")    (Join-Path $publishDir "docs")    -Recurse -Force
Copy-Item (Join-Path $repo "db")      (Join-Path $publishDir "db")      -Recurse -Force
New-Item -ItemType Directory -Force (Join-Path $publishDir "reports\out") | Out-Null

# --- 5. Locate Inno Setup & compile installer --------------------------------------------
$iscc = @(
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw "Inno Setup 6 (ISCC.exe) not found. Install from https://jrsoftware.org/isdl.php" }

New-Item -ItemType Directory -Force -Path $distDir | Out-Null
Write-Host "Compiling installer with Inno Setup..." -ForegroundColor Yellow
& $iscc "/DAppVer=$Version" $iss
if ($LASTEXITCODE -ne 0) { throw "Inno Setup compile failed." }

$setup = Join-Path $distDir "RangeForge-Setup-$Version.exe"
if (-not (Test-Path $setup)) { throw "Installer was not produced at $setup" }

$sha = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLowerInvariant()
[ordered]@{
    version  = $Version
    commit   = $commit
    dirty    = $dirty
    builtUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    sha256   = $sha
} | ConvertTo-Json | Set-Content -Path $stampPath -Encoding ascii

$mb = [math]::Round((Get-Item $setup).Length / 1MB, 1)
Write-Host "`nInstaller built: $setup ($mb MB)" -ForegroundColor Green
Write-Host "Version $Version from commit $commit$(if ($dirty) { ' (+uncommitted changes)' }); SHA-256 $sha" -ForegroundColor Green

# --- 6. Publish the GitHub release (-Release) --------------------------------------------
if (-not $Release) {
    Write-Host "`nNot published. Add -Release to push to GitHub and update latest.json." -ForegroundColor DarkGray
    return
}

if (-not $isGit) { throw "The repository is not a git repo yet - run 'git init' and push to $RepoSlug before using -Release." }
if ($dirty)      { throw "The working tree has uncommitted changes: commit them before publishing a release." }
$gh = Get-Command gh -ErrorAction SilentlyContinue
if (-not $gh)    { throw "The GitHub CLI (gh) is not installed - see https://cli.github.com, or upload $setup to the Releases page by hand." }

# gh writes to stderr even on success; with ErrorActionPreference=Stop that would terminate.
function Invoke-Gh {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & gh @args 2>&1 | Out-String } finally { $ErrorActionPreference = $prev }
}

Invoke-Gh auth status | Out-Null
if ($LASTEXITCODE -ne 0) { throw "The GitHub CLI is not signed in: run 'gh auth login'." }

$tag = "v$Version"
Invoke-Gh release view $tag -R $RepoSlug | Out-Null
if ($LASTEXITCODE -eq 0) { throw "$tag already exists in $RepoSlug. Bump <Version> in Directory.Build.props for a new release." }

# Notes: this version's section of CHANGELOG.md if present, else a short default.
$notes = "RangeForge $Version"
$changelogPath = Join-Path $repo "CHANGELOG.md"
if (Test-Path $changelogPath) {
    $changelog = Get-Content $changelogPath
    $from = ($changelog | Select-String -Pattern "^## $([regex]::Escape($Version))(\s|$)" | Select-Object -First 1).LineNumber
    if ($from) {
        $rest = $changelog[$from..($changelog.Count - 1)]
        $next = ($rest | Select-String -Pattern '^## ' | Select-Object -First 1).LineNumber
        $body = (($rest[0..(($(if ($next) { $next - 2 } else { $rest.Count - 1 })))]) -join "`n").Trim()
        if ($body) { $notes = $body }
    }
}
$notesFile = Join-Path $distDir "release-notes-$Version.md"
Set-Content -Path $notesFile -Value "$notes`n`nInstaller SHA-256: ``$sha```n`nBuilt from commit $commit." -Encoding utf8

Write-Host "`nPublishing $tag to $RepoSlug ..." -ForegroundColor Yellow
$created = Invoke-Gh release create $tag $setup $stampPath -R $RepoSlug --title "RangeForge $Version" --notes-file $notesFile
if ($LASTEXITCODE -ne 0) { throw "gh release create failed: $created" }
Remove-Item $notesFile -Force
Write-Host "Published: https://github.com/$RepoSlug/releases/tag/$tag" -ForegroundColor Green

# --- 7. Update latest.json so the in-app updater offers this version ----------------------
$assetUrl = "https://github.com/$RepoSlug/releases/download/$tag/RangeForge-Setup-$Version.exe"
$latest = [ordered]@{
    version = $Version
    url     = $assetUrl
    sha256  = $sha
    notes   = $notes
} | ConvertTo-Json -Depth 4
$latestPath = Join-Path $repo "latest.json"
Set-Content -Path $latestPath -Value $latest -Encoding utf8
Write-Host "Updated latest.json -> $Version." -ForegroundColor Green

# Commit + push latest.json so raw.githubusercontent.com/.../latest.json serves the new version.
if (-not $Branch) { $Branch = (git -C $repo rev-parse --abbrev-ref HEAD).Trim() }
git -C $repo add latest.json
git -C $repo commit -m "Release $Version" | Out-Null
git -C $repo push origin $Branch
Write-Host "`nThe app's Settings > Check for updates will now offer $Version." -ForegroundColor Green

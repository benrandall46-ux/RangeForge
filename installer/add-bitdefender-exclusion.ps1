# Helps the user add a Bitdefender exclusion for the RangeForge install folder.
#
# Bitdefender deliberately does NOT expose a safe programmatic way to add exclusions
# from a third-party installer (unlike Windows Defender's Add-MpPreference). The
# supported path is:  open the Bitdefender console, click through Protection >
# Antivirus > Settings > Manage exceptions, and paste the folder.
#
# So this script does the guided version of that:
#   1. Detects whether Bitdefender is installed (registry + install paths).
#   2. Puts the install folder on the clipboard, so a paste into the exclusions UI
#      is one keystroke.
#   3. Opens the Bitdefender console (bdagent.exe / seccenter.exe), falling back
#      to the install folder in Explorer if the console isn't found.
#   4. Shows a dialog with step-by-step instructions.
#
# Usage: add-bitdefender-exclusion.ps1 [-Path <folder>] [-Silent]
param(
    [string]$Path = (Split-Path -Parent $MyInvocation.MyCommand.Path),
    [switch]$Silent   # skip the dialog (installer may run this during setup; Silent just preps clipboard + opens console)
)

$ErrorActionPreference = "SilentlyContinue"

function Test-BitdefenderInstalled {
    # Common install roots for Total Security / Antivirus Plus / Internet Security.
    $roots = @(
        "C:\Program Files\Bitdefender\Bitdefender Security",
        "C:\Program Files\Bitdefender\Bitdefender",
        "C:\Program Files\Bitdefender\Endpoint Security",
        "C:\Program Files (x86)\Bitdefender\Bitdefender Agent"
    )
    foreach ($r in $roots) { if (Test-Path $r) { return $r } }
    # Fallback: the service or the registry publisher.
    if (Get-Service -Name "VSSERV*" -ErrorAction SilentlyContinue) { return "installed (service)" }
    $uninst = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    )
    foreach ($k in $uninst) {
        $m = Get-ItemProperty "$k\*" -ErrorAction SilentlyContinue |
             Where-Object { $_.Publisher -like "*Bitdefender*" } | Select-Object -First 1
        if ($m) { return "installed ($($m.DisplayName))" }
    }
    return $null
}

function Open-BitdefenderConsole {
    # The user-facing console executable varies by product + year, so try the known names.
    $candidates = @(
        "C:\Program Files\Bitdefender\Bitdefender Security\seccenter.exe",
        "C:\Program Files\Bitdefender\Bitdefender Security\bdagent.exe",
        "C:\Program Files\Bitdefender\Bitdefender\seccenter.exe",
        "C:\Program Files\Bitdefender\Bitdefender\bdagent.exe"
    )
    foreach ($exe in $candidates) {
        if (Test-Path $exe) { Start-Process -FilePath $exe -ErrorAction SilentlyContinue; return $true }
    }
    return $false
}

$bdLocation = Test-BitdefenderInstalled
if (-not $bdLocation) {
    if (-not $Silent) {
        Add-Type -AssemblyName PresentationFramework
        [System.Windows.MessageBox]::Show(
            "Bitdefender does not appear to be installed on this machine, so no exclusion is needed.`n`nIf it is installed under a non-standard path, open it manually and add an exclusion for:`n`n$Path",
            "RangeForge - Bitdefender exclusion",
            "OK", "Information") | Out-Null
    }
    exit 0
}

# Copy the install path to the clipboard so the user can paste it into the Bitdefender UI.
try { Set-Clipboard -Value $Path -ErrorAction Stop } catch {
    try { $Path | clip.exe } catch { }
}

$opened = Open-BitdefenderConsole

if ($Silent) { exit 0 }

$steps = @"
Bitdefender was detected ($bdLocation).

Bitdefender does not accept exclusions from third-party installers for security
reasons, so we've opened the console and put this path on your clipboard:

    $Path

To finish adding the exclusion:

  1. In the Bitdefender console, go to:
       Protection  ->  Antivirus  ->  Settings  ->  Manage exceptions
     (In older builds: Protection -> Advanced Threat Defense -> Settings -> Exceptions.)

  2. Click '+ Add an exception'.

  3. Paste (Ctrl+V) the path, choose 'Folder' / all modules, and Save.

RangeForge runs penetration-testing tools whose signatures Bitdefender will flag -
without this exclusion they will be quarantined mid-run.
"@

if (-not $opened) {
    $steps += "`n`n(We could not auto-launch the Bitdefender console on this machine - open it from your Start menu or system tray.)"
    # Also open the install folder so the user can see what's being excluded.
    Start-Process explorer.exe $Path -ErrorAction SilentlyContinue
}

Add-Type -AssemblyName PresentationFramework
[System.Windows.MessageBox]::Show($steps, "RangeForge - Add Bitdefender exclusion", "OK", "Information") | Out-Null

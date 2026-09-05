# Adds (or removes) a Windows Defender exclusion for the RangeForge install folder.
# Self-elevates via UAC. Used by the installer's optional task and a Start-menu shortcut.
#   add-defender-exclusion.ps1 [-Path <folder>] [-Remove]
param(
    [string]$Path = (Split-Path -Parent $MyInvocation.MyCommand.Path),
    [switch]$Remove
)

# Re-launch elevated if we're not already an administrator.
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $args = @('-NoProfile','-ExecutionPolicy','Bypass','-File', "`"$PSCommandPath`"", '-Path', "`"$Path`"")
    if ($Remove) { $args += '-Remove' }
    Start-Process -FilePath 'powershell.exe' -ArgumentList $args -Verb RunAs
    exit
}

try {
    if ($Remove) {
        Remove-MpPreference -ExclusionPath $Path -ErrorAction Stop
        Write-Host "Removed Windows Defender exclusion for $Path"
    } else {
        Add-MpPreference -ExclusionPath $Path -ErrorAction Stop
        Write-Host "Added Windows Defender exclusion for $Path"
    }
} catch {
    Write-Warning "Could not change Defender exclusion: $($_.Exception.Message)"
    Write-Host "You can add it manually: Windows Security > Virus & threat protection > Exclusions."
}

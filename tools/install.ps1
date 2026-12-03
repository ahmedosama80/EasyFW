# Copies the latest Release build into C:\Program Files\EasyFW.
# Run as administrator (Program Files needs it). Safe while EasyFW is running:
# a locked exe is renamed aside as *.old and the new one copied; it takes effect next launch.
# EasyFW removes leftover *.old files itself at startup.

param(
    [string]$Source = (Join-Path $PSScriptRoot '..\dist\next'),
    [string]$Dest   = 'C:\Program Files\EasyFW'
)

$ErrorActionPreference = 'Stop'

# Re-launch elevated if needed.
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Needs administrator rights; relaunching elevated...'
    Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Source `"$Source`" -Dest `"$Dest`""
    return
}

$Source = (Resolve-Path $Source).Path
if (-not (Test-Path $Dest)) { New-Item -ItemType Directory $Dest -Force | Out-Null }

function Copy-One($name) {
    $from = Join-Path $Source $name
    $to   = Join-Path $Dest   $name
    if (-not (Test-Path $from)) { Write-Host "skip (missing): $name"; return }
    try {
        Copy-Item $from $to -Force
        Write-Host "copied: $name"
    } catch {
        $old = "$to.old-$(Get-Date -Format yyyyMMddHHmmss)"
        Rename-Item $to $old -Force
        Copy-Item $from $to -Force
        Write-Host "copied: $name (old in use -> $(Split-Path $old -Leaf); takes effect next launch)"
    }
}

Copy-One 'EasyFW.exe'
Copy-One 'EasyFW.exe.config'
Copy-One 'dbip-country-lite.csv.gz'

$v = [Reflection.AssemblyName]::GetAssemblyName((Join-Path $Dest 'EasyFW.exe')).Version.ToString(3)
Write-Host "Done. Installed EasyFW $v in $Dest. Restart EasyFW to use the new build."

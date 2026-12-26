<#
.SYNOPSIS
  Optional: make Snap Tunnel pairing links (mytunnel://) clickable on Windows.

.DESCRIPTION
  Registers a per-user handler (HKCU:\Software\Classes\mytunnel, no administrator rights needed) so that
  opening a link such as  mytunnel://host:9000?token=...&fp=...  starts  snaptunnel.exe -pair "<link>".

  Nothing in Snap Tunnel runs this script by itself: you opt in by running it.
  A clicked link starts Snap Tunnel with that link. If Snap Tunnel is already running, the click only
  brings its Control Panel back: Quit it first to apply a new link (or paste the link into the panel).

.PARAMETER ExePath
  Full path of snaptunnel.exe. Default: snaptunnel.exe (or snaptunnel-windows-amd64.exe) in the folder
  of this script, then in its parent folder.

.PARAMETER Unregister
  Removes the handler again.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\register-snaptunnel-uri.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\register-snaptunnel-uri.ps1 -Unregister
#>
[CmdletBinding()]
param(
    [string]$ExePath,
    [switch]$Unregister
)

$ErrorActionPreference = 'Stop'
$key = 'HKCU:\Software\Classes\mytunnel'

if ($Unregister) {
    if (Test-Path $key) {
        Remove-Item -Path $key -Recurse -Force
        Write-Host 'mytunnel:// handler removed.'
    } else {
        Write-Host 'mytunnel:// handler was not registered; nothing to do.'
    }
    return
}

if (-not $ExePath) {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $names = @('snaptunnel.exe', 'snaptunnel-windows-amd64.exe')
    :search foreach ($dir in @($here, (Split-Path -Parent $here))) {
        foreach ($name in $names) {
            $candidate = Join-Path $dir $name
            if (Test-Path -LiteralPath $candidate) { $ExePath = $candidate; break search }
        }
    }
}
if (-not $ExePath -or -not (Test-Path -LiteralPath $ExePath)) {
    throw 'snaptunnel.exe not found. Pass its location: -ExePath <full path to snaptunnel.exe>'
}
$ExePath = (Resolve-Path -LiteralPath $ExePath).Path

New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name '(default)' -Value 'URL:Snap Tunnel pairing link'
New-ItemProperty -Path $key -Name 'URL Protocol' -Value '' -PropertyType String -Force | Out-Null
New-Item -Path "$key\shell\open\command" -Force | Out-Null
Set-ItemProperty -Path "$key\shell\open\command" -Name '(default)' -Value ('"{0}" -pair "%1"' -f $ExePath)

Write-Host "mytunnel:// links now open: `"$ExePath`" -pair `"<link>`""
Write-Host 'Undo with:  .\register-snaptunnel-uri.ps1 -Unregister'

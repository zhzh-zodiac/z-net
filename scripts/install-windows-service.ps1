#Requires -RunAsAdministrator
<# Install or replace the SYSTEM daemon. Run from an elevated PowerShell.
   Existing ProgramData configuration is kept across reinstalls. #>
[CmdletBinding()]
param(
  [string]$DistDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\z-net-windows-x64'),
  [string]$ConfigPath = 'C:\ProgramData\z-net\znet.toml'
)
$ErrorActionPreference = 'Stop'
$DistDir = (Resolve-Path -LiteralPath $DistDir).Path
$daemon = Join-Path $DistDir 'znetd.exe'
$cli = Join-Path $DistDir 'znet-cli.exe'
foreach ($file in @($daemon, $cli)) { if (-not (Test-Path -LiteralPath $file)) { throw "Missing $file" } }
New-Item -ItemType Directory -Path (Split-Path -Parent $ConfigPath) -Force | Out-Null
if (-not (Test-Path -LiteralPath $ConfigPath)) {
  $old = Join-Path $env:APPDATA 'z-net\znet.toml'
  if (-not (Test-Path -LiteralPath $old)) { throw "No config at $ConfigPath or $old" }
  Copy-Item -LiteralPath $old -Destination $ConfigPath
  $oldSubs = Join-Path $env:APPDATA 'z-net\subscriptions'
  if (Test-Path -LiteralPath $oldSubs) {
    $targetSubs = Join-Path (Split-Path -Parent $ConfigPath) 'subscriptions'
    New-Item -ItemType Directory -Path $targetSubs -Force | Out-Null
    Copy-Item -Path (Join-Path $oldSubs '*') -Destination $targetSubs -Recurse -Force -ErrorAction SilentlyContinue
  }
}
if (Get-Service -Name ZNetDaemon -ErrorAction SilentlyContinue) {
  & sc.exe stop ZNetDaemon | Out-Null
  try { (Get-Service ZNetDaemon).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } catch { throw 'Service did not stop' }
  & sc.exe delete ZNetDaemon | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to delete existing service' }
  for ($i = 0; $i -lt 30 -and (Get-Service ZNetDaemon -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 1 }
  if (Get-Service ZNetDaemon -ErrorAction SilentlyContinue) { throw 'Service is still pending deletion' }
}
$command = '"{0}" --service --config "{1}" --socket tcp://127.0.0.1:17777' -f $daemon, $ConfigPath
& sc.exe create ZNetDaemon binPath= $command start= auto obj= LocalSystem DisplayName= 'z-net daemon' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to register service' }
& sc.exe failure ZNetDaemon reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to configure service recovery' }

# Allow inbound connections for znetd (shared exits on EasyTier VIP) and easytier-core (P2P/listeners).
foreach ($rule in @(
  @{ Name = 'z-net daemon (znetd)'; Program = $daemon },
  @{ Name = 'z-net EasyTier (easytier-core)'; Program = (Join-Path $DistDir 'easytier-core.exe') }
)) {
  if (Test-Path -LiteralPath $rule.Program) {
    Remove-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName $rule.Name -Direction Inbound -Action Allow -Program $rule.Program -Profile Any | Out-Null
  }
}
& sc.exe start ZNetDaemon | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to start service' }
(Get-Service ZNetDaemon).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
$ready = $false
for ($i = 0; $i -lt 30; $i++) {
  & $cli --socket tcp://127.0.0.1:17777 status
  if ($LASTEXITCODE -eq 0) { $ready = $true; break }
  Start-Sleep -Seconds 1
}
if (-not $ready) { throw 'Service started but status request failed' }
Write-Host 'ZNetDaemon installed and ready.'

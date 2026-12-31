#Requires -RunAsAdministrator
<# Remove the SYSTEM daemon. Preserve the system profile and recovery backups. #>
param([string]$DistDir = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
$programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { [Environment]::GetFolderPath('ProgramFiles') }
$installRoot = Join-Path $programFiles 'z-net'
function Revoke-Maintenance {
$maintenance = Get-CimInstance Win32_Service -Filter "Name='ZNetMaintenance'" -ErrorAction Stop
if ($maintenance) {
  $expected = '"{0}\maintenance\znet-maintainer.exe" --serve' -f $installRoot
  if ($maintenance.PathName -cne $expected -or $maintenance.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM')) {
    throw 'Unrecognized maintenance service'
  }
  & sc.exe delete ZNetMaintenance | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to revoke maintenance service' }
}
}
# Scope the exclusive handle to this script even when run from a persistent shell.
$tool = Join-Path $DistDir 'znetd.exe'
$lease = [IO.File]::Open((Join-Path $installRoot 'service.lock'),'OpenOrCreate','ReadWrite','None')
try {
$profilePath = Join-Path $installRoot 'config\znet.toml'
$operation = 'idle'
if ((Test-Path -LiteralPath "$profilePath.handoff-v1.json") -or (Test-Path -LiteralPath "$profilePath.service-upgrade.json")) {
  $operation = & $tool --record-service-stop $profilePath
  if ($LASTEXITCODE -ne 0 -or $operation -notin @('pending','idle')) { throw 'Cannot record service stop' }
}
$registered = Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
$service = if ($registered) { Get-Service -Name ZNetDaemon -ErrorAction Stop }
if ($service) {
  $service.Refresh()
  if ($service.Status -ne 'Stopped') {
    $oldPid = (Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop).ProcessId
    $oldProcess = if ($oldPid) { Get-Process -Id $oldPid -ErrorAction SilentlyContinue }
    if ($oldProcess) { $null = $oldProcess.Handle } # Pin this process before SCM stop.
    if ($service.Status -ne 'StopPending') {
      & sc.exe stop ZNetDaemon | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'Failed to request service stop' }
    }
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(45))
    if ($oldProcess -and -not $oldProcess.WaitForExit(45000)) {
      throw "ZNetDaemon PID $oldPid did not exit"
    }
  }
  $service.Dispose()
}
# Refuse to overlap an orphan in our protected installation. Do not
# terminate a portable copy or an independent EasyTier by image name.
$remaining = Get-Process -Name @('znetd','easytier-core') -ErrorAction SilentlyContinue |
  Where-Object { $_.Path -and $_.Path.StartsWith(($installRoot + '\'), [StringComparison]::OrdinalIgnoreCase) }
if ($remaining) { throw "z-net managed process still running: $($remaining.Id -join ',')" }
if ($operation -eq 'pending') {
  & $tool --retire-service $profilePath
  if ($LASTEXITCODE -ne 0) { throw 'Cannot retire service upgrade. Registration and backup preserved.' }
}
if (-not $service) { Revoke-Maintenance; exit 0 }
Revoke-Maintenance
& sc.exe delete ZNetDaemon | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to remove service' }
Remove-NetFirewallRule -DisplayName 'z-net daemon (znetd)' -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName 'z-net EasyTier (easytier-core)' -ErrorAction SilentlyContinue
Write-Host 'ZNetDaemon removed; configuration preserved.'
} finally { $lease.Dispose() }

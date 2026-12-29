#Requires -RunAsAdministrator
<# Remove the SYSTEM daemon. C:\ProgramData\z-net\znet.toml is preserved. #>
$ErrorActionPreference = 'Stop'
$installRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'z-net'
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
if (-not $service) { exit 0 }
& sc.exe delete ZNetDaemon | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to remove service' }
Remove-NetFirewallRule -DisplayName 'z-net daemon (znetd)' -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName 'z-net EasyTier (easytier-core)' -ErrorAction SilentlyContinue
Write-Host 'ZNetDaemon removed; configuration preserved.'

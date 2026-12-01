#Requires -RunAsAdministrator
<# Remove the SYSTEM daemon. C:\ProgramData\z-net\znet.toml is preserved. #>
$ErrorActionPreference = 'Stop'
$service = Get-Service -Name ZNetDaemon -ErrorAction SilentlyContinue
if (-not $service) { Write-Host 'ZNetDaemon is already absent.'; exit 0 }
if ($service.Status -ne 'Stopped') {
  & sc.exe stop ZNetDaemon | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to request service stop' }
  $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
& sc.exe delete ZNetDaemon | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to remove service' }
Write-Host 'ZNetDaemon removed; configuration preserved.'

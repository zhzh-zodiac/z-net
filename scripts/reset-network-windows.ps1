#Requires -Version 5.1
[CmdletBinding()]
param()

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host 'Requesting Administrator privileges (UAC)...'
  $argsList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
  $proc = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -ArgumentList $argsList
  exit $proc.ExitCode
}

$ErrorActionPreference = 'Stop'
$service = Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'"
if (!$service -or $service.PathName -notmatch '^"([^"]+\\znetd\.exe)"') { throw 'Cannot identify the installed z-net recovery helper' }
$helper = $Matches[1]
if (!(Test-Path -LiteralPath $helper -PathType Leaf)) { throw 'Missing recovery helper' }
Stop-Service -Name ZNetDaemon -ErrorAction Stop
(Get-Service ZNetDaemon).WaitForStatus('Stopped',[timespan]::FromSeconds(45))
& $helper --recover-network
if ($LASTEXITCODE -ne 0) { throw 'Unresolved network recovery' }
& ipconfig /flushdns | Out-Null

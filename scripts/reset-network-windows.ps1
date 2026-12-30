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

$bundled = Join-Path $PSScriptRoot 'znetd.exe'
$ErrorActionPreference = 'Stop'
function Test-RecoveryTool($file) {
  if (!(Test-Path -LiteralPath $file -PathType Leaf)) { return $false }
  if ((Get-Item -LiteralPath $file -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
  $usage = & $file --help
  return ($LASTEXITCODE -eq 0 -and ($usage -match '--recover-network'))
}
$service = Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
$helper = $bundled
if ($service) {
  $programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { [Environment]::GetFolderPath('ProgramFiles') }
  $root = Join-Path $programFiles 'z-net'
  if ($service.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM') -or
      $service.PathName -notmatch '^"([^"]+\\znetd\.exe)" --service --config "([^"]+)" --socket tcp://127\.0\.0\.1:17777$') { throw 'Unexpected service registration' }
  $installed = [IO.Path]::GetFullPath($Matches[1])
  if ($Matches[2] -ne (Join-Path $root 'config\znet.toml') -or
      $installed -notmatch ('^'+[regex]::Escape($root)+'\\bin-[0-9a-f]{32}\\znetd\.exe$')) { throw 'Unexpected recovery helper path' }
  foreach ($directory in @($root, (Split-Path -Parent $installed))) {
    if ((Test-Path -LiteralPath $directory) -and
        ((Get-Item -LiteralPath $directory -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw 'Unexpected recovery directory link'
    }
  }
  if (Test-RecoveryTool $installed) { $helper = $installed }
}
if (!(Test-RecoveryTool $helper)) { throw 'Missing compatible z-net recovery tool. Reinstall the full package.' }
if ($service -and $service.State -ne 'Stopped') {
  $live = Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
  if ($live.PathName -cne $service.PathName -or $live.ProcessId -ne $service.ProcessId -or
      $live.StartName -ne $service.StartName) { throw 'Service owner changed' }
  Stop-Service -Name ZNetDaemon -ErrorAction Stop
  (Get-Service ZNetDaemon).WaitForStatus('Stopped',[timespan]::FromSeconds(45))
}
& $helper --recover-network
if ($LASTEXITCODE -ne 0) { throw 'Unresolved network recovery. Check for a running daemon or pending restore.' }
& ipconfig /flushdns | Out-Null

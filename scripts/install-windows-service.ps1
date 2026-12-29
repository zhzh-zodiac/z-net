#Requires -RunAsAdministrator
<# Install or replace the SYSTEM daemon. Run from an elevated PowerShell.
   The first install imports the legacy ProgramData config when present. #>
[CmdletBinding()]
param(
  [string]$DistDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\z-net-windows-x64'),
  [string]$ConfigPath = 'C:\ProgramData\z-net\znet.toml',
  [string]$ControlUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
)
$ErrorActionPreference = 'Stop'
$DistDir = (Resolve-Path -LiteralPath $DistDir).Path
$programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { [Environment]::GetFolderPath('ProgramFiles') }
$installRoot = Join-Path $programFiles 'z-net'
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$adminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$userSid = [Security.Principal.SecurityIdentifier]::new($ControlUserSid)
$privateAcl = [Security.AccessControl.DirectorySecurity]::new()
$privateAcl.SetOwner($adminsSid)
$privateAcl.SetAccessRuleProtection($true, $false)
foreach ($sid in @($systemSid, $adminsSid)) {
  $privateAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
}
# Prevent a split-token administrator from receiving implicit WRITE_DAC as a file owner.
$ownerRights = [Security.Principal.SecurityIdentifier]::new('S-1-3-4')
$privateAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
  $ownerRights, 'ReadPermissions', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
$installAcl = [Security.AccessControl.DirectorySecurity]::new()
$installAcl.SetSecurityDescriptorSddlForm($privateAcl.GetSecurityDescriptorSddlForm('All'))
$installAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
  $userSid, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))

function Open-ProtectedDirectory($path, $security) {
  if (-not (Test-Path -LiteralPath $path)) {
    [IO.Directory]::CreateDirectory($path, $security) | Out-Null
  }
  $item = Get-Item -LiteralPath $path -Force
  if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "Unexpected owner, ACL or reparse point at $path"
  }
  $actual = Get-Acl -LiteralPath $path
  $properties = @('IdentityReference', 'FileSystemRights', 'AccessControlType',
    'InheritanceFlags', 'PropagationFlags', 'IsInherited')
  $expectedRules = $security.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
  $actualRules = $actual.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
  if ($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @($adminsSid.Value, $systemSid.Value) -or
      -not $actual.AreAccessRulesProtected -or -not $actualRules.Count -or
      (Compare-Object $expectedRules $actualRules -Property $properties)) {
    Set-Acl -LiteralPath $path -AclObject $security
    $actual = Get-Acl -LiteralPath $path
    $actualRules = $actual.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    if ($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @($adminsSid.Value, $systemSid.Value) -or
        -not $actual.AreAccessRulesProtected -or -not $actualRules.Count -or
        (Compare-Object $expectedRules $actualRules -Property $properties)) {
      throw "Unexpected owner, ACL or reparse point at $path"
    }
  }
}
Open-ProtectedDirectory $installRoot $installAcl
$configDir = Join-Path $installRoot 'config'
Open-ProtectedDirectory $configDir $installAcl
$target = Join-Path $configDir 'znet.toml'
$binDir = Join-Path $installRoot ('bin-' + [Guid]::NewGuid().ToString('N'))
Open-ProtectedDirectory $binDir $installAcl
foreach ($name in @('znetd.exe', 'znet-cli.exe', 'wintun.dll', 'easytier-core.exe', 'easytier-cli.exe', 'Packet.dll')) {
  $inputFile = Join-Path $DistDir $name
  if (Test-Path -LiteralPath $inputFile -PathType Leaf) {
    # Copy bytes into a newly created file so the destination inherits its ACL.
    [IO.File]::WriteAllBytes((Join-Path $binDir $name), [IO.File]::ReadAllBytes($inputFile))
  } elseif ($name -in @('znetd.exe', 'znet-cli.exe', 'wintun.dll')) {
    throw "Missing $inputFile"
  }
}
$daemon = Join-Path $binDir 'znetd.exe'
$cli = Join-Path $binDir 'znet-cli.exe'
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
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    if ($oldProcess -and -not $oldProcess.WaitForExit(30000)) {
      throw "ZNetDaemon PID $oldPid did not exit"
    }
  }
  $service.Dispose()
}
# Refuse to overlap an orphan in our protected installation. Do not
# terminate a portable copy or an independent EasyTier by image name.
$remaining = Get-Process -Name znetd, easytier-core -ErrorAction SilentlyContinue |
  Where-Object { $_.Path -and $_.Path.StartsWith(($installRoot + '\'), [StringComparison]::OrdinalIgnoreCase) }
if ($remaining) { throw "z-net managed process still running: $($remaining.Id -join ',')" }
if (-not (Test-Path -LiteralPath $target)) {
  $source = $ConfigPath
  if (-not (Test-Path -LiteralPath $source)) {
    $source = Join-Path $env:APPDATA 'z-net\znet.toml'
  }
  if (-not (Test-Path -LiteralPath $source)) { throw "No config at $ConfigPath or $source" }
  [IO.File]::WriteAllBytes($target, [IO.File]::ReadAllBytes($source))
  $oldSubs = Join-Path (Split-Path -Parent $source) 'subscriptions'
  if (Test-Path -LiteralPath $oldSubs) {
    $targetSubs = Join-Path $configDir 'subscriptions'
    New-Item -ItemType Directory -Path $targetSubs -Force | Out-Null
    Copy-Item -Path (Join-Path $oldSubs '*') -Destination $targetSubs -Recurse -Force -ErrorAction SilentlyContinue
  }
}
if ($service) {
  & sc.exe delete ZNetDaemon | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Failed to delete existing service' }
  for ($i = 0; $i -lt 30 -and (Get-Service ZNetDaemon -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 1 }
  if (Get-Service ZNetDaemon -ErrorAction SilentlyContinue) { throw 'Service is still pending deletion' }
}
$secret = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($secret) } finally { $rng.Dispose() }
$tokenPath = Join-Path $installRoot 'control.token'
$tokenStage = Join-Path $installRoot ('token-' + [Guid]::NewGuid().ToString('N'))
[IO.File]::WriteAllText($tokenStage, [BitConverter]::ToString($secret).Replace('-', '').ToLowerInvariant())
if (Test-Path -LiteralPath $tokenPath) {
  Set-ItemProperty -LiteralPath $tokenPath -Name IsReadOnly -Value $false -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $tokenPath -Force -ErrorAction SilentlyContinue
}
[IO.File]::Move($tokenStage, $tokenPath)
$command = '"{0}" --service --config "{1}" --socket tcp://127.0.0.1:17777' -f $daemon, $target
# The default SCM account for New-Service is LocalSystem.
New-Service -Name ZNetDaemon -BinaryPathName $command -DisplayName 'z-net daemon' -StartupType Automatic | Out-Null
& sc.exe failure ZNetDaemon reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to configure service recovery' }

# Allow inbound connections for znetd (shared exits on EasyTier VIP) and easytier-core (P2P/listeners).
foreach ($rule in @(
  @{ Name = 'z-net daemon (znetd)'; Program = $daemon },
  @{ Name = 'z-net EasyTier (easytier-core)'; Program = (Join-Path $binDir 'easytier-core.exe') }
)) {
  if (Test-Path -LiteralPath $rule.Program) {
    Remove-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName $rule.Name -Direction Inbound -Action Allow -Program $rule.Program -Profile Any | Out-Null
  }
}
& sc.exe start ZNetDaemon | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to start service' }
(Get-Service ZNetDaemon).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
$servicePid = (Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop).ProcessId
$listener = Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort 17777 -ErrorAction Stop
if (-not $servicePid -or $listener.OwningProcess -ne $servicePid) { throw 'Wrong z-net control listener owner' }
$ready = $false
for ($i = 0; $i -lt 30; $i++) {
  & $cli --socket tcp://127.0.0.1:17777 status | Out-Null
  if ($LASTEXITCODE -eq 0) { $ready = $true; break }
  Start-Sleep -Seconds 1
}
if (-not $ready) { throw 'Service started but status request failed' }
$cutoff = (Get-Date).ToUniversalTime().AddMinutes(-5)
Get-ChildItem -LiteralPath $installRoot -Directory -Filter 'bin-*' -ErrorAction SilentlyContinue |
  Where-Object { $_.FullName -ne $binDir -and $_.LastWriteTimeUtc -lt $cutoff } |
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'ZNetDaemon installed and ready.'

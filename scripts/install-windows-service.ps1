#Requires -RunAsAdministrator
<# Install or replace the SYSTEM daemon. Run from an elevated PowerShell.
   The first install imports the legacy ProgramData config when present. #>
[CmdletBinding()]
param(
  [string]$DistDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\z-net-windows-x64'),
  [string]$ConfigPath = 'C:\ProgramData\z-net\znet.toml',
  [ValidateSet('Automatic','Manual','Preserve')][string]$AutoStart='Preserve',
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
# A skipped file can yield no output from Get-FileHash. Two missing results
# must never count as a successful copy or an unchanged legacy profile.
function Read-FileDigest($file) {
  $digest = (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash
  if ($digest -isnot [string] -or $digest -notmatch '^[0-9a-f]{64}$') {
    throw "Cannot verify file digest for $file"
  }
  return $digest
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
    if ((Get-Item -LiteralPath $inputFile -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected package link' }
    # Copy bytes into a newly created file so the destination inherits its ACL.
    [IO.File]::WriteAllBytes((Join-Path $binDir $name), [IO.File]::ReadAllBytes($inputFile))
    if ((Read-FileDigest $inputFile) -ne (Read-FileDigest (Join-Path $binDir $name))) { throw "Copy failed for $name" }
  } else {
    throw "Missing $inputFile"
  }
}
$daemon = Join-Path $binDir 'znetd.exe'
$cli = Join-Path $binDir 'znet-cli.exe'

$op = [Guid]::NewGuid().ToString('N')
$stage = Join-Path $installRoot ("restore-" + $op)
Open-ProtectedDirectory $stage $privateAcl
function Save-Stage($phase) {
  [IO.File]::WriteAllText((Join-Path $stage 'phase'),$phase)
}
# SCM names survive a reinstall. Check the registration again at each
# handoff, including rollback, before touching a possibly different owner.
function Read-Registration($expectedPath,$expectedPid=$null) {
  $live = Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
  if (!$live -and !$expectedPath) { return }
  if (!$live -or !$expectedPath -or $live.PathName -cne $expectedPath -or
      $live.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM') -or
      ($null -ne $expectedPid -and $live.ProcessId -ne $expectedPid)) {
    throw 'Service registration or process changed. Verify ownership before repair.'
  }
  return $live
}
function Stop-Owned($registered) {
$service = if ($registered) { Get-Service -Name ZNetDaemon -ErrorAction Stop }
if ($service) {
  $service.Refresh()
  if ($service.Status -ne 'Stopped') {
    $oldPid = (Read-Registration $registered.PathName $registered.ProcessId).ProcessId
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
}
function Read-Status {
  $reply = & $cli --socket tcp://127.0.0.1:17777 upgrade-status
  if ($LASTEXITCODE -ne 0) { throw 'Cannot confirm previous network owner. Stop normally and verify restoration before manual installation.' }
  return $reply | ConvertFrom-Json
}
function Test-Config($exe,$path) {
  $reply = & $exe --check-config $path
  if ($LASTEXITCODE -ne 0) { throw 'Configuration or binding capability check failed' }
  return $reply | ConvertFrom-Json
}
function Set-Program($path,$previousPath) {
  $registered = Read-Registration $previousPath 0
  $result = Invoke-CimMethod -InputObject $registered -MethodName Change -Arguments @{PathName=$path}
  if ($result.ReturnValue -ne 0) { throw 'Cannot update service executable' }
  $actual = Read-Registration $path 0
  if ($actual.StartMode -ne $registered.StartMode) { throw 'Service registration changed unexpectedly' }
}
# 0.0.38 has authenticated status and pause-takeover, but no handoff RPC.
# Never infer legacy support from a failed modern handshake.
function Test-LegacyDaemon($exe, $directory, $running) {
  # A stopped registration can outlive the files. Do not execute an
  # unverified path or require the missing binary for an offline reinstall.
  if (!(Test-Path -LiteralPath $exe -PathType Leaf)) {
    if ($running) { throw 'Missing running service executable' }
    return $false
  }
  if (((Get-Item -LiteralPath $directory -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
      ((Get-Item -LiteralPath $exe -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Untrusted service executable'
  }
  $priorVersion = & $exe --version
  if ($LASTEXITCODE -ne 0 -or $priorVersion -notmatch '^znetd ([^ ]+) ') { throw 'Unknown previous service version' }
  return $Matches[1] -ceq '0.0.38'
}
function Assert-ControlPortFree {
  $busy = Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object {
    $_.LocalPort -eq 17777 -and $_.LocalAddress -in @('127.0.0.1','0.0.0.0','::','::ffff:127.0.0.1')
  }
  if ($busy) { throw 'Control port 17777 is still in use' }
}
function Assert-LegacyProfile {
  if ((Read-FileDigest $target) -ne $legacyHash) {
    throw 'The original 0.0.38 profile changed. Refusing automatic replacement or restart.'
  }
}
function Read-LegacyStatus($servicePid) {
  $live = Read-Registration $registered.PathName $servicePid
  $listener = @(Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort 17777 -ErrorAction Stop)
  if (!$servicePid -or $live.State -ne 'Running' -or $listener.Count -ne 1 -or
      $listener[0].OwningProcess -ne $servicePid -or
      (Get-Process -Id $servicePid -ErrorAction Stop).Path -ne $previousDaemon) {
    throw '0.0.38 service, control listener and executable must have the same owner'
  }
  $reply = & $cli --socket tcp://127.0.0.1:17777 status --json
  if ($LASTEXITCODE -ne 0) { throw 'Cannot authenticate the 0.0.38 service' }
  $data = ($reply -join [Environment]::NewLine | ConvertFrom-Json).data
  $file = Get-Item -LiteralPath $previousDaemon
  $fingerprint = '{0}:{1}' -f $file.Length, ([DateTimeOffset]$file.LastWriteTimeUtc).ToUnixTimeSeconds()
  if ($data.version -cne '0.0.38' -or $data.daemon_fingerprint -cne $fingerprint -or
      $data.takeover -isnot [bool] -or $data.restore_retry_pending -isnot [bool] -or
      $data.restore_retry_pending -or $null -ne $data.restore_error -or $data.phase -eq 'restore-failed') {
    throw 'Unverified 0.0.38 identity or network restoration'
  }
  return $data
}
function Wait-LegacyState($servicePid, [bool]$enabled) {
  $expected = if ($enabled) { 'running' } else { 'paused' }
  for ($i=0; $i -lt 45; $i++) {
    $state = Read-LegacyStatus $servicePid
    if ($state.phase -eq $expected -and $state.takeover -eq $enabled) { return }
    Start-Sleep -Seconds 1
  }
  throw "0.0.38 did not reach $expected"
}
function Start-Verified($expected,$finish) {
  $path = if ($finish -eq 'upgrade-finish') { $binPath } else { $registered.PathName }
  $null = Read-Registration $path 0
  Start-Service ZNetDaemon -ErrorAction Stop
  (Get-Service ZNetDaemon).WaitForStatus('Running', [TimeSpan]::FromSeconds(45))
  $servicePid = (Read-Registration $path).ProcessId
  for ($i=0;$i -lt 55;$i++) {
    $listener = Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort 17777 -ErrorAction SilentlyContinue
    if ($listener) {
      if (-not $servicePid -or $listener.OwningProcess -ne $servicePid) { throw 'Wrong z-net control listener owner' }
      if ($legacy -and $finish -eq 'upgrade-cancel') {
        Wait-LegacyState $servicePid $candidate.auto_takeover
        return
      }
      $live = Read-Status
      if ($live.pid -ne $servicePid -or $live.launch_mode -ne 'service' -or $live.version -ne $expected -or $live.state -eq 'restore-failed') {
        throw 'Wrong owner, version or failed restoration'
      }
      if ($live.config -ne $candidate.config) { throw 'Running profile changed' }
      if ($live.state -in @('paused','running','offline')) {
        if ($live.state -eq 'offline') { $script:receiptState='pending' }
        if ($legacy -and ($live.auto_takeover -ne $candidate.auto_takeover -or $live.requested -ne $candidate.auto_takeover)) {
          throw 'The new service did not retain the 0.0.38 takeover preference'
        }
        if (!$prepared -and $null -ne $live.handoff) { throw 'Unexpected active handoff' }
        if ($prepared) {
          if ($live.handoff -cne $op) { throw 'Lost handoff before service verification' }
          $receipt = & $cli --socket tcp://127.0.0.1:17777 $finish $op
          if ($LASTEXITCODE -ne 0) { throw 'Unable to verify handoff' }
          $data = $receipt | ConvertFrom-Json
          $expectedState = if ($finish -eq 'upgrade-finish') { 'verified' } else { 'cancelled' }
          if ($data.id -cne $op -or $data.state -cnotin @($expectedState,'pending')) { throw 'Mismatched handoff receipt' }
          if ($data.state -eq 'pending') { $script:receiptState='pending' }
        }
        return
      }
    }
    Start-Sleep -Seconds 1
  }
  throw 'Version and network handshake timed out'
}
function Copy-ProfileFile($source,$destination) {
  $item = Get-Item -LiteralPath $source -Force
  if ($item.PSIsContainer -or $item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe profile file' }
  [IO.File]::WriteAllBytes($destination, [IO.File]::ReadAllBytes($source))
  if ((Read-FileDigest $source) -ne (Read-FileDigest $destination)) { throw 'Profile copy mismatch' }
}
function Import-FirstProfile {
  if (Test-Path -LiteralPath $target) { return }
  $source = $ConfigPath
  if (-not (Test-Path -LiteralPath $source)) { $source = Join-Path $env:APPDATA 'z-net\znet.toml' }
  $new = Join-Path $stage 'znet.toml'
  Copy-ProfileFile $source $new
  $sourceSubs = Join-Path (Split-Path -Parent $source) 'subscriptions'
  $dest = Join-Path $configDir 'subscriptions'
  $cache = Join-Path $stage 'subscriptions'
  if (Test-Path -LiteralPath $sourceSubs) {
    if ((Test-Path -LiteralPath $dest) -or ((Get-Item -LiteralPath $sourceSubs -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Existing or linked subscription cache' }
    Open-ProtectedDirectory $cache $privateAcl
    Get-ChildItem -LiteralPath $sourceSubs -Filter '*.json' -Force -ErrorAction Stop | ForEach-Object {
      Copy-ProfileFile $_.FullName (Join-Path $cache $_.Name)
    }
  }
  $null = Test-Config $daemon $new
  if (Test-Path -LiteralPath $cache) { [IO.Directory]::Move($cache,$dest) }
  try { [IO.File]::Move($new,$target) } catch {
    if ((Test-Path -LiteralPath $dest) -and (Test-Path -LiteralPath $sourceSubs)) { [IO.Directory]::Move($dest,$cache) }
    throw
  }
}
Save-Stage 'preflight'
& (Join-Path $binDir 'easytier-core.exe') --znet-underlay-index 1 --znet-owner-stdin --version
if ($LASTEXITCODE -ne 0) { throw 'Incompatible EasyTier' }
Import-FirstProfile
$candidate = Test-Config $daemon $target
$cliVersion = & $cli --version
if ($LASTEXITCODE -ne 0 -or ($cliVersion -split ' ')[1] -ne $candidate.version) { throw 'Mismatched znet-cli' }
$registered = Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
$script:receiptState='verified'
$wasRunning = $registered -and $registered.State -ne 'Stopped'
$legacy=$false
$legacyPaused=$false
$prepared=$false
$changed=$false
$stopped=$false
$checkedForSwitch=$false
$created=$false
$started=$false
$firewall=@()
$tokenPath = Join-Path $installRoot 'control.token'
$binPath = '"{0}" --service --config "{1}" --socket tcp://127.0.0.1:17777' -f $daemon, $target
if ($registered) {
  if ($registered.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM') -or $registered.StartMode -eq 'Disabled' -or
      $registered.PathName -notmatch '^"([^"]+\\znetd\.exe)" --service --config "([^"]+)" --socket tcp://127\.0\.0\.1:17777$') { throw 'Unexpected service registration' }
  $previousDaemon = [IO.Path]::GetFullPath($Matches[1])
  if ($Matches[2] -ne $target -or -not $previousDaemon.StartsWith(($installRoot+'\bin-'),[StringComparison]::OrdinalIgnoreCase)) { throw 'Unrecognized service owner' }
  $oldBin = Split-Path -Parent $previousDaemon
  $registered | Select-Object -Property @('PathName','StartMode','StartName') | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $stage 'service.json') -Encoding UTF8
  if (!(Test-Path -LiteralPath $tokenPath -PathType Leaf) -or [IO.File]::ReadAllText($tokenPath).Trim() -notmatch '^[0-9a-fA-F]{64}$') { throw 'Missing service credential, repair required' }
  if ((Split-Path -Leaf $oldBin) -notmatch '^bin-[0-9a-f]{32}$' -or (Split-Path -Parent $oldBin) -ne $installRoot) {
    throw 'Untrusted service executable'
  }
  $legacy = Test-LegacyDaemon $previousDaemon $oldBin $wasRunning
  if ($legacy) {
    if ($candidate.strict) { throw '0.0.38 cannot roll back this binding configuration' }
    $previous = @{version='0.0.38'}
    $backup = Join-Path $stage 'legacy.toml'
    Copy-ProfileFile $target $backup
    $legacyHash = Read-FileDigest $backup
  } elseif ($wasRunning) {
    $old = Read-Status
    if ($old.pid -ne $registered.ProcessId -or $old.launch_mode -ne 'service') { throw 'Old service PID mismatch' }
    $previous = Test-Config $previousDaemon $target
    if ($previous.version -ne $old.version -or $previous.strict -ne $candidate.strict) { throw 'Unsafe rollback version' }
  }
}
try {
  if ($legacy -and $wasRunning) {
    Assert-LegacyProfile
    $initial = Read-LegacyStatus $registered.ProcessId
    if ($initial.phase -eq 'running' -and $initial.takeover -and $candidate.auto_takeover) {
      $legacyPaused=$true
      & $cli --socket tcp://127.0.0.1:17777 pause-takeover | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'Failed to pause 0.0.38' }
      Wait-LegacyState $registered.ProcessId $false
    } elseif ($initial.phase -ne 'paused' -or $initial.takeover -or $candidate.auto_takeover) {
      throw 'Pause takeover in the dashboard and verify restoration before upgrading 0.0.38.'
    }
    Assert-LegacyProfile
  } elseif ($wasRunning) {
    $prepared=$true
    $accepted = & $cli --socket tcp://127.0.0.1:17777 upgrade-prepare $op service $candidate.version
    if ($LASTEXITCODE -ne 0 -or ($accepted | ConvertFrom-Json).config -ne $candidate.config) { throw 'Cannot prepare upgrade' }
    for ($i=0;$i -lt 45;$i++) {
      $prior=Read-Status
      if ($prior.pid -ne $registered.ProcessId -or $prior.launch_mode -ne 'service' -or
          $prior.handoff -cne $op -or $prior.config -ne $candidate.config) { throw 'Previous service handoff changed' }
      if ($prior.state -eq 'paused') { break }
      if ($prior.state -eq 'restore-failed') { throw 'Network recovery failed' }
      Start-Sleep -Seconds 1
    }
    if ($prior.state -ne 'paused') { throw 'Network restore timeout' }
  }
  Save-Stage 'stopping'
  if (!$wasRunning) { Assert-ControlPortFree }
  if ($legacy -and $wasRunning) {
    Assert-LegacyProfile
    $ready = Read-LegacyStatus $registered.ProcessId
    if ($ready.phase -ne 'paused' -or $ready.takeover) { throw '0.0.38 resumed before service stop' }
  }
  Stop-Owned (Read-Registration $registered.PathName $registered.ProcessId)
  $stopped=$true
  Assert-ControlPortFree
  & $daemon --recover-network
  if ($LASTEXITCODE -ne 0) { throw 'Outstanding network recovery' }
  $checked=Test-Config $daemon $target
  if ($checked.config -ne $candidate.config) { throw 'Configuration changed' }
  if ($legacy) {
    Assert-LegacyProfile
    if ($checked.auto_takeover -ne $candidate.auto_takeover) { throw 'Takeover preference changed' }
  }
  $checkedForSwitch=$true
  Save-Stage 'registering'
  if ($registered) {
    $changed=$true
    Set-Program $binPath $registered.PathName
  } else {
    if ($AutoStart -eq 'Preserve') { $AutoStart='Automatic' }
    if (!(Test-Path -LiteralPath $tokenPath)) {
      $secret = New-Object byte[] 32
      $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
      try { $rng.GetBytes($secret) } finally { $rng.Dispose() }
      $tokenStage = Join-Path $installRoot ('token-' + $op)
      [IO.File]::WriteAllText($tokenStage, [BitConverter]::ToString($secret).Replace('-', '').ToLowerInvariant())
      [IO.File]::Move($tokenStage, $tokenPath)
    }
    New-Service -Name ZNetDaemon -BinaryPathName $binPath -DisplayName 'z-net daemon' -StartupType $AutoStart | Out-Null
    $created=$true
    & sc.exe failure ZNetDaemon reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to configure service recovery' }
  }
  foreach ($rule in @(
    @{ Name = 'z-net daemon (znetd)'; File = 'znetd.exe' },
    @{ Name = 'z-net EasyTier (easytier-core)'; File = 'easytier-core.exe' }
  )) {
    $program = Join-Path $binDir $rule.File
    $priorRules = @(Get-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue)
    $updated=$false
    foreach ($existing in $priorRules) {
      $filter = $existing | Get-NetFirewallApplicationFilter
      if ($registered -and $filter.Program -eq (Join-Path $oldBin $rule.File)) {
        $firewall+=@{Name=$existing.Name;Previous=$filter.Program}
        $filter | Set-NetFirewallApplicationFilter -Program $program | Out-Null
        $updated=$true
      }
    }
    if (!$updated) {
      $unique = "z-net-$op-$($rule.File)"
      New-NetFirewallRule -Name $unique -DisplayName $rule.Name -Direction Inbound -Action Allow -Program $program -Profile Any | Out-Null
      $firewall+=@{Name=$unique;Previous=$null}
    }
  }
  Save-Stage 'starting'
  $started=$true
  Start-Verified $candidate.version 'upgrade-finish'
} catch {
  # A failed stage write must not prevent rollback of a stopped service.
  try { Save-Stage 'repair-required' } catch { Write-Warning "Could not record failure in $stage" }
  if (!$stopped -and $legacyPaused) {
    # A pause is runtime-only. Restart the same service only if its owner,
    # saved intent and restored network are still confirmed.
    Assert-LegacyProfile
    Wait-LegacyState $registered.ProcessId $false
    Assert-LegacyProfile
    Stop-Owned (Read-Registration $registered.PathName $registered.ProcessId)
    Assert-ControlPortFree
    & $daemon --recover-network
    if ($LASTEXITCODE -ne 0) { throw 'Pending network restoration after legacy pause' }
    Assert-LegacyProfile
    Start-Verified $previous.version 'upgrade-cancel'
    Save-Stage 'rolled-back'
  }
  if (!$stopped -and $prepared) { & $cli --socket tcp://127.0.0.1:17777 upgrade-cancel $op | Out-Null }
  if ($started) {
    Stop-Owned (Read-Registration $binPath)
    Assert-ControlPortFree
    & $daemon --recover-network
    if ($LASTEXITCODE -ne 0) { throw 'Network recovery failed. Keep backups and repair before switching.' }
  }
  foreach ($item in $firewall) {
    if ($item.Previous) { Get-NetFirewallRule -Name $item.Name | Get-NetFirewallApplicationFilter | Set-NetFirewallApplicationFilter -Program $item.Previous | Out-Null }
    else { Remove-NetFirewallRule -Name $item.Name }
  }
  if ($changed -or ($checkedForSwitch -and $wasRunning)) {
    if ($legacy) {
      Assert-LegacyProfile
    } elseif ($wasRunning) {
      $rollback = Test-Config $previousDaemon $target
      if ($rollback.config -ne $candidate.config) { throw 'Profile changed, repair required' }
    }
    if ($changed) {
      # CIM may reject Change without updating the original registration.
      $current = Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
      if ($current.PathName -cne $registered.PathName) {
        Set-Program $registered.PathName $binPath
      } else {
        $null = Read-Registration $registered.PathName 0
      }
    }
    if ($wasRunning) { Start-Verified $previous.version 'upgrade-cancel' }
    Save-Stage 'rolled-back'
  }
  if ($created) {
    $null = Read-Registration $binPath 0
    & sc.exe delete ZNetDaemon | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'New service cleanup failed' }
  }
  throw
}
# Acknowledgement closes the handoff. A logging failure after this point
# cannot safely be treated as a failed service replacement.
Save-Stage $script:receiptState
Write-Host "ZNetDaemon $($candidate.version) $script:receiptState. Retained backup: $stage"

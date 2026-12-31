#Requires -RunAsAdministrator
<# Install or replace the SYSTEM daemon. Run from an elevated PowerShell.
   The first install imports the legacy ProgramData config when present. #>
[CmdletBinding()]
param(
  [string]$DistDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\z-net-windows-x64'),
  [string]$ConfigPath = 'C:\ProgramData\z-net\znet.toml',
  [ValidateSet('Automatic','Manual','Preserve')][string]$AutoStart='Preserve',
  [switch]$StartOnly,
  [switch]$RepairOnly,
  [ValidateSet('Status','Start','Stop','Restart','Enable','Disable','Apply','Recover')][string]$Maintenance,
  [ValidatePattern('^(none|[0-9a-f]{32})$')][string]$ParentOperation='none',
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

function Open-ProtectedDirectory($path, $security, [switch]$VerifyOnly) {
  if (-not (Test-Path -LiteralPath $path)) {
    if ($VerifyOnly) { throw 'Missing protected directory' }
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
    if ($VerifyOnly) { throw "Unexpected backup ACL at $path" }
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
# A changed operator must not rewrite the existing profile ACL before
# enrollment is checked. Only a first install or pre-maintenance migration
# can adopt the administrator-approved desktop SID.
$verifyInstall=$RepairOnly -or [bool]$Maintenance -or
  [bool](Get-CimInstance Win32_Service -Filter "Name='ZNetMaintenance'" -ErrorAction Stop)
Open-ProtectedDirectory $installRoot $installAcl -VerifyOnly:$verifyInstall
$configDir = Join-Path $installRoot 'config'
Open-ProtectedDirectory $configDir $installAcl -VerifyOnly:$verifyInstall
# Held until the elevated script exits, including recovery. Process exit releases it.
$lease = [IO.File]::Open((Join-Path $installRoot 'service.lock'),'OpenOrCreate','ReadWrite','None')
$target = Join-Path $configDir 'znet.toml'
$binDir = Join-Path $installRoot ('bin-' + [Guid]::NewGuid().ToString('N'))
function Remove-PreflightCopies($bin,$backup) {
  # This new GUID directory was never registered. Keep all previous bins.
  foreach ($name in @('znetd.exe','znet-cli.exe','wintun.dll','easytier-core.exe','easytier-cli.exe','Packet.dll')) {
    Remove-Item -LiteralPath (Join-Path $bin $name) -ErrorAction SilentlyContinue
  }
  # No recursive removal. Only remove empty directories created for this probe.
  try { [IO.Directory]::Delete($bin) } catch { }
  if ($backup) {
    foreach ($name in @('phase','phase.new','service.json')) {
      Remove-Item -LiteralPath (Join-Path $backup $name) -ErrorAction SilentlyContinue
    }
    try { [IO.Directory]::Delete($backup) } catch { }
  }
}
$scratchBin=$scratchStage=$null
# Only recovery uses disposable copies. Resume-ServiceUpgrade uses a
# different, protected $stage and must never delete the original operation.
trap {
  # Return a location without publishing command text, arguments or profile data.
  if ($Maintenance) { [Console]::Error.WriteLine("ZNET_SCRIPT_LINE=" + [int]$_.InvocationInfo.ScriptLineNumber) }
  if ($scratchBin) { Remove-PreflightCopies $scratchBin $scratchStage }
  break
}
function Save-Record($name,$value) {
  $file = Join-Path $stage $name
  [IO.File]::WriteAllText("$file.new",$value,[Text.Encoding]::UTF8)
  if ([IO.File]::Exists($file)) { [IO.File]::Replace("$file.new",$file,"$file.previous") }
  else { [IO.File]::Move("$file.new",$file) }
}
function Save-Switch {
  Save-Record 'switch.json' (@{path=$binPath;firewall=$firewall;wasRunning=$wasRunning
    parent=$ParentOperation;files=$serviceDigests
    original=[bool]$registered;config=$candidate.config;version=$candidate.version
    oldVersion=$previous.version;oldDigest=$previousDigest;digest=$candidateDigest;legacy=$legacy;legacyHash=$legacyHash} | ConvertTo-Json -Depth 4)
}
function Save-Stage($phase) {
  Save-Record 'phase' $phase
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
function Assert-RepairJob($live,$exe) {
  if (!$candidate.handoff_present -and !$candidate.rollback_id) { throw 'No interrupted upgrade. Service unchanged.' }
  if (!$live -or $live.State -ne 'Running' -or !$live.ProcessId -or
      (Get-Process -Id $live.ProcessId -ErrorAction Stop).Path -ne $exe) { throw 'Unverified service process' }
  $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object {
    $_.LocalPort -eq 17777 -and $_.LocalAddress -in @('127.0.0.1','0.0.0.0','::','::ffff:127.0.0.1')
  })
  if ($listeners.Count -gt 1 -or ($listeners.Count -and $listeners[0].OwningProcess -ne $live.ProcessId)) {
    throw 'Unverified service listener'
  }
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
      if ($RepairOnly) {
        $expectedProgram=$registered.PathName.Split('"')[1]
        Assert-RepairJob (Read-Registration $registered.PathName $oldPid) $expectedProgram
      }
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
Assert-NoManagedProcess
}
function Assert-NoManagedProcess {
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
function Start-Verified($expected,$finish,$alreadyRunning=$false) {
  $path = if ($finish -eq 'upgrade-finish') { $binPath } else { $registered.PathName }
  if (!$alreadyRunning) {
    $null = Read-Registration $path 0
    Start-Service ZNetDaemon -ErrorAction Stop
  }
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
      if ($finish -eq 'ordinary-start' -and $live.service_protocol -eq 2 -and
          $live.service_ready -eq $true -and $live.instance_id -and !$live.handoff) { return }
      if ($live.state -in @('paused','running','offline')) {
        if ($live.state -eq 'offline') { $script:receiptState='pending' }
        if ($candidate.service_protocol -eq 2 -and $finish -eq 'upgrade-finish') {
          if (!$live.instance_id -or (!$alreadyRunning -and $old -and $live.instance_id -eq $old.instance_id) -or
              $live.service_protocol -ne 2 -or $live.state -ne 'paused' -or $live.requested -ne $false) {
            throw 'The candidate must be paused before acknowledging service readiness'
          }
        } elseif ($legacy -and ($live.auto_takeover -ne $candidate.auto_takeover -or $live.requested -ne $candidate.auto_takeover)) {
          throw 'The new service did not retain the 0.0.38 takeover preference'
        }
        if (!$prepared -and $null -ne $live.handoff) { throw 'Unexpected active handoff' }
        if ($prepared) {
          if ($live.handoff -cne $op) { throw 'Lost handoff before service verification' }
          $receipt = & $cli --socket tcp://127.0.0.1:17777 $finish $op
          if ($LASTEXITCODE -ne 0) { throw 'Unable to verify handoff' }
          $data = $receipt | ConvertFrom-Json
          $expectedState = if ($finish -eq 'upgrade-finish') { 'verified' } else { 'cancelled' }
          if ($data.id -cne $op -or -not (@($expectedState,'pending') -ccontains $data.state)) { throw 'Mismatched handoff receipt' }
          if ($data.state -eq 'pending') { $script:receiptState='pending' }
        }
        return
      }
    }
    Start-Sleep -Seconds 1
  }
  throw 'Service control handshake timed out. Check SCM, credentials and configuration.'
}
function Copy-ProfileFile($source,$destination) {
  $item = Get-Item -LiteralPath $source -Force
  if ($item.PSIsContainer -or $item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe profile file' }
  [IO.File]::WriteAllBytes($destination, [IO.File]::ReadAllBytes($source))
  if ((Read-FileDigest $source) -ne (Read-FileDigest $destination)) { throw 'Profile copy mismatch' }
}
function Get-CacheManifest($path) {
  Open-ProtectedDirectory $path $privateAcl -VerifyOnly
  Get-ChildItem -LiteralPath $path -Force -ErrorAction Stop | Sort-Object Name | ForEach-Object {
    if ($_.PSIsContainer -or $_.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected cache entry' }
    (Read-FileDigest $_.FullName) + ' ' + $_.Name
  }
}
function Publish-Profile($new) { [IO.File]::Move($new,$target) }
function Import-FirstProfile {
  if (Test-Path -LiteralPath $target) { return }
  $pending=Join-Path $configDir '.pending-import'
  $dest=Join-Path $configDir 'subscriptions'
  if (!(Test-Path -LiteralPath $pending)) {
    $source = $ConfigPath
    if (-not (Test-Path -LiteralPath $source)) { $source = Join-Path $env:APPDATA 'z-net\znet.toml' }
    $import=Join-Path $stage 'import'
    Open-ProtectedDirectory $import $privateAcl
    $new=Join-Path $import 'znet.toml'
    Copy-ProfileFile $source $new
    $sourceSubs=Join-Path (Split-Path -Parent $source) 'subscriptions'
    $cache=Join-Path $import 'subscriptions'
    if (Test-Path -LiteralPath $sourceSubs) {
      if ((Get-Item -LiteralPath $sourceSubs -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked subscription cache' }
      Open-ProtectedDirectory $cache $privateAcl
      Get-ChildItem -LiteralPath $sourceSubs -Filter '*.json' -Force -ErrorAction Stop | ForEach-Object {
        Copy-ProfileFile $_.FullName (Join-Path $cache $_.Name)
      }
      [IO.File]::WriteAllText((Join-Path $import 'manifest'),(@(Get-CacheManifest $cache) -join "`n"))
    }
    $null=Test-Config $daemon $new
    # A v0.0.45 import could leave only the final cache. Adopt it only
    # after comparing every regular file against this new private snapshot.
    if (Test-Path -LiteralPath $dest) {
      $expected=Join-Path $import 'manifest'
      if (!(Test-Path -LiteralPath $expected) -or [IO.File]::ReadAllText($expected) -cne (@(Get-CacheManifest $dest) -join "`n")) {
        throw 'Existing subscription cache differs'
      }
      [IO.Directory]::Move($cache,(Join-Path $stage 'imported-cache'))
    }
    [IO.Directory]::Move($import,$pending)
  }
  Open-ProtectedDirectory $pending $privateAcl -VerifyOnly
  $new=Join-Path $pending 'znet.toml'
  $null=Test-Config $daemon $new
  $cache=Join-Path $pending 'subscriptions'
  $manifest=Join-Path $pending 'manifest'
  if (Test-Path -LiteralPath $manifest) {
    if (Test-Path -LiteralPath $cache) { [IO.Directory]::Move($cache,$dest) }
    if ([IO.File]::ReadAllText($manifest) -cne (@(Get-CacheManifest $dest) -join "`n")) { throw 'Imported cache changed' }
  } elseif (Test-Path -LiteralPath $dest) { throw 'Unexpected subscription cache' }
  Publish-Profile $new
  [IO.File]::Delete($manifest)
  [IO.Directory]::Delete($pending)
}
# Resume only the registered bin directory from a protected operation.
function Restore-Firewall($changes) {
  foreach ($item in $changes) {
    $rule=Get-NetFirewallRule -Name $item.Name -ErrorAction SilentlyContinue
    if (!$rule -and !$item.Previous) { continue }
    if (!$rule) { throw 'Original firewall rule disappeared. Preserve backup for repair.' }
    $filter=$rule | Get-NetFirewallApplicationFilter
    if ($item.Previous -and $filter.Program -eq $item.Previous) { continue }
    if ($filter.Program -ne $item.Program) { throw 'Firewall ownership changed. Preserve external rule.' }
    if ($item.Previous) { $filter | Set-NetFirewallApplicationFilter -Program $item.Previous | Out-Null }
    else { Remove-NetFirewallRule -Name $item.Name }
  }
}
function Test-Committed {
  & $daemon --service-receipt $target $op | Out-Null
  if ($LASTEXITCODE -eq 0) { return $true }
  if ($LASTEXITCODE -ne 1) { throw 'Cannot read commit receipt. Preserve the service and backup.' }
  return $false
}
function Remove-CandidateService {
  $null=Read-Registration $binPath 0
  & sc.exe delete ZNetDaemon | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'New service cleanup failed' }
}
# Shared by normal failures and resumed rollbacks. $registered always means
# the pre-upgrade registration, including its original running state.
function Undo-ServiceUpgrade {
  $live=Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
  $replacement=$live -and $live.PathName -ceq $binPath
  if ($replacement) {
    Stop-Owned (Read-Registration $binPath $live.ProcessId)
  } elseif ($registered) {
    $live=Read-Registration $registered.PathName
  } elseif ($live) { throw 'Foreign service registration during rollback' }
  $alreadyRestored=$registered -and !$replacement -and $live.ProcessId
  if (!$alreadyRestored) {
    Assert-ControlPortFree
    & $daemon --rollback-service $target $op
    if ($LASTEXITCODE -ne 0) { throw 'Cannot confirm rollback ownership or network restoration' }
  } elseif (!$candidate.rollback_id -or $candidate.handoff_present) {
    throw 'Unexpected running service during rollback'
  }
  $prepared=$false
  $v1=$false
  if ($registered) {
    if ($previousDigest -and (Read-FileDigest $previousDaemon) -ne $previousDigest) { throw 'Backup executable changed' }
    if ($legacy) { Assert-LegacyProfile }
    elseif ($wasRunning) {
      $originalInfo=Test-Config $previousDaemon $target
      if ($originalInfo.config -ne $candidate.config) { throw 'Profile changed' }
      $v1=!$originalInfo.service_protocol
      # A v1 service will accept writes immediately, including on SCM auto-start.
      if ($v1) { Restore-Firewall $firewall }
    }
    if ($replacement) { Set-Program $registered.PathName $binPath }
  } elseif ($replacement) { Remove-CandidateService }
  # An unrelated firewall edit must not strand the original service offline.
  $firewallError=$null
  if (!$v1) {
    try { Restore-Firewall $firewall } catch { $firewallError=$_ }
  }
  if ($wasRunning) { Start-Verified $previous.version 'upgrade-cancel' ([bool]$alreadyRestored) }
  if ($firewallError) { throw $firewallError }
  Save-Stage 'rolled-back'
  & $daemon --end-rollback $target $op
  if ($LASTEXITCODE -ne 0) { throw 'Rollback completion not confirmed. Retry repair.' }
}
# v0.0.45 wrote service.json and phase, but no switch.json. Build a
# rollback-only record after checking the old and registered programs.
function Import-V045Switch {
  if (!$candidate.handoff_present -or !$registered -or $marker.target -ne '0.0.45' -or
      !$marker.owner -or $marker.owner -eq 'installer' -or !$marker.version) { throw 'Missing service switch record' }
  $prior=Get-Content -LiteralPath (Join-Path $stage 'service.json') -Raw | ConvertFrom-Json
  if ($prior.StartName -ne $registered.StartName -or $registered.StartMode -notin @('Auto','Manual') -or
      $prior.PathName -notmatch '^"([^"]+\\znetd\.exe)" --service --config "([^"]+)" --socket tcp://127\.0\.0\.1:17777$' -or
      $Matches[2] -ne $target) { throw 'Unexpected historical registration' }
  $original=$Matches[1]
  $folder=Split-Path -Parent $original
  if ([IO.Path]::GetFullPath($original) -cne $original -or (Split-Path -Parent $folder) -ne $installRoot -or
      (Split-Path -Leaf $folder) -notmatch '^bin-[0-9a-f]{32}$') { throw 'Invalid historical service path' }
  $changed=$prior.PathName -cne $registered.PathName
  $rules=@()
  foreach ($exe in @($original,$previousDaemon)) {
    $dir=Split-Path -Parent $exe
    Open-ProtectedDirectory $dir $installAcl -VerifyOnly
    if ((Get-Item -LiteralPath $exe -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked service binary' }
    $info=Test-Config $exe $target
    $expected=if ($exe -eq $original) { $marker.version } else { $marker.target }
    if ($info.config -ne $marker.config -or $info.version -ne $expected -or $info.service_protocol) { throw 'Unverified historical service' }
  }
  $path=$null
  if ($changed) {
    $path=$registered.PathName
    foreach ($rule in @(@{Name='z-net daemon (znetd)';File='znetd.exe'},
                        @{Name='z-net EasyTier (easytier-core)';File='easytier-core.exe'})) {
      $program=Join-Path $oldBin $rule.File
      foreach ($existing in @(Get-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue)) {
        if (($existing | Get-NetFirewallApplicationFilter).Program -ne $program) { continue }
        $previousProgram=if ($existing.Name -ne "z-net-$op-$($rule.File)") { Join-Path $folder $rule.File }
        $rules+=@{Name=$existing.Name;Program=$program;Previous=$previousProgram}
      }
    }
  }
  Save-Record 'switch.json' (@{historical=$true;original=$true;wasRunning=$true;path=$path
    config=$marker.config;version=$marker.target;oldVersion=$marker.version;firewall=$rules
    oldDigest=(Read-FileDigest $original);digest=(Read-FileDigest $previousDaemon)} | ConvertTo-Json -Depth 4)
}
function Stop-InterruptedOriginal($live) {
  $owner=$null
  for ($i=0;$i -lt 45;$i++) {
    $null=Read-Registration $live.PathName $live.ProcessId
    $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object {
      $_.LocalAddress -eq '127.0.0.1' -and $_.LocalPort -eq 17777
    })
    if (!$listeners.Count) { throw 'Previous service is unreachable. Stop it normally and retry repair.' }
    if ($listeners.Count -ne 1 -or $listeners[0].OwningProcess -ne $live.ProcessId) { throw 'Previous listener changed' }
    $old=Read-Status
    if (!$old.instance_id -or ($owner -and $old.instance_id -cne $owner) -or $old.pid -ne $live.ProcessId -or
        $old.config -ne $candidate.config -or $old.version -ne $marker.version -or $old.version -ne $previous.version -or
        $old.launch_mode -ne 'service' -or $old.state -eq 'restore-failed') { throw 'Previous service changed' }
    $owner=$old.instance_id
    if ($old.service_protocol -eq 2) {
      # A v2 service must report its active handoff even after ten minutes.
      if ($old.handoff -cne $op -or $old.state -ne 'paused') { throw 'Previous handoff changed' }
      if ($candidate.rollback_id) {
        # Only offline recovery may remove the remaining handoff.
        Stop-Owned (Read-Registration $live.PathName $live.ProcessId)
        return
      }
      & $cli --socket tcp://127.0.0.1:17777 upgrade-cancel $op | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'Cannot cancel interrupted transfer' }
      Save-Stage 'cancelled'
      throw 'Interrupted transfer cancelled. Original service retained. Retry the upgrade.'
    }
    if ($old.service_protocol -or ($old.handoff -cne $op -and
        ($old.PSObject.Properties.Name -notcontains 'handoff' -or $null -ne $old.handoff -or $candidate.handoff_expired -ne $true))) { throw 'Previous handoff changed' }
    if ($old.state -eq 'paused' -and $old.auto_takeover -eq $false -and $old.requested -eq $false) {
      Stop-Owned (Read-Registration $live.PathName $live.ProcessId)
      return
    }
    if (!$i) {
      & $cli --socket tcp://127.0.0.1:17777 disable-takeover | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'Cannot persist recovery pause' }
    }
    Start-Sleep -Seconds 1
  }
  throw 'Cannot confirm network restoration before rollback'
}
function Resume-ServiceUpgrade {
  $op=$candidate.rollback_id
  $binding=if ($candidate.rollback_config) { $candidate.rollback_config } else { $candidate.config }
  if ($candidate.handoff_present) {
    $marker=Get-Content -LiteralPath "$target.handoff-v1.json" -Raw | ConvertFrom-Json
    if (($op -and $marker.id -cne $op) -or $marker.mode -ne 'service' -or $marker.config -ne $binding) {
      throw 'Interrupted handoff owner or profile mismatch'
    }
    $op=$marker.id
  }
  if ($op -notmatch '^[a-f0-9]{32}$') { throw 'Invalid interrupted operation' }
  $stage=Join-Path $installRoot ("restore-" + $op)
  if (!(Test-Path -LiteralPath $stage -PathType Container)) { throw 'Missing protected service backup' }
  Open-ProtectedDirectory $stage $privateAcl -VerifyOnly
  if (!(Test-Path -LiteralPath (Join-Path $stage 'switch.json'))) { Import-V045Switch }
  $phase=[IO.File]::ReadAllText((Join-Path $stage 'phase'))
  $saved=Get-Content -LiteralPath (Join-Path $stage 'switch.json') -Raw | ConvertFrom-Json
  if ($candidate.handoff_present -and $saved.version -ne $marker.target) { throw 'Unexpected backup profile or version' }
  if ($Maintenance -and $saved.parent -and $saved.parent -cne 'none' -and $saved.parent -cne $ParentOperation) {
    throw 'Maintenance operation mismatch'
  }
  $binPath=$saved.path
  $live=$registered
  if ($candidate.stop_requested -and !$StartOnly -and $live.ProcessId) {
    throw 'A stopped service was reloaded. Stop it before explicitly starting verification.'
  }
  $isNew=$live -and $live.PathName -ceq $binPath
  if ($isNew -and (Read-FileDigest $previousDaemon) -ne $saved.digest) { throw 'Candidate executable changed' }
  $registered=$null
  if ($saved.original) {
    $registered=Get-Content -LiteralPath (Join-Path $stage 'service.json') -Raw | ConvertFrom-Json
    if (!$live -or $registered.StartName -ne $live.StartName -or $live.StartMode -notin @('Auto','Manual') -or
        (!$isNew -and $registered.PathName -cne $live.PathName) -or
        $registered.PathName -notmatch '^"([^"]+\\znetd\.exe)" --service --config "([^"]+)" --socket tcp://127\.0\.0\.1:17777$' -or
        $Matches[2] -ne $target -or (Split-Path -Parent (Split-Path -Parent $Matches[1])) -ne $installRoot -or
        (Split-Path -Leaf (Split-Path -Parent $Matches[1])) -notmatch '^bin-[0-9a-f]{32}$') { throw 'Unexpected backup registration' }
    $previousDaemon=$registered.PathName.Split('"')[1]
  } elseif ($live -and !$isNew) { throw 'Unexpected service during first installation' }
  $previousDigest=$saved.oldDigest
  $previous=@{version=$saved.oldVersion}
  $legacy=$saved.legacy
  $legacyHash=$saved.legacyHash
  $firewall=$saved.firewall
  $wasRunning=$saved.wasRunning -and !$candidate.stop_requested
  # Original registration and v1 receipt prove that only the restart/ack
  # remains. The old process may have already saved a new, valid profile.
  if ($candidate.rollback_id -and !$candidate.handoff_present -and $candidate.rollback_v1_config -and
      !$isNew -and $registered -and $saved.wasRunning -and !$legacy) {
    if ($candidate.rollback_v1_config -cne $saved.config -or
        (Read-FileDigest $previousDaemon) -ne $previousDigest) { throw 'Unverified restored service' }
    $info=Test-Config $previousDaemon $target
    if ($info.service_protocol -or $info.version -ne $previous.version -or !$info.config -or
        $info.config -cne $candidate.config) { throw 'Restored profile mismatch' }
    $null=Read-Registration $registered.PathName $live.ProcessId
    if (!$live.ProcessId) {
      Assert-ControlPortFree
      & $daemon --recover-network
      if ($LASTEXITCODE) { throw 'Pending network restoration' }
    }
    $prepared=$false
    if ($wasRunning -or $live.ProcessId) { Start-Verified $previous.version 'upgrade-cancel' ([bool]$live.ProcessId) }
    Save-Stage 'rolled-back'
    & $daemon --end-rollback $target $op
    if ($LASTEXITCODE) { throw 'Rollback completion not confirmed. Retry repair.' }
    throw 'Interrupted upgrade rolled back. Retry the upgrade.'
  }
  if ($saved.config -ne $binding) { throw 'Unexpected backup profile or version' }
  $prepared=$true
  if (!$isNew -and $live.ProcessId -and $candidate.handoff_present) {
    if ((Read-FileDigest $previousDaemon) -ne $previousDigest) { throw 'Backup executable changed' }
    Stop-InterruptedOriginal $live
  }
  if ($saved.historical -or !$isNew -or $candidate.rollback_id -or $phase -notin @('pending-start','starting') -or $saved.version -ne $candidate.version) {
    Undo-ServiceUpgrade
    throw 'Interrupted upgrade rolled back. Retry the upgrade.'
  }
  if ($Maintenance) {
    $installed=Get-ServiceDigests $oldBin
    foreach ($name in $installed.Keys) {
      if ($installed[$name] -cne $saved.files.$name) { throw 'Pending service files do not match the protected operation' }
    }
  }
  foreach ($name in @('znetd.exe','znet-cli.exe','wintun.dll','easytier-core.exe','easytier-cli.exe','Packet.dll')) {
    if ((Read-FileDigest (Join-Path $oldBin $name)) -ne (Read-FileDigest (Join-Path $binDir $name))) {
      throw 'Staged service files differ from this package'
    }
  }
  if (!$live.ProcessId) {
    if (!$StartOnly -and ($phase -eq 'pending-start' -or $candidate.stop_requested)) { Write-Host 'Files updated. Verification pending start.'; return }
    Assert-ControlPortFree
    & $daemon --verify-service $target $op
    if ($LASTEXITCODE -ne 0) { throw 'Cannot verify previous network restoration' }
  }
  try {
    Start-Verified $candidate.version 'upgrade-finish' ([bool]$live.ProcessId)
  } catch {
    if (Test-Committed) { Save-Stage 'verified'; return }
    Save-Stage 'repair-required'
    Undo-ServiceUpgrade
    throw
  }
  Save-Stage $script:receiptState
}

# The elevated, administrator-approved installation is the only place that
# can enroll the local operator and publish the maintenance binary. Normal
# signed updates contain neither a script nor a replacement maintainer.
$maintenanceDir=Join-Path $installRoot 'maintenance'
$maintainer=Join-Path $maintenanceDir 'znet-maintainer.exe'
$sidFile=Join-Path $maintenanceDir 'control.sid'
$maintenancePath='"{0}" --serve' -f $maintainer
function Read-MaintenanceRegistration {
  $reg=Get-CimInstance Win32_Service -Filter "Name='ZNetMaintenance'" -ErrorAction Stop
  if ($reg -and ($reg.PathName -cne $maintenancePath -or $reg.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM') -or
      $reg.StartMode -ne 'Manual' -or $reg.ServiceType -ne 'Own Process')) { throw 'Unexpected maintenance registration or policy' }
  return $reg
}
function Register-Maintenance {
  $source=Join-Path $DistDir 'znet-maintainer.exe'
  if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw 'Missing znet-maintainer in installation package' }
  $prior=Read-MaintenanceRegistration
  Open-ProtectedDirectory $maintenanceDir $privateAcl -VerifyOnly:(Test-Path -LiteralPath $maintenanceDir)
  if ($prior -and (!(Test-Path -LiteralPath $sidFile) -or [IO.File]::ReadAllText($sidFile) -cne $userSid.Value)) {
    throw 'Different maintenance owner. Remove the existing registration first.'
  }
  $probe=Join-Path $maintenanceDir ("candidate-$op.exe")
  $backup=Join-Path $maintenanceDir ("previous-$op.exe")
  $created=$false
  $replaced=$false
  $oldSid=$null
  if ([IO.File]::Exists($sidFile)) { $oldSid=[IO.File]::ReadAllText($sidFile) }
  try {
    Copy-ProfileFile $source $probe
    $signature=& $probe --version
    if ($LASTEXITCODE -ne 0 -or $signature -cne "znet-maintainer $($candidate.version)") {
      throw 'Incompatible maintenance component'
    }
    if (![IO.File]::Exists($maintainer)) {
      [IO.File]::Move($probe,$maintainer)
      $replaced=$true
    } elseif ((Read-FileDigest $maintainer) -ne (Read-FileDigest $probe)) {
      if ($prior -and $prior.State -ne 'Stopped') { throw 'Maintenance still running. Retry after it exits.' }
      [IO.File]::Replace($probe,$maintainer,$backup)
      $replaced=$true
    }
    if ($oldSid -cne $userSid.Value) {
      [IO.File]::WriteAllText($sidFile,$userSid.Value,[Text.UTF8Encoding]::new($false))
    }
    if (!$prior) {
      New-Service -Name ZNetMaintenance -BinaryPathName $maintenancePath -DisplayName 'z-net maintenance' -StartupType Manual | Out-Null
      $created=$true
    }
    if (!(Read-MaintenanceRegistration)) { throw 'Maintenance registration was not saved' }
    # CC query configuration, LC query status, RP start. No stop, config
    # writes, DACL edits or access to ZNetDaemon itself.
    $rights="D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCRP;;;$($userSid.Value))"
    & "$env:SystemRoot\System32\sc.exe" sdset ZNetMaintenance $rights | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not grant maintenance start and query access' }
  } catch {
    if ($created -and (Read-MaintenanceRegistration)) {
      & "$env:SystemRoot\System32\sc.exe" delete ZNetMaintenance | Out-Null
      if ($LASTEXITCODE) { throw 'Cannot revoke incomplete maintenance registration' }
    }
    if ($replaced) {
      if ([IO.File]::Exists($backup)) { [IO.File]::Replace($backup,$maintainer,$probe) }
      else { [IO.File]::Delete($maintainer) }
    }
    if ($null -eq $oldSid) { [IO.File]::Delete($sidFile) }
    else { [IO.File]::WriteAllText($sidFile,$oldSid,[Text.UTF8Encoding]::new($false)) }
    throw
  } finally { [IO.File]::Delete($probe) }
}

function Get-ServiceDigests($directory) {
  $digests=@{}
  foreach ($name in @('znetd.exe','znet-cli.exe','wintun.dll','easytier-core.exe','easytier-cli.exe','Packet.dll')) {
    $file=Join-Path $directory $name
    if ((Get-Item -LiteralPath $file -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked service file' }
    $digests[$name]=Read-FileDigest $file
  }
  return $digests
}
function Assert-NewerService([string]$installed,[string]$proposed) {
  # Validate both stable SemVer strings before discarding build metadata.
  # Compare as decimal strings like znet-updater, without System.Version's Int32 limit.
  $stable='\A(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?\z'
  if ($installed -cnotmatch $stable -or $proposed -cnotmatch $stable) { throw 'ZNET_VERSION_REJECTED' }
  $oldParts=$installed.Split('+')[0].Split('.')
  $newParts=$proposed.Split('+')[0].Split('.')
  for ($part=0;$part -lt 3;$part++) {
    $order=$newParts[$part].Length.CompareTo($oldParts[$part].Length)
    if (!$order) { $order=[string]::CompareOrdinal($newParts[$part],$oldParts[$part]) }
    if ($order -gt 0) { return }
    if ($order -lt 0) { break }
  }
  throw 'ZNET_VERSION_REJECTED'
}
function Read-ManagedDaemon {
  $live=Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
  if (!$live -or $live.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM') -or
      $live.State -notin @('Running','Stopped') -or $live.StartMode -notin @('Auto','Manual') -or
      $live.PathName -cnotmatch '^"([^"]+\\znetd\.exe)" --service --config "([^"]+)" --socket tcp://127\.0\.0\.1:17777$' -or
      $Matches[2] -cne $target) { throw 'Unexpected managed service or system policy' }
  $exe=$Matches[1]
  $folder=Split-Path -Parent $exe
  if ([IO.Path]::GetFullPath($exe) -cne $exe -or (Split-Path -Parent $folder) -cne $installRoot -or
      (Split-Path -Leaf $folder) -cnotmatch '^bin-[0-9a-f]{32}$') { throw 'Unexpected managed service path' }
  Open-ProtectedDirectory $folder $installAcl -VerifyOnly
  if ((Get-Item -LiteralPath $exe -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked service executable' }
  if ($live.State -eq 'Running') {
    if (!$live.ProcessId -or (Get-Process -Id $live.ProcessId -ErrorAction Stop).Path -ne $exe) { throw 'Unverified managed service PID' }
  } else {
    if ($live.ProcessId) { throw 'Unexpected process in stopped service' }
    Assert-ControlPortFree
    $null=Read-Registration $live.PathName 0
    Assert-NoManagedProcess
  }
  $info=Test-Config $exe $target
  if ($info.service_protocol -ne 2 -or !$info.version) { throw 'Migration required before local maintenance' }
  $pending=$false
  $interrupted=$info.handoff_present -or $info.rollback_id
  if ($info.handoff_present -and !$info.rollback_id -and !$live.ProcessId) {
    $marker=Get-Content -LiteralPath "$target.handoff-v1.json" -Raw | ConvertFrom-Json
    if ($marker.id -cnotmatch '^[0-9a-f]{32}$' -or $marker.mode -ne 'service') { throw 'Invalid active service operation' }
    $journal=Join-Path $installRoot ("restore-"+$marker.id)
    Open-ProtectedDirectory $journal $privateAcl -VerifyOnly
    $saved=Get-Content -LiteralPath (Join-Path $journal 'switch.json') -Raw | ConvertFrom-Json
    $phase=[IO.File]::ReadAllText((Join-Path $journal 'phase'))
    # An explicit stop can interrupt first-start verification. Keep it
    # stopped through recovery, then allow only an explicit Start to resume.
    $pending=(($phase -eq 'pending-start' -or ($phase -eq 'starting' -and $info.stop_requested)) -and
      $saved.path -ceq $live.PathName -and $saved.version -ceq $info.version -and
      $saved.digest -ceq (Read-FileDigest $exe) -and $marker.target -ceq $info.version)
  }
  return @{live=$live;exe=$exe;folder=$folder;info=$info;pending=$pending;interrupted=$interrupted}
}
function Write-MaintenanceResult {
  $state=Read-ManagedDaemon
  if ($state.interrupted -and !$state.pending) { throw 'ZNET_RECOVERY_REQUIRED' }
  if ($state.live.ProcessId) {
    $control=Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort 17777 -ErrorAction Stop
    if (@($control).Count -ne 1 -or $control.OwningProcess -ne $state.live.ProcessId) { throw 'Unverified managed listener' }
    $cli=Join-Path $state.folder 'znet-cli.exe'
    $active=Read-Status
    if ($active.pid -ne $state.live.ProcessId -or $active.version -cne $state.info.version -or
        $active.launch_mode -cne 'service' -or $active.config -cne $state.info.config -or !$active.instance_id -or
        $active.service_protocol -ne 2 -or $active.service_ready -ne $true -or $active.handoff) {
      throw 'Unverified managed service control endpoint'
    }
    $null=Read-Registration $state.live.PathName $state.live.ProcessId
  }
  $reply=@{version=$state.info.version;running=($state.live.State -eq 'Running')
    auto_start=($state.live.StartMode -eq 'Auto');pending_start=[bool]$state.pending}
  Write-Output ('ZNET_STATUS='+($reply | ConvertTo-Json -Compress))
}
function Invoke-ManagedAction($current) {
  $registered=$current.live
  $candidate=$current.info
  $daemon=$previousDaemon=$current.exe
  $binDir=$oldBin=$current.folder
  $cli=Join-Path $binDir 'znet-cli.exe'
  $prepared=$legacy=$false
  $script:receiptState='verified'
  $null=Read-Registration $registered.PathName $registered.ProcessId
  if ($Maintenance -eq 'Stop') {
    $decision=& $daemon --record-service-stop $target
    if ($LASTEXITCODE -or $decision -notin @('pending','idle')) { throw 'Cannot record service stop' }
    Stop-Owned (Read-Registration $registered.PathName $registered.ProcessId)
    Assert-ControlPortFree
    & $daemon --recover-network
    if ($LASTEXITCODE) { throw 'Network restoration pending after service stop' }
    return
  }
  if ($Maintenance -in @('Enable','Disable')) {
    $mode=if ($Maintenance -eq 'Enable') { 'Automatic' } else { 'Manual' }
    $expected=if ($Maintenance -eq 'Enable') { 'Auto' } else { 'Manual' }
    Set-Service -Name ZNetDaemon -StartupType $mode -ErrorAction Stop
    $after=Read-Registration $registered.PathName $registered.ProcessId
    if ($after.StartMode -ne $expected) { throw 'Startup preference not applied' }
    return
  }
  if ($current.interrupted) {
    if ($Maintenance -eq 'Start' -and $current.pending) { $StartOnly=$true }
    elseif ($Maintenance -ne 'Recover') { throw 'ZNET_RECOVERY_REQUIRED' }
    if ($DistDir -cne $maintenanceDir) {
      # A signed source is optional during recovery and always local.
      $binDir=$DistDir
      $daemon=Join-Path $binDir 'znetd.exe'
      $cli=Join-Path $binDir 'znet-cli.exe'
      $candidate=Test-Config $daemon $target
    }
    Resume-ServiceUpgrade
    return
  }
  if ($Maintenance -eq 'Recover' -or ($Maintenance -eq 'Start' -and $registered.ProcessId)) { return }
  if ($Maintenance -notin @('Start','Restart')) { throw 'Unsupported maintenance action' }
  if ($Maintenance -eq 'Restart' -and $registered.ProcessId) {
    Stop-Owned (Read-Registration $registered.PathName $registered.ProcessId)
  }
  Assert-ControlPortFree
  & $daemon --recover-network
  if ($LASTEXITCODE) { throw 'Pending network restoration' }
  Start-Verified $candidate.version 'ordinary-start'
}

if ($Maintenance) {
  # This branch is called by the registered LocalSystem process only. Verify
  # the fixed machine binding again *inside* service.lock (including uninstall).
  Open-ProtectedDirectory $maintenanceDir $privateAcl -VerifyOnly
  $maint=Read-MaintenanceRegistration
  if (!$maint -or $maint.State -ne 'Running' -or !$maint.ProcessId -or
      (Get-Process -Id $maint.ProcessId -ErrorAction Stop).Path -ne $maintainer -or
      [IO.File]::ReadAllText($sidFile) -cne $userSid.Value) { throw 'Maintenance registration changed' }
  if ($DistDir -cne $maintenanceDir -and ((Split-Path -Parent $DistDir) -cne $maintenanceDir -or
      (Split-Path -Leaf $DistDir) -cnotmatch '^payload-[A-Za-z0-9-]+$' -or
      ((Get-Item -LiteralPath $DistDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))) {
    throw 'Unknown maintenance stage'
  }
  if ($Maintenance -eq 'Status') { Write-MaintenanceResult; return }
  $current=Read-ManagedDaemon
  if ($Maintenance -ne 'Apply') {
    Invoke-ManagedAction $current
    Write-MaintenanceResult
    return
  }
  if ($current.interrupted) { throw 'ZNET_RECOVERY_REQUIRED' }
  if ($DistDir -ceq $maintenanceDir -or $ParentOperation -ceq 'none') { throw 'Missing signed service request' }
  $null=Get-ServiceDigests $current.folder
  if ($current.live.ProcessId) {
    $control=Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort 17777 -ErrorAction Stop
    if (@($control).Count -ne 1 -or $control.OwningProcess -ne $current.live.ProcessId) { throw 'Unverified previous control endpoint' }
  }
}

Open-ProtectedDirectory $binDir $installAcl
if ($RepairOnly) { $scratchBin=$binDir }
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
if ($RepairOnly) { $scratchStage=$stage }
Save-Stage 'preflight'
& (Join-Path $binDir 'easytier-core.exe') --znet-underlay-index 1 --znet-owner-stdin --version
if ($LASTEXITCODE -ne 0) { throw 'Incompatible EasyTier' }
if ($verifyInstall) {
  if (!(Test-Path -LiteralPath $target -PathType Leaf)) { throw 'Missing system profile' }
} else { Import-FirstProfile }
$candidate = Test-Config $daemon $target
$cliVersion = & $cli --version
if ($LASTEXITCODE -ne 0 -or ($cliVersion -split ' ')[1] -ne $candidate.version) { throw 'Mismatched znet-cli' }
$registered = Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
$script:receiptState='verified'
$wasRunning = $registered -and $registered.State -ne 'Stopped'
$legacy=$false
$legacyPaused=$false
$prepared=$false
$stopped=$false
$started=$false
$firewall=@()
$recovering = $candidate.handoff_present -or $candidate.rollback_id
$candidateDigest=Read-FileDigest $daemon
$previousDigest=$null
$tokenPath = Join-Path $installRoot 'control.token'
$binPath = '"{0}" --service --config "{1}" --socket tcp://127.0.0.1:17777' -f $daemon, $target
if ($registered) {
  if ($registered.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM') -or $registered.StartMode -notin @('Auto','Manual') -or
      $registered.PathName -notmatch '^"([^"]+\\znetd\.exe)" --service --config "([^"]+)" --socket tcp://127\.0\.0\.1:17777$') { throw 'Unexpected service registration' }
  $previousDaemon = [IO.Path]::GetFullPath($Matches[1])
  if ($Matches[2] -ne $target -or -not $previousDaemon.StartsWith(($installRoot+'\bin-'),[StringComparison]::OrdinalIgnoreCase)) { throw 'Unrecognized service owner' }
  $oldBin = Split-Path -Parent $previousDaemon
  $registered | Select-Object -Property @('PathName','StartMode','StartName') | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $stage 'service.json') -Encoding UTF8
  if (!(Test-Path -LiteralPath $tokenPath -PathType Leaf) -or [IO.File]::ReadAllText($tokenPath).Trim() -notmatch '^[0-9a-fA-F]{64}$') { throw 'Missing service credential, repair required' }
  if ((Split-Path -Leaf $oldBin) -notmatch '^bin-[0-9a-f]{32}$' -or (Split-Path -Parent $oldBin) -ne $installRoot) {
    throw 'Untrusted service executable'
  }
  if ($RepairOnly) {
    Open-ProtectedDirectory $oldBin $installAcl -VerifyOnly
    Assert-RepairJob $registered $previousDaemon
  }
  if (!$recovering) {
    if (Test-Path -LiteralPath $previousDaemon -PathType Leaf) { $previousDigest=Read-FileDigest $previousDaemon }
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
}
if ($candidate.service_protocol -ne 2) { throw 'Missing service upgrade protocol' }
if ($Maintenance -eq 'Apply') {
  if ($recovering) { throw 'ZNET_RECOVERY_REQUIRED' }
  if (!$registered -or $registered.PathName -cne $current.live.PathName -or $registered.ProcessId -ne $current.live.ProcessId) {
    throw 'Service changed during preflight'
  }
  Assert-NewerService $current.info.version $candidate.version
  # Bind this bin directory to its parent operation across client restarts.
  # Rollback selects the old bin and therefore its previous identity as well.
  $identity=Join-Path $binDir '.maintenance-operation'
  [IO.File]::WriteAllText($identity,$ParentOperation,[Text.Encoding]::ASCII)
  [IO.File]::SetAttributes($identity,[IO.FileAttributes]::ReadOnly)
}
if ($RepairOnly -and (!$registered -or !$recovering)) { throw 'No interrupted service upgrade' }
if ($recovering) {
  $scratchBin=$binDir
  $scratchStage=$stage
  Resume-ServiceUpgrade
  Remove-PreflightCopies $binDir $stage
  $lease.Dispose()
  return
}
if ($StartOnly) {
  if (!$registered -or $wasRunning) { throw 'Expected a stopped registered service' }
  $null=Read-Registration $registered.PathName 0
  Assert-ControlPortFree
  & $daemon --recover-network
  if ($LASTEXITCODE -ne 0) { throw 'Pending network restoration' }
  Start-Service ZNetDaemon -ErrorAction Stop
  Remove-PreflightCopies $binDir $stage
  $lease.Dispose()
  return
}
$serviceDigests=Get-ServiceDigests $binDir
Save-Stage 'preflight'
Save-Switch
if (!$Maintenance) { Register-Maintenance }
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
    $persist=$old.service_protocol -ne 2 -and $old.auto_takeover
    if ($persist) {
      if ($old.config -ne $candidate.config) { throw 'Previous configuration changed' }
      & $cli --socket tcp://127.0.0.1:17777 disable-takeover | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'Cannot persist migration pause' }
      for ($i=0;$i -lt 45;$i++) {
        $prior=Read-Status
        if ($prior.pid -ne $registered.ProcessId -or $prior.launch_mode -ne 'service' -or
            $prior.state -eq 'restore-failed') { throw 'Previous service identity changed or restoration failed' }
        if ($prior.state -eq 'paused') { break }
        Start-Sleep -Seconds 1
      }
      if ($prior.state -ne 'paused' -or ($persist -and ($prior.auto_takeover -ne $false -or $prior.requested -ne $false))) {
        throw 'Persistent pause or network restoration not confirmed'
      }
    }
    $prepared=$true
    $accepted = & $cli --socket tcp://127.0.0.1:17777 upgrade-prepare $op service $candidate.version
    if ($LASTEXITCODE -ne 0 -or ($accepted | ConvertFrom-Json).config -ne $candidate.config) { throw 'Cannot prepare upgrade' }
    if ($old.service_protocol -ne 2) {
      $snapshot=$accepted | ConvertFrom-Json
      if ($snapshot.auto_takeover -ne $false -or $snapshot.requested -ne $false) { throw 'Migration pause changed' }
    }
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
  if ($candidate.service_protocol -eq 2) {
    $operation = if (!$prepared) { '--stage-service' } else { '--verify-service' }
    & $daemon $operation $target $op
    if ($LASTEXITCODE -ne 0) { throw 'Cannot stage paused service handoff' }
    $prepared=$true
  }
  if ($candidate.service_protocol -eq 2) { Save-Switch }
  Save-Stage 'registering'
  if ($registered) {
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
        $firewall+=@{Name=$existing.Name;Previous=$filter.Program;Program=$program}
        if ($candidate.service_protocol -eq 2) { Save-Switch }
        $filter | Set-NetFirewallApplicationFilter -Program $program | Out-Null
        $updated=$true
      }
    }
    if (!$updated) {
      $unique = "z-net-$op-$($rule.File)"
      $firewall+=@{Name=$unique;Previous=$null;Program=$program}
      if ($candidate.service_protocol -eq 2) { Save-Switch }
      New-NetFirewallRule -Name $unique -DisplayName $rule.Name -Direction Inbound -Action Allow -Program $program -Profile Any | Out-Null
    }
  }
  if ($candidate.service_protocol -eq 2) {
    Save-Switch
  }
  if ($registered -and !$wasRunning -and $candidate.service_protocol -eq 2) {
    $script:receiptState='pending-start'
  } else {
    Save-Stage 'starting'
    $started=$true
    Start-Verified $candidate.version 'upgrade-finish'
  }
} catch {
  if ($candidate.service_protocol -eq 2 -and $started) {
    if (Test-Committed) { Save-Stage 'verified'; if ($Maintenance) { Write-MaintenanceResult }; return }
  }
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
  if ($candidate.service_protocol -eq 2 -and $stopped -and $prepared) {
    Undo-ServiceUpgrade
    throw
  }
  throw
}
# Acknowledgement closes the handoff. A logging failure after this point
# cannot safely be treated as a failed service replacement.
Save-Stage $script:receiptState
if ($Maintenance) { Write-MaintenanceResult; return }
if ($lease) { $lease.Dispose() }
Write-Host "ZNetDaemon $($candidate.version) $script:receiptState. Retained backup: $stage"

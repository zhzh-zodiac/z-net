# GitHub Windows runners, Windows PowerShell 5.1 and PowerShell 7. No elevation
# or SCM writes. Use the shipped dispatcher functions and disposable files.
param(
    [ValidateSet('Stop','Recover','Start')][string]$Replay,
    [ValidatePattern('^[a-f0-9]{32}$')][string]$FixtureId
)
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot 'install-windows-service.ps1'
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$errors)
if ($errors) { throw $errors[0] }
$names=@('Read-MaintenanceRegistration','Register-Maintenance','Read-FileDigest','Copy-ProfileFile',
    'Assert-NewerService','Read-ManagedDaemon','Read-Registration','Invoke-ManagedAction',
    'Get-ServiceDigests','Write-MaintenanceResult','Resume-ServiceUpgrade')
$functions=@($ast.EndBlock.Statements | Where-Object { $_.Name -in $names })
if ($functions.Count -ne $names.Count) { throw 'Missing maintenance entry point' }
foreach ($fn in $functions) {
    $text=$fn.Extent.Text.Replace('& "$env:SystemRoot\System32\sc.exe"','Invoke-TestSc')
    $text=$text.Replace('& $probe --version','Invoke-TestVersion').Replace('& $daemon ','Invoke-Offline ')
    if ($text -match 'sc\.exe|&\s*\$') { throw "Unmocked executable in $($fn.Name)" }
    . ([scriptblock]::Create($text))
}
function Expect-Rejection([scriptblock]$Run,[string]$Reason) {
    $failure=$null
    try { & $Run | Out-Null } catch { $failure=$_.Exception.Message }
    if ($failure -ne $Reason) { throw "Expected [$Reason] got [$failure]" }
}
function Get-CimInstance($ClassName,$Filter) {
    if ($ClassName -ne 'Win32_Service') { throw 'Unexpected CIM query' }
    if ($Filter -eq "Name='ZNetMaintenance'") { return $script:enrollment }
    if ($Filter -ne "Name='ZNetDaemon'") { throw 'Unexpected CIM service' }
    return $script:fixture
}
function Open-ProtectedDirectory($path,$security,[switch]$VerifyOnly) {
    if (!$path.StartsWith($installRoot)) { throw 'Outside fixture' }
    if (!$VerifyOnly) { $null=[IO.Directory]::CreateDirectory($path) }
    if (![IO.Directory]::Exists($path)) { throw 'Missing disposable directory' }
}
function Invoke-TestVersion { $global:LASTEXITCODE=0; return 'znet-maintainer 0.0.47' }
function New-Service($Name,$BinaryPathName,$DisplayName,$StartupType) {
    if ($Name -ne 'ZNetMaintenance' -or $StartupType -ne 'Manual' -or $BinaryPathName -cne $maintenancePath) {
        throw 'Unexpected enrollment'
    }
    $script:enrollment=@{PathName=$BinaryPathName;StartMode='Manual';StartName='LocalSystem';ServiceType='Own Process';State='Stopped'}
}
function Invoke-TestSc {
    if ($args[1] -ne 'ZNetMaintenance') { throw 'Unexpected service' }
    $global:LASTEXITCODE=0
    if ($args[0] -eq 'delete') { $script:enrollment=$null; return }
    if ($args[0] -ne 'sdset' -or $args[2] -cne 'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCRP;;;S-1-5-21-10-11-12-1001)') {
        throw 'Unexpected service ACL'
    }
    if ($script:denyGrant) { $global:LASTEXITCODE=5 }
}
function Test-Config($exe,$path) {
    if ($path -cne $target -or $exe -cne $program) { throw 'Unexpected config probe' }
    return $script:info
}
function Assert-ControlPortFree { if ($script:fixture.ProcessId) { throw 'Control port occupied' } }
function Assert-NoManagedProcess { if ($script:fixture.ProcessId) { throw 'Orphan process' } }
function Get-Process($Id) {
    if (!$Id -or $Id -ne $script:fixture.ProcessId) { throw 'Unexpected process' }
    return @{Path=$program}
}
function Get-NetTCPConnection { return @{OwningProcess=$script:fixture.ProcessId} }
function Read-Status {
    return @{pid=$script:fixture.ProcessId;version=$script:info.version;launch_mode='service';instance_id='live'
        service_protocol=2;service_ready=(!$script:unready);state='waiting';config='A'}
}
function Stop-Owned($registration) {
    if ($registration.ProcessId -ne $script:fixture.ProcessId) { throw 'Wrong PID' }
    $script:events.Add('stop')
    $script:fixture.ProcessId=0
    $script:fixture.State='Stopped'
}
function Set-Service($Name,$StartupType) {
    if ($Name -ne 'ZNetDaemon' -or $StartupType -notin @('Automatic','Manual')) { throw 'Unexpected preference' }
    $script:fixture.StartMode=if ($StartupType -eq 'Automatic') { 'Auto' } else { 'Manual' }
}
function Invoke-Offline {
    $global:LASTEXITCODE=0
    $script:events.Add($args[0])
    switch ($args[0]) {
        '--record-service-stop' {
            if ($script:info.handoff_present) { $script:info.stop_requested=$true; return 'pending' }
            return 'idle'
        }
        '--recover-network' { Assert-ControlPortFree }
        '--verify-service' {
            Assert-ControlPortFree
            if ($args[2] -ne $child) { throw 'Wrong handoff identity' }
        }
        default { throw 'Unexpected offline invocation' }
    }
}
function Start-Verified($expected,$finish) {
    if ($expected -ne '0.0.47' -or $script:fixture.ProcessId) { throw 'Unexpected startup' }
    $script:events.Add($finish)
    $script:fixture.State='Running'
    $script:fixture.ProcessId=88
    $script:info.handoff_present=$false
}
function Save-Stage($value) { [IO.File]::WriteAllText((Join-Path $stage 'phase'),$value) }
function Check-Receipt([bool]$running,[bool]$auto,[bool]$pending) {
    $line=Write-MaintenanceResult
    if (!$line.StartsWith('ZNET_STATUS=')) { throw 'Missing maintenance result' }
    $state=$line.Substring(12) | ConvertFrom-Json
    if ($state.version -cne '0.0.47' -or $state.running -ne $running -or
        $state.auto_start -ne $auto -or $state.pending_start -ne $pending) { throw "Wrong receipt $line" }
}
function Test-Action($Maintenance) { Invoke-ManagedAction (Read-ManagedDaemon) }

# Only the mocked SCM, on-disk daemon state and event log cross the process
# boundary. The child must rediscover the candidate and its protected journal.
function Invoke-RestartedAction($verb) {
    @{info=$script:info;fixture=$script:fixture;events=$script:events.ToArray()} | Export-Clixml -LiteralPath $statePath
    $shell=if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' }
    & (Join-Path $PSHOME $shell) -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath -Replay $verb -FixtureId $FixtureId
    if ($LASTEXITCODE) { throw "Maintenance replay failed for $verb" }
    $snapshot=Import-Clixml -LiteralPath $statePath
    $script:fixture=$snapshot.fixture
    $script:info=$snapshot.info
    $script:events.Clear()
    foreach ($entry in $snapshot.events) { $script:events.Add($entry) }
}
if (!$Replay) { $FixtureId=[guid]::NewGuid().ToString('N') }
if (!$FixtureId) { throw 'Missing test fixture' }
$installRoot=Join-Path ([IO.Path]::GetTempPath()) ("znet-maintenance-test-"+$FixtureId)
$statePath=Join-Path $installRoot 'mock.xml'
if ($Replay) {
    $snapshot=Import-Clixml -LiteralPath $statePath
    $script:fixture=$snapshot.fixture
    $script:info=$snapshot.info
    $script:events=[Collections.Generic.List[string]]::new()
    foreach ($entry in $snapshot.events) { $script:events.Add($entry) }
    $maintenanceDir=Join-Path $installRoot 'maintenance'
    $DistDir=$maintenanceDir
    $target=Join-Path $installRoot 'config.toml'
    $program=Join-Path $installRoot ('bin-'+('c'*32)+'\znetd.exe')
    $ParentOperation='d'*32
    $child='e'*32
    Test-Action $Replay
    @{info=$script:info;fixture=$script:fixture;events=$script:events.ToArray()} | Export-Clixml -LiteralPath $statePath
    return
}
$null=[IO.Directory]::CreateDirectory($installRoot)
try {
    $maintenanceDir=Join-Path $installRoot 'maintenance'
    $maintainer=Join-Path $maintenanceDir 'znet-maintainer.exe'
    $maintenancePath='"{0}" --serve' -f $maintainer
    $sidFile=Join-Path $maintenanceDir 'control.sid'
    $userSid=@{Value='S-1-5-21-10-11-12-1001'}
    $op='a'*32
    $candidate=@{version='0.0.47'}
    $DistDir=Join-Path $installRoot 'bootstrap'
    $null=[IO.Directory]::CreateDirectory($DistDir)
    [IO.File]::WriteAllText((Join-Path $DistDir 'znet-maintainer.exe'),'trusted fixture')
    $script:denyGrant=$true
    Expect-Rejection { Register-Maintenance } 'Could not grant maintenance start and query access'
    if ($script:enrollment -or [IO.File]::Exists($sidFile) -or [IO.File]::Exists($maintainer)) { throw 'Partial registration survived' }
    $script:denyGrant=$false
    Register-Maintenance
    Register-Maintenance
    if (!$script:enrollment -or [IO.File]::ReadAllText($sidFile) -cne $userSid.Value) { throw 'Enrollment lost' }
    $script:enrollment.StartMode='Disabled'
    Expect-Rejection { Register-Maintenance } 'Unexpected maintenance registration or policy'
    $script:enrollment.StartMode='Manual'
    $userSid.Value='S-1-5-21-10-11-12-1002'
    Expect-Rejection { Register-Maintenance } 'Different maintenance owner. Remove the existing registration first.'
    Assert-NewerService '0.0.47' '0.0.100'
    Assert-NewerService '0.0.47' '0.0.48+build.009.win-x64'
    Assert-NewerService '0.0.47+local' '0.1.0'
    Assert-NewerService '0.99.99+ZZZ' '1.0.0+a.1'
    Assert-NewerService '1.2.2147483647' '1.2.2147483648+build'
    foreach ($older in @('0.0.46','0.0.47','0.0.46+999','0.0.47+newer')) {
        Expect-Rejection { Assert-NewerService '0.0.47+base' $older } 'ZNET_VERSION_REJECTED'
        Expect-Rejection { Assert-NewerService '0.0.47' $older } 'ZNET_VERSION_REJECTED'
    }
    foreach ($invalid in @('0.0.48-beta','0.0.48-beta+build','not-a-version','0.0.048+build',
        '0.0.48+','0.0.48+.first','0.0.48+last.','0.0.48+a..b','0.0.48+a+b','0.0.48+bad_id')) {
        Expect-Rejection { Assert-NewerService '0.0.47' $invalid } 'ZNET_VERSION_REJECTED'
        Expect-Rejection { Assert-NewerService $invalid '1.0.0' } 'ZNET_VERSION_REJECTED'
    }
    Write-Host 'PASS maintenance enrollment rollback, binding, DACL and stable version gate'

    $DistDir=$maintenanceDir
    $target=Join-Path $installRoot 'config.toml'
    $folder=Join-Path $installRoot ('bin-'+('c'*32))
    $null=[IO.Directory]::CreateDirectory($folder)
    foreach ($file in @('znetd.exe','znet-cli.exe','wintun.dll','easytier-core.exe','easytier-cli.exe','Packet.dll')) {
        [IO.File]::WriteAllText((Join-Path $folder $file),$file)
    }
    $program=Join-Path $folder 'znetd.exe'
    $path='"{0}" --service --config "{1}" --socket tcp://127.0.0.1:17777' -f $program,$target
    $script:fixture=@{PathName=$path;StartName='LocalSystem';StartMode='Manual';State='Stopped';ProcessId=0}
    $script:info=@{version='0.0.47';service_protocol=2;handoff_present=$false;rollback_id='';config='A'}
    $script:events=[Collections.Generic.List[string]]::new()
    Check-Receipt $false $false $false
    Test-Action 'Enable'
    Check-Receipt $false $true $false
    Test-Action 'Start'
    Test-Action 'Start'
    Test-Action 'Disable'
    Check-Receipt $true $false $false
    $script:unready=$true
    Expect-Rejection { Write-MaintenanceResult } 'Unverified managed service control endpoint'
    $script:unready=$false
    Test-Action 'Restart'
    if (($script:events -join ',') -ne '--recover-network,ordinary-start,stop,--recover-network,ordinary-start') {
        throw "Unexpected operations $script:events"
    }
    $script:fixture.PathName=$path.Replace('znetd.exe','foreign.exe')
    Expect-Rejection { Test-Action 'Stop' } 'Unexpected managed service or system policy'
    $script:fixture.PathName=$path
    Write-Host 'PASS maintenance start, restart, preferences and foreign ownership refusal'

    # Power loss after SCM start, then an explicit Stop before service verification.
    $ParentOperation='d'*32
    $child='e'*32
    $stage=Join-Path $installRoot ("restore-"+$child)
    $null=[IO.Directory]::CreateDirectory($stage)
    $script:info.handoff_present=$true
    @{mode='service';target='0.0.47';id=$child;config='A'} | ConvertTo-Json |
        Set-Content -LiteralPath "$target.handoff-v1.json" -Encoding UTF8
    $saved=@{parent=$ParentOperation;path=$path;version='0.0.47';config='A';original=$false;wasRunning=$false
        digest=(Read-FileDigest $program);files=(Get-ServiceDigests $folder)}
    $saved | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $stage 'switch.json') -Encoding UTF8
    Save-Stage 'starting'
    $script:events.Clear()
    Expect-Rejection { Write-MaintenanceResult } 'ZNET_RECOVERY_REQUIRED'
    Invoke-RestartedAction 'Stop'
    Check-Receipt $false $false $true
    Invoke-RestartedAction 'Recover'
    Check-Receipt $false $false $true
    $ParentOperation='b'*32
    Expect-Rejection { Test-Action 'Start' } 'Maintenance operation mismatch'
    $ParentOperation=$saved.parent
    [IO.File]::WriteAllText((Join-Path $folder 'Packet.dll'),'changed')
    Expect-Rejection { Test-Action 'Start' } 'Pending service files do not match the protected operation'
    [IO.File]::WriteAllText((Join-Path $folder 'Packet.dll'),'Packet.dll')
    Invoke-RestartedAction 'Start'
    Check-Receipt $true $false $false
    if (($script:events -join ',') -ne '--record-service-stop,stop,--recover-network,--verify-service,upgrade-finish') {
        throw "Stop or recovery lost user intent $script:events"
    }
    Write-Host 'PASS stop during first verification, recovery, identity, digest and explicit start'
} finally { [IO.Directory]::Delete($installRoot,$true) }

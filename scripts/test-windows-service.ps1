# Exercise the installer transaction against a disposable profile. Mock OS
# services, networking and registration. Never run the elevated entry point.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'install-windows-service.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$null)
$statements = $ast.EndBlock.Statements
$names = @('Remove-PreflightCopies','Assert-RepairJob','Import-V045Switch','Stop-InterruptedOriginal','Save-Record','Import-FirstProfile','Publish-Profile','Get-CacheManifest','Copy-ProfileFile','Resume-ServiceUpgrade','Undo-ServiceUpgrade','Test-Committed','Restore-Firewall','Read-Registration','Set-Program','Start-Verified','Assert-ControlPortFree',
    'Read-LegacyStatus','Wait-LegacyState','Assert-LegacyProfile','Test-LegacyDaemon','Read-FileDigest')
$functions = $statements | Where-Object { $_.Name -in $names }
$transaction = $statements | Where-Object { $_ -is [Management.Automation.Language.TryStatementAst] }
if (@($functions).Count -ne $names.Count -or @($transaction).Count -ne 1) { throw 'Installer entry points missing' }
foreach ($fn in $functions) {
    # Scope fake executable metadata to the installer code. Windows PowerShell
    # also uses filesystem commands inside its Get-FileHash implementation.
    $body = $fn.Extent.Text
    if ($fn.Name -in @('Test-LegacyDaemon','Read-LegacyStatus')) {
        $body = $body.Replace('Test-Path ', 'Test-FixturePath ').Replace('Get-Item ', 'Get-FixtureItem ')
    }
    . ([scriptblock]::Create($body))
}
$serviceTransaction = [scriptblock]::Create($ast.Extent.Text.Substring($transaction.Extent.StartOffset))
function Read-Status {
    $id = if ($case -eq 'lost-owner' -or ($case -eq 'foreign-handoff' -and $script:installed -eq 'new')) { 'another' } elseif ($prepared) { $op }
    if ($legacy -and $script:installed -eq 'old') { throw '0.0.38 has no upgrade-status' }
    $state = if ($case -eq 'legacy-offline') { 'offline' } elseif ($candidate.auto_takeover) { 'running' } else { 'paused' }
    $requested = $candidate.auto_takeover -and $case -notin @('legacy-bad-intent','legacy-stopped-fail')
    if ($candidate.service_protocol -eq 2 -and $script:installed -eq 'new') {
        $state=if ($case -in @('unpaused-candidate','legacy-bad-intent')) { 'running' } else { 'paused' }
        $requested=$false
    }
    if ($case -eq 'v1-migration' -and $script:installed -eq 'old') {
        if ($env:ZNET_V1_DIR) {
            if ($prepared) { return $releasedPaused }
            if ($script:disabled) { return $releasedAccepted }
            return $old
        }
        return @{pid=77;launch_mode='service';version='0.0.45';config='A';handoff=$id
          state=$(if ($script:disabled) { 'paused' } else { 'running' })
          requested=(!$script:disabled);auto_takeover=(!$script:disabled)}
    }
    return @{service_protocol=$candidate.service_protocol;instance_id=$script:installed;pid=77;launch_mode='service';handoff=$id;config=$candidate.config;state=$state;version=$script:installed
        auto_takeover=$candidate.auto_takeover;requested=$requested}
}
function Invoke-Control {
    $global:LASTEXITCODE = 0
    switch ($args[2]) {
        'status' {
            if (!$legacy -or $args[3] -ne '--json') { throw 'Unexpected status' }
            $fingerprint = if ($case -eq 'legacy-wrong-file') { '99:1' } else { '42:1577836800' }
            $phase = if ($script:active) { 'running' } else { 'paused' }
            return @{data=@{version='0.0.38';daemon_fingerprint=$fingerprint;phase=$phase
                takeover=$script:active;restore_retry_pending=($case -eq 'legacy-restore-error' -and !$script:active)}} | ConvertTo-Json
        }
        'disable-takeover' {
            if ($case -ne 'v1-migration') { throw 'Unexpected persistent pause' }
            $script:disabled=$true
        }
        'pause-takeover' {
            if (!$legacy -or !$script:active) { throw 'Unexpected pause' }
            $script:active=$false
            $script:pauses++
        }
        'upgrade-prepare' {
            if ($case -eq 'v1-migration' -and !$script:disabled) { throw 'Old service can still retake the network' }
            if ($case -eq 'v1-migration' -and $env:ZNET_V1_DIR) { return $releasedAccepted | ConvertTo-Json -Compress }
            return '{"config":"A","requested":false,"auto_takeover":false}' }
        'upgrade-cancel' { return '{"id":"X","state":"cancelled"}' }
        'upgrade-finish' {
            if ($case -eq 'other-before-rollback') {
                $script:installed='other'
                return '{"id":"X","state":"cancelled"}'
            }
            if ($case -eq 'lost-response') { $global:LASTEXITCODE=1; return }
            if ($case -eq 'bad-receipt') { return '{"id":"X","state":"cancelled"}' }
            if ($case -in @('offline','legacy-offline')) { return '{"id":"X","state":"pending"}' }
            return @{id=$op;state='verified'} | ConvertTo-Json -Compress
        }
        default { throw 'Unexpected command' }
    }
}
function Invoke-Recovery {
    $global:LASTEXITCODE = [int]($case -eq 'recovery-failed')
    if ($args[0] -eq '--service-receipt') { $global:LASTEXITCODE=[int]($case -ne 'lost-response') }
}
function Save-Switch { $script:switchSaved=$true }
function Save-Stage($phase) {
    if ($phase -eq 'stopping') {
        if ($case -eq 'legacy-marker') { throw 'disk full' }
        if ($case -eq 'legacy-other-pid') { $script:currentPid=78 }
        if ($case -eq 'legacy-profile-change') {
            [IO.File]::WriteAllText($target, "[daemon]`nauto_takeover = false`n")
        }
    }
    if ($case -eq 'other-before-register' -and $phase -eq 'registering') { $script:installed='other' }
    if ($case -eq 'other-before-stop' -and $phase -eq 'stopping') { $script:installed='other' }
    if ($case -eq 'pid-before-stop' -and $phase -eq 'stopping') { $script:currentPid=78 }
    if ($case -eq 'before-switch' -and $phase -in @('registering','repair-required')) { throw 'disk full' }
    if ($case -eq 'after-finish' -and $phase -eq 'verified') { throw 'disk full' }
    $script:lastPhase=$phase
}
function Stop-Owned { if ($script:currentPid) { $script:stops++ }; $script:currentPid=0 }
function Start-Service {
    $script:starts+=$script:installed
    $script:currentPid=77
    $script:active=$candidate.auto_takeover
}
function Invoke-CimMethod($InputObject,$MethodName,$Arguments) {
    if ($MethodName -ne 'Change') { throw 'Unexpected CIM method' }
    if ($case -eq 'register-rejected') { return @{ReturnValue=2} }
    $script:installed=$Arguments.PathName
    return @{ReturnValue=0}
}
function Test-Config($exe) {
    if ($legacy -and $exe -eq $previousDaemon) { throw '0.0.38 cannot check config' }
    return $candidate
}
function Invoke-Previous {
    if ($args[0] -ne '--version') { throw 'Incompatible command' }
    $global:LASTEXITCODE=0
    return "znetd $priorVersion (, x86_64-pc-windows-msvc)"
}
function Test-FixturePath { return $case -ne 'missing-executable' }
function Get-FixtureItem { return @{Length=42;LastWriteTimeUtc=[DateTimeOffset]::FromUnixTimeSeconds(1577836800).UtcDateTime} }
function Get-Process { return @{Path=$previousDaemon} }
function Get-Service {
    $s=[PSCustomObject]@{}
    $s | Add-Member -MemberType ScriptMethod -Name WaitForStatus -Value { return }
    return $s
}
function Get-CimInstance {
    $state = if ($script:currentPid) { 'Running' } else { 'Stopped' }
    return @{PathName=$script:installed;ProcessId=$script:currentPid;StartName='LocalSystem';State=$state}
}
function Get-NetTCPConnection {
    if ($case -eq 'legacy-port-busy' -or $case -eq 'legacy-wrong-owner') {
        return @{OwningProcess=78;LocalAddress='127.0.0.1';LocalPort=17777}
    }
    if ($script:currentPid) { return @{OwningProcess=$script:currentPid;LocalAddress='127.0.0.1';LocalPort=17777} }
}
function Get-NetFirewallRule {}
function New-NetFirewallRule {}
function Remove-NetFirewallRule {}
function Start-Sleep { throw 'Unexpected delay' }

# A directory has no file digest. Some hosts skip it, others throw.
$rejected=$false
try { $null=Read-FileDigest $PSScriptRoot } catch { $rejected=$true }
if (!$rejected) { throw 'Missing file digest accepted' }
Write-Host 'PASS missing file digest rejected'

$case='missing-executable'
$rejected=$false
try { Test-LegacyDaemon 'missing' 'old' $true } catch { $rejected=$true }
if (!$rejected) { throw 'Running service with missing executable was not rejected' }
Write-Host 'PASS missing executable on running service'

foreach ($case in @('v1-migration','v2-waiting','paused-candidate','unpaused-candidate','lost-response','success','offline','recovery-failed','lost-owner','bad-receipt','before-switch','after-finish',
    'previously-stopped','foreign-handoff','register-rejected','other-before-stop','pid-before-stop','other-before-register','other-before-rollback',
    'legacy-running','legacy-paused','legacy-stopped','legacy-marker','legacy-other-pid','legacy-profile-change',
    'legacy-bad-intent','legacy-wrong-owner','legacy-port-busy','legacy-restore-error','legacy-wrong-file','legacy-offline','missing-executable')) {
    $wasRunning=$case -notin @('previously-stopped','legacy-stopped','legacy-port-busy','missing-executable')
    $previousDaemon='Invoke-Previous'
    $priorVersion=if ($case.StartsWith('legacy-')) { '0.0.38' } else { '0.0.39' }
    $legacy=Test-LegacyDaemon $previousDaemon 'old' $wasRunning
    if ($legacy -ne $case.StartsWith('legacy-')) { throw 'Incorrect legacy detection' }
    $legacyPaused=$false
    $active=$legacy -and $case -ne 'legacy-paused'
    $pauses=0
    $checkedForSwitch=$created=$started=$stopped=$changed=$prepared=$false
    $registered=@{PathName='old';ProcessId=77;StartName='LocalSystem'}
    if (!$wasRunning) { $registered.ProcessId=0 }
    $currentPid=$registered.ProcessId
    $candidate=@{version='new';config='A';auto_takeover=$active}
    $switchSaved=$disabled=$false
    $candidate.service_protocol=2
    $previous=@{version='old';config='A'}
    $old=@{version='old';pid=77;service_protocol=2}
    if ($case -eq 'v2-waiting') {
        $old.state='waiting'
        $old.requested=$true
        $old.config='A'
        $old.auto_takeover=$true
    }
    if ($case -eq 'v1-migration') {
        $old=@{version='0.0.45';pid=77;auto_takeover=$true;requested=$true;config='A';state='running'}
    }
    $installed='old'
    $binPath='new'
    $oldBin=$binDir=$PSScriptRoot
    $firewall=@()
    $op='X'
    if ($case -eq 'v1-migration' -and $env:ZNET_V1_DIR) {
        $fixture=Join-Path $env:ZNET_V1_DIR 'normal'
        $old=Get-Content -LiteralPath (Join-Path $fixture 'before') -Raw | ConvertFrom-Json
        $releasedAccepted=Get-Content -LiteralPath (Join-Path $fixture 'accepted') -Raw | ConvertFrom-Json
        $releasedPaused=Get-Content -LiteralPath (Join-Path $fixture 'paused') -Raw | ConvertFrom-Json
        $registered.ProcessId=$currentPid=$old.pid
        $candidate.config=$old.config
        $op=$releasedPaused.handoff
    }
    $stage='mock-stage'
    $cli='Invoke-Control'
    $daemon='Invoke-Recovery'
    $receiptState='verified'
    $lastPhase=$starts=''
    $stops=0
    $failure=$null
    # Windows PowerShell can load the module's Get-FileHash over a test
    # function of the same name. Exercise the real hash check on both hosts.
    $target=[IO.Path]::GetTempFileName()
    try {
        $saved=([string]$candidate.auto_takeover).ToLowerInvariant()
        [IO.File]::WriteAllText($target, "[daemon]`nauto_takeover = $saved`n")
        $legacyHash=Read-FileDigest $target
        Save-Switch
        try { . $serviceTransaction } catch { $failure=$_ }
    } finally {
        [IO.File]::Delete($target)
    }
    if ($case -eq 'legacy-profile-change' -and "$failure" -notlike '*0.0.38 profile changed*') {
        throw "Expected the profile change guard to reject the edit. Error $failure"
    }
    $expected = switch ($case) {
        'legacy-running' { '1,new,new,verified' }
        'legacy-paused' { '1,new,new,verified' }
        'legacy-offline' { '1,new,new,pending' }
        'legacy-stopped' { '0,,new,pending-start' }
        'legacy-marker' { '1,old,old,rolled-back' }
        'legacy-bad-intent' { '2,newold,old,rolled-back' }
        'success' { '1,new,new,verified' }
        'v1-migration' { '1,new,new,verified' }
        'v2-waiting' { '1,new,new,verified' }
        'offline' { '1,new,new,pending' }
        'recovery-failed' { '1,,old,repair-required' }
        'lost-owner' { '0,,old,repair-required' }
        'bad-receipt' { '2,newold,old,rolled-back' }
        'before-switch' { '1,old,old,rolled-back' }
        'after-finish' { '1,new,new,starting' }
        'missing-executable' { '0,,new,pending-start' }
        'previously-stopped' { '0,,new,pending-start' }
        'paused-candidate' { '1,new,new,verified' }
        'unpaused-candidate' { '2,newold,old,rolled-back' }
        'lost-response' { '1,new,new,verified' }
        'foreign-handoff' { '2,newold,old,rolled-back' }
        'register-rejected' { '1,old,old,rolled-back' }
        'other-before-stop' { '0,,other,repair-required' }
        'pid-before-stop' { '0,,old,repair-required' }
        'other-before-register' { '1,,other,repair-required' }
        'other-before-rollback' { '1,new,other,repair-required' }
        default { '0,,old,repair-required' }
    }
    $actual="$stops,$starts,$installed,$lastPhase"
    $shouldFail = $case -notin @('v1-migration','v2-waiting','lost-response','paused-candidate','success','offline','previously-stopped','legacy-running','legacy-paused','legacy-stopped','legacy-offline','missing-executable')
    $shouldPause = $case -in @('legacy-running','legacy-offline','legacy-marker','legacy-bad-intent','legacy-other-pid','legacy-profile-change','legacy-restore-error')
    if ($candidate.service_protocol -eq 2 -and !$switchSaved) { throw "Expected switch record in $case" }
    if ($actual -ne $expected -or [bool]$failure -ne $shouldFail -or $pauses -ne [int]$shouldPause) {
        throw "Case $case got [$actual], expected [$expected]. Error $failure"
    }
    Write-Host "PASS $case"
}

# Invoke the actual resume dispatcher with a fresh scope on every retry. Only
# the SCM, executable probes, ACL and firewall boundaries are substituted.
function Test-InterruptedUninstall {
    # Exercise the shipped lease and transaction commands without any SCM calls.
    $sourceText=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'uninstall-windows-service.ps1') -Raw
    $begin=$sourceText.IndexOf('$lease =')
    $stop=$sourceText.IndexOf('$registered =')
    $retire=$sourceText.IndexOf('if ($operation -eq')
    $remove=$sourceText.IndexOf('if (-not $service)')
    $release=$sourceText.IndexOf('} finally')
    if ($begin -lt 0 -or $stop -le $begin -or $retire -le $stop -or $remove -le $retire -or $release -le $remove) {
        throw 'Unexpected removal script'
    }
    $body=$sourceText.Substring($begin,$stop-$begin) + '$events.Add("stopped")' + [Environment]::NewLine +
        $sourceText.Substring($retire,$remove-$retire) + '$events.Add("delete")' + [Environment]::NewLine + $sourceText.Substring($release)
    if ($body -match 'sc\.exe|Get-Service|Remove-Item|Get-CimInstance') { throw 'Unsafe fixture' }
    function Invoke-RemovalTool {
        if ($args[1] -ne (Join-Path $installRoot 'config\znet.toml')) { throw 'Wrong system profile' }
        $events.Add($args[0])
        $global:LASTEXITCODE=0
        if ($args[0] -eq '--record-service-stop') {
            if ($mode -eq 'invalid') { $global:LASTEXITCODE=2 }
            return 'pending'
        }
        if ($mode -eq 'failed') { $global:LASTEXITCODE=3 }
    }
    $tool='Invoke-RemovalTool'
    $installRoot=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
    try {
        $null=[IO.Directory]::CreateDirectory((Join-Path $installRoot 'config'))
        [IO.File]::WriteAllText((Join-Path $installRoot 'config\znet.toml.handoff-v1.json'),'{}')
        foreach ($mode in @('busy','invalid','failed','ok')) {
            $events=[Collections.Generic.List[string]]::new()
            $other=$reason=$null
            if ($mode -eq 'busy') { $other=[IO.File]::Open((Join-Path $installRoot 'service.lock'),'OpenOrCreate','ReadWrite','None') }
            try { & ([scriptblock]::Create($body)) } catch { $reason=$_ } finally { if ($other) { $other.Dispose() } }
            $expected=switch ($mode) {
                'busy' { '' }
                'invalid' { '--record-service-stop' }
                'failed' { '--record-service-stop,stopped,--retire-service' }
                'ok' { '--record-service-stop,stopped,--retire-service,delete' }
            }
            if (($events -join ',') -ne $expected -or [bool]$reason -ne ($mode -ne 'ok')) {
                throw "Unexpected removal sequence $mode $events $reason"
            }
        }
    } finally { [IO.Directory]::Delete($installRoot,$true) }
}
Test-InterruptedUninstall

function Test-InterruptedImport {
    function Open-ProtectedDirectory($path,$acl,[switch]$VerifyOnly) {
        if (!$VerifyOnly) { $null=[IO.Directory]::CreateDirectory($path) }
        if (![IO.Directory]::Exists($path)) { throw 'Missing private snapshot' }
    }
    function Test-Config($exe,$path) {
        if ([IO.File]::ReadAllText($path) -ne 'original') { throw 'Wrong import profile' }
    }
    function Publish-Profile($new) { throw 'cut after cache move' }
    $root=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
    try {
        $configDir=Join-Path $root 'dest'
        $stage=Join-Path $root 'first'
        $target=Join-Path $configDir 'znet.toml'
        $ConfigPath=Join-Path $root 'source.toml'
        $null=[IO.Directory]::CreateDirectory($configDir)
        $null=[IO.Directory]::CreateDirectory((Join-Path $root 'subscriptions'))
        [IO.File]::WriteAllText($ConfigPath,'original')
        [IO.File]::WriteAllText((Join-Path $root 'subscriptions\a.json'),'snapshot')
        try { Import-FirstProfile; throw 'Missing interrupt' } catch { if ($_.Exception.Message -ne 'cut after cache move') { throw } }
        $stage=Join-Path $root 'retry'
        Remove-Item Function:\Publish-Profile
        [IO.File]::WriteAllText($ConfigPath,'updated')
        $imported=Join-Path $configDir 'subscriptions\a.json'
        [IO.File]::WriteAllText($imported,'foreign')
        try { Import-FirstProfile; throw 'Overwrote cache' } catch { if ($_.Exception.Message -ne 'Imported cache changed') { throw } }
        if ([IO.File]::Exists($target) -or [IO.File]::ReadAllText($imported) -ne 'foreign') { throw 'Foreign changes lost' }
        [IO.File]::WriteAllText($imported,'snapshot')
        Import-FirstProfile
        if ([IO.File]::ReadAllText($target) -ne 'original') { throw 'Did not resume import' }
        # Reproduce the unjournaled v0.0.45 layout, including a mismatch.
        [IO.File]::Delete($target)
        [IO.File]::WriteAllText($ConfigPath,'original')
        [IO.File]::WriteAllText($imported,'foreign')
        $stage=Join-Path $root 'conflict'
        try { Import-FirstProfile; throw 'Overwrote legacy cache' } catch { if ($_.Exception.Message -ne 'Existing subscription cache differs') { throw } }
        if ([IO.File]::Exists($target) -or [IO.File]::ReadAllText($imported) -ne 'foreign' -or
            [IO.Directory]::Exists((Join-Path $configDir '.pending-import'))) { throw 'Published inconsistent legacy profile' }
        [IO.File]::WriteAllText($imported,'snapshot')
        $stage=Join-Path $root 'adopt'
        Import-FirstProfile
        if ([IO.File]::ReadAllText($target) -ne 'original' -or [IO.File]::ReadAllText($imported) -ne 'snapshot') { throw 'Cannot adopt matching legacy cache' }
        Write-Host 'PASS interrupted profile import'
    } finally { [IO.Directory]::Delete($root,$true) }
}
Test-InterruptedImport

function Test-RepairOnly {
    function Get-Process { return @{Path=$actual} }
    function Get-NetTCPConnection {
        if ($listener) { return @{OwningProcess=$listener;LocalAddress='127.0.0.1';LocalPort=17777} }
    }
    $live=@{State='Running';ProcessId=55}
    foreach ($case in @('silent','refused','no-record','foreign','wrong-process')) {
        $candidate=@{handoff_present=($case -ne 'no-record')}
        $actual=if ($case -eq 'wrong-process') { 'other' } else { 'expected' }
        $listener=if ($case -eq 'foreign') { 56 } elseif ($case -ne 'refused') { 55 }
        $reason=$null
        try { Assert-RepairJob $live 'expected' } catch { $reason=$_ }
        if ([bool]$reason -ne ($case -notin @('silent','refused'))) { throw "Wrong repair gate $case $reason" }
    }
}
Test-RepairOnly
function Test-PreflightCleanup {
    $root=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
    try {
        $scratchBin=Join-Path $root 'fresh-bin'
        $scratchStage=Join-Path $root 'fresh-stage'
        $stage=Join-Path $root 'retained'
        foreach ($dir in @($scratchBin,$scratchStage,$stage)) { $null=[IO.Directory]::CreateDirectory($dir) }
        [IO.File]::WriteAllText((Join-Path $scratchBin 'znetd.exe'),'temporary')
        [IO.File]::WriteAllText((Join-Path $scratchStage 'phase'),'preflight')
        [IO.File]::WriteAllText((Join-Path $stage 'phase'),'repair-required')
        $handler=$ast.EndBlock.Traps[0].Extent.Text
        $reason=$null
        try { & ([scriptblock]::Create($handler + "`nthrow 'injected refusal'")) } catch { $reason=$_ }
        if ($reason.Exception.Message -ne 'injected refusal' -or (Test-Path -LiteralPath $scratchBin) -or
            (Test-Path -LiteralPath $scratchStage) -or [IO.File]::ReadAllText((Join-Path $stage 'phase')) -ne 'repair-required') {
            throw "Unsafe repair cleanup $reason"
        }
    } finally { [IO.Directory]::Delete($root,$true) }
}
Test-PreflightCleanup
function Test-ResumeScenarios {
    function Open-ProtectedDirectory {}
    function Read-Status {
        if ($case -eq 'dual-timeout') { throw 'Previous status request timed out' }
        if ($case -notin @('expired','foreign-owner','dual','dual-foreign','dual-expired','dual-reset','dual-reset-stale')) { throw 'Unexpected authentication attempt' }
        return $oldLive
    }
    function Get-NetTCPConnection {
        if ($case -ne 'dual-silent') { return @{OwningProcess=$script:reg.ProcessId;LocalAddress='127.0.0.1';LocalPort=17777} }
    }
    function Test-Config($exe,$path) {
        if ($case -in $historical -or $case -eq 'expired') {
            $value=& $exe --check-config $path
            if ($LASTEXITCODE) { throw 'Released check-config failed' }
            return $value | ConvertFrom-Json
        }
        return $candidate
    }
    function Get-CimInstance { return $script:reg }
    function Assert-ControlPortFree { if ($script:reg.ProcessId) { throw 'Still running' } }
    function Stop-Owned { $script:stopCount++; $script:reg.ProcessId=0 }
    function Remove-CandidateService { $script:reg=$null }
    function Set-Program($path,$expected) {
        if ($script:reg.PathName -cne $expected) { throw 'Wrong registration' }
        $script:reg.PathName=$path
        if ($script:cut -eq 'switch') { throw 'injected interruption' }
    }
    function Get-NetFirewallRule($Name,$DisplayName) {
        if ($Name -eq 'original' -or ($case -in $historical -and $DisplayName -eq 'z-net daemon (znetd)')) {
            return @{Name='original'}
        }
    }
    function Get-NetFirewallApplicationFilter {
        process {
            if ($case -eq 'v1-firewall' -and $script:cut -and !$candidate.handoff_present) { return @{Program='foreign'} }
            return @{Program=$script:program}
        }
    }
    function Set-NetFirewallApplicationFilter($Program) {
        process { $script:program=$Program }
    }
    function Remove-NetFirewallRule { throw 'Unexpected firewall deletion' }
    function Start-Verified($version,$operation,$alreadyRunning) {
        if ($operation -eq 'upgrade-finish') {
            $script:attempts++
            throw 'Candidate refused to start'
        }
        if ($version -ne $sourceVersion) { throw 'Wrong rollback version' }
        if ($case -in $historical -and $script:program -ne $oldProgram) { throw 'v1 started before firewall restore' }
        if ($script:cut -eq 'restart') { throw 'interrupted before start' }
        if (!$alreadyRunning) { $script:restarts++ }
        $script:reg.ProcessId=55
    }
    function Save-Stage($value) { [IO.File]::WriteAllText((Join-Path $stage 'phase'),$value) }
    function Invoke-Offline {
        $global:LASTEXITCODE=0
        switch ($args[0]) {
            '--service-receipt' { $global:LASTEXITCODE=if ($case -eq 'unknown') { 2 } else { 1 } }
            '--verify-service' { return }
            '--recover-network' { Assert-ControlPortFree }
            '--rollback-service' {
                if ($script:reg.ProcessId -or $script:noReplay) { throw 'Unexpected rollback replay' }
                Remove-Item -LiteralPath "$target.handoff-v1.json" -ErrorAction SilentlyContinue
                if ($case -in $historical) { $candidate.rollback_v1_config=$candidate.config }
                $candidate.handoff_present=$false
                $candidate.rollback_id=$id
                if ($script:cut -eq 'marker') { throw 'interrupted after marker removal' }
            }
            '--end-rollback' {
                if ($script:cut -eq 'end') { throw 'interrupted before completion' }
                $candidate.rollback_id=''
                $candidate.rollback_v1_config=''
            }
            default { throw 'Unexpected offline action' }
        }
    }
    $daemon='Invoke-Offline'
    $id='a'*32
    $cases=@('user-stop-reloaded','user-stop-starting','user-stop-repair','auto-changed','disabled','starting','running','stopped','cross-version','first-pre','first-post',
                        'cut-marker','cut-switch','cut-firewall','cut-end','foreign','unknown','tampered')
    $dual=@('dual-reset','dual-reset-stale','dual','dual-foreign','dual-expired','dual-silent','dual-timeout')
    $historical=@('historical','v1-restart','v1-end','v1-firewall','v1-mismatch')
    $cases+=$dual
    if ($env:ZNET_V1_DIR) { $cases+=$historical; $cases+=@('expired','foreign-owner') }
    foreach ($case in $cases) {
        $installRoot=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
        $stage=Join-Path $installRoot "restore-$id"
        $null=[IO.Directory]::CreateDirectory($stage)
        try {
            $target=Join-Path $installRoot 'config.toml'
            $originalBin=Join-Path $installRoot ('bin-'+('a'*32))
            $binDir=Join-Path $installRoot ('bin-'+('b'*32))
            $oldBin=Join-Path $installRoot ('bin-'+('c'*32))
            foreach ($dir in @($originalBin,$oldBin,$binDir)) {
                $null=[IO.Directory]::CreateDirectory($dir)
                foreach ($name in @('znetd.exe','znet-cli.exe','wintun.dll','easytier-core.exe','easytier-cli.exe','Packet.dll')) {
                    [IO.File]::WriteAllText((Join-Path $dir $name),$name)
                }
            }
            $previousDaemon=Join-Path $oldBin 'znetd.exe'
            $format='"{0}\znetd.exe" --service --config "{1}" --socket tcp://127.0.0.1:17777'
            $oldPath=$format -f $originalBin,$target
            $newPath=$format -f $oldBin,$target
            $first=$case.StartsWith('first-')
            $candidate=@{config='A';version='new';service_protocol=2;handoff_present=$true;rollback_id=''}
            $candidate.stop_requested=$case.StartsWith('user-stop-')
            $StartOnly=!$candidate.stop_requested
            $script:noReplay=$false
            $script:cut=if ($case.StartsWith('cut-')) { $case.Substring(4) }
                elseif ($case -eq 'v1-mismatch') { 'end' }
                elseif ($case.StartsWith('v1-')) { $case.Substring(3) } else { '' }
            $script:attempts=$script:restarts=$script:stopCount=0
            $sourceVersion='old'
            $newProgram=Join-Path $oldBin 'znetd.exe'
            $oldProgram=Join-Path $originalBin 'znetd.exe'
            $script:program=if ($case -eq 'cut-firewall') { 'foreign' } else { $newProgram }
            $rule=@{Name='original';Program=$newProgram;Previous=$oldProgram}
            $script:reg=@{PathName=$newPath;ProcessId=0;StartName='LocalSystem';StartMode='Manual'}
            if ($case -in @('auto-changed','historical')) { $script:reg.StartMode='Auto' }
            if ($case -eq 'disabled') { $script:reg.StartMode='Disabled' }
            if ($case -in @('running','user-stop-reloaded')) { $script:reg.ProcessId=82 }
            if ($case -eq 'first-pre') { $script:reg=$null }
            if ($case -eq 'foreign') { $script:reg.PathName='foreign' }
            $planned=if ($case -eq 'cross-version') { 'earlier' } else { 'new' }
            $marker=@{mode='service';target=$planned;config='A';id=$id}
            if ($case -in $dual) {
                $marker.version='old'
                $script:reg.PathName=$oldPath
                $script:reg.ProcessId=82
                $candidate.rollback_id=$id
                $candidate.handoff_expired=$case -eq 'dual-expired'
                $oldLive=[pscustomobject]@{version='old';pid=82;launch_mode='service';state='paused'
                    config='A';instance_id='restarted';service_protocol=2;handoff=$id}
                if ($case -eq 'dual-foreign') { $oldLive.handoff='other' }
                if ($case -eq 'dual-expired') { $oldLive.handoff=$null }
            }
            $marker | ConvertTo-Json | Set-Content -LiteralPath "$target.handoff-v1.json" -Encoding UTF8
            if (!$first) {
                @{PathName=$oldPath;StartName='LocalSystem';StartMode='Manual'} |
                    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $stage 'service.json') -Encoding UTF8
            }
            if ($case -in $historical -or $case -in @('expired','foreign-owner')) {
                $fixture=if ($case -in $historical) { 'historical' } else { 'expired' }
                $released=Join-Path $env:ZNET_V1_DIR $fixture
                Copy-Item -LiteralPath (Join-Path $released 'config.toml') -Destination $target
                Copy-Item -LiteralPath (Join-Path $released 'config.toml.handoff-v1.json') -Destination "$target.handoff-v1.json" -Force
                $marker=Get-Content -LiteralPath "$target.handoff-v1.json" -Raw | ConvertFrom-Json
                $candidate.config=$marker.config
                $sourceVersion=$marker.version
                $planned=$marker.target
                Copy-Item -LiteralPath (Join-Path $env:ZNET_V1_DIR "$sourceVersion\znetd.exe") -Destination $oldProgram -Force
                if ($case -in $historical) {
                    Copy-Item -LiteralPath (Join-Path $env:ZNET_V1_DIR '0.0.45\znetd.exe') -Destination $newProgram -Force
                    # Replay the exact service.json write from the released installer.
                    $legacyScript=Join-Path $env:ZNET_V1_DIR '0.0.45\scripts\install-windows-service.ps1'
                    $writer=@(Get-Content -LiteralPath $legacyScript | Where-Object { $_ -match '^\s*\$registered \| Select-Object .*service\.json' })
                    if ($writer.Count -ne 1) { throw 'Missing v0.0.45 service backup writer' }
                    $registered=[pscustomobject]@{PathName=$oldPath;StartMode='Manual';StartName='LocalSystem'}
                    & ([scriptblock]::Create($writer[0]))
                } else {
                    $oldLive=Get-Content -LiteralPath (Join-Path $released 'live') -Raw | ConvertFrom-Json
                    $script:reg.PathName=$oldPath
                    $script:reg.ProcessId=$oldLive.pid
                    $candidate.handoff_expired=$true
                    if ($case -eq 'foreign-owner') { $oldLive.handoff='other' }
                }
            }
            if ($case -notin $historical) {
                @{original=(!$first);wasRunning=(!$first -and $case -ne 'stopped');path=$newPath;config=$candidate.config
                  version=$planned;oldVersion=$sourceVersion;digest=(Read-FileDigest $newProgram)
                  oldDigest=(Read-FileDigest $oldProgram);firewall=@($rule)} |
                    ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $stage 'switch.json') -Encoding UTF8
            }
            if ($case -in @('dual-reset','dual-reset-stale')) {
                # The trusted journal still names A. A restarted process must
                # authenticate with the current reset profile, not the old A.
                $candidate.config='reset'
                $candidate.rollback_config='A'
                if ($case -eq 'dual-reset') { $oldLive.config='reset' }
            }
            if ($case -eq 'tampered') { [IO.File]::WriteAllText($newProgram,'changed') }
            if ($first) { Save-Stage 'registering' }
            elseif ($case -eq 'stopped') { Save-Stage 'pending-start' }
            elseif ($case -eq 'user-stop-repair') { Save-Stage 'repair-required' }
            else { Save-Stage 'starting' }
            $reason=$null
            $registered=$script:reg
            try { Resume-ServiceUpgrade } catch { $reason=$_ }
            if ($case -eq 'user-stop-starting') {
                if ($reason -or $script:attempts -or $script:restarts -or !$candidate.handoff_present -or
                    $script:reg.PathName -ne $newPath) { throw "Explicit stop not respected $reason" }
                $StartOnly=$true
                try { Resume-ServiceUpgrade } catch { $reason=$_ }
            }
            if ($case -in @('auto-changed','historical') -and $script:reg.StartMode -ne 'Auto') { throw 'Changed start policy overwritten' }
            if ($case -in @('dual-silent','dual-timeout')) {
                $failurePattern=if ($case -eq 'dual-silent') { 'Previous service is unreachable*' } else { 'Previous status request timed out' }
                if ($reason.Exception.Message -notlike $failurePattern -or
                    !$candidate.rollback_id -or !(Test-Path -LiteralPath "$target.handoff-v1.json") -or
                    $script:stopCount -or $script:restarts) { throw "Unsafe unresponsive recovery $reason" }
                $script:reg.ProcessId=0 # Operator stops it normally before retry.
                $reason=$null
                try { Resume-ServiceUpgrade } catch { $reason=$_ }
            }
            if ($script:cut) {
                if (!$candidate.rollback_id) { throw "Did not reach interrupt $case $reason" }
                $expectedCut=@{marker='interrupted after marker removal';switch='injected interruption'
                    firewall='Firewall ownership changed. Preserve external rule.';end='interrupted before completion'
                    restart='interrupted before start'}
                if ($reason.Exception.Message -ne $expectedCut[$script:cut]) { throw "Wrong interruption $case $reason" }
                if ($script:cut -eq 'firewall') {
                    if ($case -eq 'v1-firewall') {
                        if ($script:restarts -or $script:reg.PathName -ne $newPath) { throw 'Premature v1 restart' }
                    } elseif ($script:program -ne 'foreign') { throw 'Foreign rule overwritten' }
                    $script:program=$newProgram
                }
                if ($case -in $historical -and $script:cut -ne 'firewall') {
                    $script:noReplay=$true
                    if ($script:cut -eq 'end') {
                        Copy-Item -LiteralPath (Join-Path $released 'edited.toml') -Destination $target -Force
                        $edited=Get-Content -LiteralPath (Join-Path $released 'edited-live') -Raw | ConvertFrom-Json
                        $candidate.config=if ($case -eq 'v1-mismatch') { 'wrong' } else { $edited.config }
                    }
                    $originalHash=Read-FileDigest $target
                }
                $script:cut=''
                $reason=$null
                $registered=$script:reg
                try { Resume-ServiceUpgrade } catch { $reason=$_ }
            }
            if ($script:noReplay -and (Read-FileDigest $target) -ne $originalHash) { throw 'v1 edits lost' }
            if ($case -eq 'v1-mismatch') {
                if ($reason.Exception.Message -ne 'Restored profile mismatch' -or !$candidate.rollback_id -or
                    $script:restarts -ne 1) { throw "Unsafe v1 completion $reason" }
                continue
            }
            $negative=@{'user-stop-reloaded'='A stopped service was reloaded. Stop it before explicitly starting verification.';disabled='Unexpected backup registration';'dual-reset-stale'='Previous service changed';'dual-expired'='Previous handoff changed';'dual-foreign'='Previous handoff changed';foreign='Unexpected backup registration';unknown='Cannot read commit receipt. Preserve the service and backup.'
                tampered='Candidate executable changed';'foreign-owner'='Previous handoff changed'}
            if ($negative.ContainsKey($case)) {
                if ($reason.Exception.Message -ne $negative[$case]) { throw "Wrong failure $case $reason" }
                if (!$candidate.handoff_present -or $script:restarts -or $script:stopCount -or ($case -eq 'user-stop-reloaded' -and $script:attempts)) { throw "Unsafe rollback $case" }
            } else {
                $expectedError=if ($first -or $case -in $historical -or $case -in $dual -or $case -in @('expired','cross-version','user-stop-repair') -or $case.StartsWith('cut-')) {
                    'Interrupted upgrade rolled back. Retry the upgrade.'
                } else { 'Candidate refused to start' }
                if ($reason.Exception.Message -ne $expectedError) { throw "Wrong recovery result $case $reason" }
                if ($script:program -ne $oldProgram) { throw "Firewall not restored $case" }
                if ($case -in @('expired','dual','dual-reset') -and $script:stopCount -ne 1) { throw 'Expired original not stopped exactly once' }
                if ($candidate.handoff_present -or $candidate.rollback_id) { throw "Incomplete $case $reason" }
                if ($first -and $script:reg) { throw 'New registration remained' }
                if (!$first -and $script:reg.PathName -cne $oldPath) { throw 'Old registration missing' }
                if ($script:restarts -ne [int](!$first -and $case -ne 'stopped' -and !$candidate.stop_requested)) { throw "Wrong restart count $case" }
                if ($script:attempts -ne [int](!$first -and $case -notin $historical -and $case -notin $dual -and $case -notin @('expired','cross-version','user-stop-repair'))) { throw "Wrong attempt count $case" }
            }
            Write-Host "PASS resume $case"
        } finally { [IO.Directory]::Delete($installRoot,$true) }
    }
}
Test-ResumeScenarios

# Exercise the offline reset separately. Replace both native invocations with
# functions, and exclude the administrator bootstrap from the test entirely.
$resetPath = Join-Path $PSScriptRoot 'reset-network-windows.ps1'
$text = [IO.File]::ReadAllText($resetPath)
$text = $text.Substring($text.IndexOf('$ErrorActionPreference ='))
$text = $text.Replace('& $file --help','Invoke-Help $file').Replace('& $helper --recover-network','Invoke-Reset $helper')
if ($text.Contains('& $')) { throw 'Unmocked reset command' }
$reset = [scriptblock]::Create($text)
$bundled = 'bundled'
function Test-Path { return $true }
function Get-Item { return @{Attributes=0} }
function Invoke-Help($file) {
    $global:LASTEXITCODE=0
    if ($case -ne 'missing' -and ($file -eq $bundled -or $case -eq 'current')) { return '--recover-network' }
    return '--config'
}
function Invoke-Reset($file) {
    $script:tool = if ($file -eq $bundled) { 'bundled' } else { 'installed' }
    $global:LASTEXITCODE=[int]($case -eq 'restore-failed')
}
function Stop-Service { $script:stops++ }
function ipconfig { $script:flushed=$true }
function Get-CimInstance {
    if ($case -eq 'uninstalled') { return }
    $root = Join-Path $env:ProgramW6432 'z-net'
    $config = Join-Path $root 'config\znet.toml'
    $path = '"{0}\bin-{1}\znetd.exe" --service --config "{2}" --socket tcp://127.0.0.1:17777' -f $root, ('a'*32), $config
    $account = if ($case -eq 'foreign') { 'other' } else { 'LocalSystem' }
    $servicePid = if ($case -eq 'changed') { $script:sequence++; $script:sequence } else { 77 }
    return @{PathName=$path;ProcessId=$servicePid;StartName=$account;State='Running'}
}
$original=$env:ProgramW6432
try {
    $env:ProgramW6432=$PSScriptRoot
    foreach ($case in @('uninstalled','legacy','current','missing','foreign','changed','restore-failed')) {
        $sequence=$stops=0
        $tool=''
        $failure=$null
        $flushed=$false
        try { & $reset } catch { $failure=$_ }
        $expected = switch ($case) {
            'uninstalled' { '0,bundled,True' }
            'legacy' { '1,bundled,True' }
            'current' { '1,installed,True' }
            'restore-failed' { '1,bundled,False' }
            default { '0,,False' }
        }
        if ("$stops,$tool,$flushed" -ne $expected -or [bool]$failure -eq $flushed) {
            throw "Reset $case got [$stops,$tool,$flushed] expected [$expected]. Error $failure"
        }
        Write-Host "PASS reset $case"
    }
} finally { $env:ProgramW6432=$original }

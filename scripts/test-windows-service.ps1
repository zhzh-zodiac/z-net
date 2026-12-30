# Exercise the installer transaction against a disposable profile. Mock OS
# services, networking and registration. Never run the elevated entry point.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'install-windows-service.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$null)
$statements = $ast.EndBlock.Statements
$names = @('Read-Registration','Set-Program','Start-Verified','Assert-ControlPortFree',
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
    $id = if ($case -in @('lost-owner','foreign-handoff')) { 'another' } elseif ($prepared) { $op }
    if ($legacy -and $script:installed -eq 'old') { throw '0.0.38 has no upgrade-status' }
    $state = if ($case -eq 'legacy-offline') { 'offline' } elseif ($candidate.auto_takeover) { 'running' } else { 'paused' }
    $requested = $candidate.auto_takeover -and $case -notin @('legacy-bad-intent','legacy-stopped-fail')
    return @{pid=77;launch_mode='service';handoff=$id;config='A';state=$state;version=$script:installed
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
        'pause-takeover' {
            if (!$legacy -or !$script:active) { throw 'Unexpected pause' }
            $script:active=$false
            $script:pauses++
        }
        'upgrade-prepare' { return '{"config":"A"}' }
        'upgrade-cancel' { return '{"id":"X","state":"cancelled"}' }
        'upgrade-finish' {
            if ($case -eq 'other-before-rollback') {
                $script:installed='other'
                return '{"id":"X","state":"cancelled"}'
            }
            if ($case -eq 'bad-receipt') { return '{"id":"X","state":"cancelled"}' }
            if ($case -eq 'offline') { return '{"id":"X","state":"pending"}' }
            return '{"id":"X","state":"verified"}'
        }
        default { throw 'Unexpected command' }
    }
}
function Invoke-Recovery { $global:LASTEXITCODE = [int]($case -eq 'recovery-failed') }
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
    $s | Add-Member ScriptMethod WaitForStatus {}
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

foreach ($case in @('success','offline','recovery-failed','lost-owner','bad-receipt','before-switch','after-finish',
    'previously-stopped','foreign-handoff','register-rejected','other-before-stop','pid-before-stop','other-before-register','other-before-rollback',
    'legacy-running','legacy-paused','legacy-stopped','legacy-marker','legacy-other-pid','legacy-profile-change',
    'legacy-bad-intent','legacy-wrong-owner','legacy-port-busy','legacy-restore-error','legacy-wrong-file','legacy-stopped-fail','legacy-offline','missing-executable')) {
    $wasRunning=$case -notin @('previously-stopped','foreign-handoff','legacy-stopped','legacy-port-busy','legacy-stopped-fail','missing-executable')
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
    $previous=@{version='old';config='A'}
    $old=@{version='old';pid=77}
    $installed='old'
    $binPath='new'
    $oldBin=$binDir=$PSScriptRoot
    $firewall=@()
    $op='X'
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
        'legacy-stopped-fail' { '1,new,old,rolled-back' }
        'legacy-offline' { '1,new,new,pending' }
        'legacy-stopped' { '0,new,new,verified' }
        'legacy-marker' { '1,old,old,rolled-back' }
        'legacy-bad-intent' { '2,newold,old,rolled-back' }
        'success' { '1,new,new,verified' }
        'offline' { '1,new,new,pending' }
        'recovery-failed' { '1,,old,repair-required' }
        'lost-owner' { '0,,old,repair-required' }
        'bad-receipt' { '2,newold,old,rolled-back' }
        'before-switch' { '1,old,old,rolled-back' }
        'after-finish' { '1,new,new,starting' }
        'missing-executable' { '0,new,new,verified' }
        'previously-stopped' { '0,new,new,verified' }
        'foreign-handoff' { '1,new,old,rolled-back' }
        'register-rejected' { '1,old,old,rolled-back' }
        'other-before-stop' { '0,,other,repair-required' }
        'pid-before-stop' { '0,,old,repair-required' }
        'other-before-register' { '1,,other,repair-required' }
        'other-before-rollback' { '1,new,other,repair-required' }
        default { '0,,old,repair-required' }
    }
    $actual="$stops,$starts,$installed,$lastPhase"
    $shouldFail = $case -notin @('success','offline','previously-stopped','legacy-running','legacy-paused','legacy-stopped','legacy-offline','missing-executable')
    $shouldPause = $case -in @('legacy-running','legacy-offline','legacy-marker','legacy-bad-intent','legacy-other-pid','legacy-profile-change','legacy-restore-error')
    if ($actual -ne $expected -or [bool]$failure -ne $shouldFail -or $pauses -ne [int]$shouldPause) {
        throw "Case $case got [$actual], expected [$expected]. Error $failure"
    }
    Write-Host "PASS $case"
}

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

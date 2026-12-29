# Exercise the real installer transaction on PowerShell without any OS service,
# network, registry or filesystem writes. Never run the elevated entry point.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'install-windows-service.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$null)
$statements = $ast.EndBlock.Statements
$functions = $statements | Where-Object { $_.Name -in @('Read-Registration','Set-Program','Start-Verified') }
$transaction = $statements | Where-Object { $_ -is [Management.Automation.Language.TryStatementAst] }
if (@($functions).Count -ne 3 -or @($transaction).Count -ne 1) { throw 'Installer entry points missing' }
foreach ($fn in $functions) { . ([scriptblock]::Create($fn.Extent.Text)) }
$serviceTransaction = [scriptblock]::Create($ast.Extent.Text.Substring($transaction.Extent.StartOffset))
function Read-Status {
    $id = if ($case -in @('lost-owner','foreign-handoff')) { 'another' } elseif ($prepared) { $op }
    return @{pid=77;launch_mode='service';handoff=$id;config='A';state='paused';version=$script:installed}
}
function Invoke-Control {
    $global:LASTEXITCODE = 0
    switch ($args[2]) {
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
    if ($case -eq 'other-before-register' -and $phase -eq 'registering') { $script:installed='other' }
    if ($case -eq 'other-before-stop' -and $phase -eq 'stopping') { $script:installed='other' }
    if ($case -eq 'pid-before-stop' -and $phase -eq 'stopping') { $script:currentPid=78 }
    if ($case -eq 'before-switch' -and $phase -in @('registering','repair-required')) { throw 'disk full' }
    if ($case -eq 'after-finish' -and $phase -eq 'verified') { throw 'disk full' }
    $script:lastPhase=$phase
}
function Stop-Owned { if ($script:currentPid) { $script:stops++ }; $script:currentPid=0 }
function Start-Service { $script:starts+=$script:installed; $script:currentPid=77 }
function Invoke-CimMethod($InputObject,$MethodName,$Arguments) {
    if ($MethodName -ne 'Change') { throw 'Unexpected CIM method' }
    if ($case -eq 'register-rejected') { return @{ReturnValue=2} }
    $script:installed=$Arguments.PathName
    return @{ReturnValue=0}
}
function Test-Config { return $candidate }
function Get-Service {
    $s=[PSCustomObject]@{}
    $s | Add-Member ScriptMethod WaitForStatus {}
    return $s
}
function Get-CimInstance {
    return @{PathName=$script:installed;ProcessId=$script:currentPid;StartName='LocalSystem'}
}
function Get-NetTCPConnection { return @{OwningProcess=77} }
function Get-NetFirewallRule {}
function New-NetFirewallRule {}
function Remove-NetFirewallRule {}
function Start-Sleep { throw 'Unexpected delay' }

foreach ($case in @('success','offline','recovery-failed','lost-owner','bad-receipt','before-switch','after-finish',
    'previously-stopped','foreign-handoff','register-rejected','other-before-stop','pid-before-stop','other-before-register','other-before-rollback')) {
    $wasRunning=$case -notin @('previously-stopped','foreign-handoff')
    $checkedForSwitch=$created=$started=$stopped=$changed=$prepared=$false
    $registered=@{PathName='old';ProcessId=77;StartName='LocalSystem'}
    if (!$wasRunning) { $registered.ProcessId=0 }
    $currentPid=$registered.ProcessId
    $candidate=@{version='new';config='A'}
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
    try { . $serviceTransaction } catch { $failure=$_ }
    $expected = switch ($case) {
        'success' { '1,new,new,verified' }
        'offline' { '1,new,new,pending' }
        'recovery-failed' { '1,,old,repair-required' }
        'lost-owner' { '0,,old,repair-required' }
        'bad-receipt' { '2,newold,old,rolled-back' }
        'before-switch' { '1,old,old,rolled-back' }
        'after-finish' { '1,new,new,starting' }
        'previously-stopped' { '0,new,new,verified' }
        'foreign-handoff' { '1,new,old,rolled-back' }
        'register-rejected' { '1,old,old,rolled-back' }
        'other-before-stop' { '0,,other,repair-required' }
        'pid-before-stop' { '0,,old,repair-required' }
        'other-before-register' { '1,,other,repair-required' }
        'other-before-rollback' { '1,new,other,repair-required' }
    }
    $actual="$stops,$starts,$installed,$lastPhase"
    if ($actual -ne $expected -or [bool]$failure -ne ($case -notin @('success','offline','previously-stopped'))) {
        throw "Case $case got [$actual], expected [$expected]. Error $failure"
    }
    Write-Host "PASS $case"
}

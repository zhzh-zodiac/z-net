#Requires -RunAsAdministrator
# Disposable GitHub-hosted runner only. A stopped, non-networked fixture
# stands in for ZNetDaemon. Never start a real daemon, modify firewall rules
# or change routing, interfaces, DNS or user profiles.
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:RUNNER_OS -cne 'Windows' -or !$env:RUNNER_TEMP -or !$env:GITHUB_RUN_ID -or
    $PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess) {
    throw 'This smoke test requires a disposable GitHub-hosted Windows PowerShell runner.'
}
$installRoot=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'z-net'
if ((Test-Path -LiteralPath $installRoot) -or
    (Get-CimInstance Win32_Service -Filter "Name='ZNetMaintenance' OR Name='ZNetDaemon'" -ErrorAction Stop) -or
    (Get-Process -Name @('znet-maintainer','znetd') -ErrorAction SilentlyContinue)) {
    throw 'Not a clean runner. Refusing to touch an existing installation.'
}
if ($installRoot -cne (Join-Path $env:ProgramW6432 'z-net')) { throw 'Unexpected Program Files location' }
$ControlUserSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($ControlUserSid -notmatch '^S-1-5-21-') { throw 'Expected a runner account, not a system identity' }
$DistDir=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\target\debug')).Path
$client=Join-Path $DistDir 'znet-maintainer.exe'
$version=& $client --version
if ($LASTEXITCODE -ne 0 -or $version -cnotmatch '^znet-maintainer ([^ ]+)$') { throw 'Missing maintenance client' }
$candidate=@{version=$Matches[1]}
$op=[Guid]::NewGuid().ToString('N')
$Maintenance=$null
$RepairOnly=$false

# Extract only the shipped ACL declarations and service registration code.
# In particular never invoke the daemon installer or its top-level actions.
$source=Join-Path $PSScriptRoot 'install-windows-service.ps1'
$text=[IO.File]::ReadAllText($source)
$begin=$text.IndexOf('$ErrorActionPreference =')
$end=$text.IndexOf('$configDir =')
$names=@('Copy-ProfileFile','Read-MaintenanceRegistration','Register-Maintenance')
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$null)
$functions=@($ast.EndBlock.Statements | Where-Object { $_.Name -in $names })
if ($begin -lt 0 -or $end -le $begin -or $functions.Count -ne $names.Count) { throw 'Missing registration code' }
$bootstrap=$text.Substring($begin,$end-$begin)
if ($bootstrap -match 'ZNetDaemon|Start-Service|Stop-Service|sc\.exe|New-Service') { throw 'Unsafe bootstrap scope' }
foreach ($fn in $functions) { . ([scriptblock]::Create($fn.Extent.Text)) }
$maintenanceDir=Join-Path $installRoot 'maintenance'
$maintainer=Join-Path $maintenanceDir 'znet-maintainer.exe'
$sidFile=Join-Path $maintenanceDir 'control.sid'
$maintenancePath='"{0}" --serve' -f $maintainer
$uninstall=Join-Path $PSScriptRoot 'uninstall-windows-service.ps1'
$ast=[Management.Automation.Language.Parser]::ParseFile($uninstall,[ref]$null,[ref]$null)
$removal=@($ast.EndBlock.Statements | Where-Object { $_.Name -eq 'Revoke-Maintenance' })
if ($removal.Count -ne 1) { throw 'Missing maintenance removal' }
$remove=$removal[0].Extent.Text
if ($remove -match 'ZNetDaemon|Remove-|Stop-|Start-') { throw 'Unsafe removal scope' }

. ([scriptblock]::Create($remove))

function Invoke-Probe([string]$expected) {
    $raw=& $client --probe
    $code=$LASTEXITCODE
    $result=$raw | ConvertFrom-Json
    if ($expected -eq 'available') {
        if ($code -or $result.result -cne 'available' -or $result.protocol -ne 1) {
            throw "Registered pipe probe failed. $raw"
        }
    } elseif ($code -eq 0 -or !$result.error -or (($result.error -ceq 'not_registered') -ne ($expected -eq 'missing'))) {
        throw "Unexpected probe result for $expected. $raw"
    }
}
function Wait-MaintenanceExit([switch]$Deleted) {
    $end=[DateTime]::UtcNow.AddSeconds(45)
    do {
        $reg=Read-MaintenanceRegistration
        if ($Deleted -and !$reg) { return }
        if (!$Deleted -and $reg.State -eq 'Stopped' -and !$reg.ProcessId) { return }
        Start-Sleep -Milliseconds 300
    } while ([DateTime]::UtcNow -lt $end)
    throw 'Maintenance service did not exit on idle'
}

function Assert-StoppedFixture([string]$verb,[bool]$automatic) {
    $raw=& $client $verb
    $code=$LASTEXITCODE
    $result=$raw | ConvertFrom-Json
    if ($code -or $result.result -cne 'done' -or $result.version -cne '0.0.47' -or
        $result.running -ne $false -or $result.pending_start -ne $false -or $result.auto_start -ne $automatic) {
        throw "Unexpected stopped-service response during $verb. $raw"
    }
    $reg=Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
    $mode=if ($automatic) { 'Auto' } else { 'Manual' }
    if ($reg.PathName -cne $image -or $reg.StartMode -cne $mode -or $reg.State -ne 'Stopped' -or $reg.ProcessId) {
        throw "Unexpected SCM state during $verb"
    }
}

function Test-StoppedFixture {
    $bin=Join-Path $installRoot ('bin-'+[Guid]::NewGuid().ToString('N'))
    $config=Join-Path $installRoot 'config'
    $program=Join-Path $bin 'znetd.exe'
    $profilePath=Join-Path $config 'znet.toml'
    $image='"{0}" --service --config "{1}" --socket tcp://127.0.0.1:17777' -f $program,$profilePath
    $created=$false
    if ((Test-Path -LiteralPath $bin) -or (Test-Path -LiteralPath $config) -or
        (Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop)) {
        throw 'Unexpected existing daemon on smoke runner'
    }
    try {
        Open-ProtectedDirectory $bin $installAcl
        Open-ProtectedDirectory $config $installAcl
        [IO.File]::WriteAllText($profilePath,'windows-maintenance-fixture',[Text.Encoding]::ASCII)
        # Build only this checked-in fixture with the CI toolchain. It cannot
        # start as a service and rejects all commands except --check-config.
        $compiler=(Get-Command rustc.exe -CommandType Application -ErrorAction Stop).Source
        $fixturePath=Join-Path $PSScriptRoot 'windows-maintenance-fixture.rs'
        & $compiler '--edition=2021' '--crate-name' 'znet_smoke' $fixturePath '-o' $program
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $program -PathType Leaf)) { throw 'Fixture build failed' }
        $service=New-Service -Name ZNetDaemon -BinaryPathName $image -DisplayName 'z-net CI stopped fixture' -StartupType Manual
        $created=$true
        $service.Dispose()
        Assert-StoppedFixture 'status' $false
        Assert-StoppedFixture 'enable' $true
        Assert-StoppedFixture 'status' $true
        Assert-StoppedFixture 'disable' $false
        Assert-StoppedFixture 'status' $false
        Write-Host 'PASS real pipe and LocalSystem script, stopped service and persisted startup preferences'
    } finally {
        if ($created) {
            $registered=Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
            if ($registered.PathName -cne $image -or $registered.State -ne 'Stopped' -or $registered.ProcessId) {
                throw 'Refusing to delete a different service'
            }
            & "$env:SystemRoot\System32\sc.exe" delete ZNetDaemon | Out-Null
            if ($LASTEXITCODE) { throw 'Cannot remove temporary daemon registration' }
            $limit=[DateTime]::UtcNow.AddSeconds(15)
            while (Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop) {
                if ([DateTime]::UtcNow -gt $limit) { throw 'Temporary registration did not retire' }
                Start-Sleep -Milliseconds 150
            }
        }
        if (Test-Path -LiteralPath $bin) {
            Open-ProtectedDirectory $bin $installAcl -VerifyOnly
            foreach ($name in @('znetd.exe','znetd.pdb','znetd.ilk')) {
                [IO.File]::Delete((Join-Path $bin $name))
            }
            [IO.Directory]::Delete($bin)
        }
        if (Test-Path -LiteralPath $config) {
            Open-ProtectedDirectory $config $installAcl -VerifyOnly
            [IO.File]::Delete($profilePath)
            [IO.Directory]::Delete($config)
        }
    }
}

Invoke-Probe 'missing'
try {
    . ([scriptblock]::Create($bootstrap))
    Register-Maintenance
    $reg=Read-MaintenanceRegistration
    if (!$reg -or $reg.State -ne 'Stopped' -or $reg.ProcessId) { throw 'Unexpected automatic start' }
    $descriptor=(& "$env:SystemRoot\System32\sc.exe" sdshow ZNetMaintenance | Out-String).Trim()
    if ($LASTEXITCODE) { throw 'Cannot read SCM descriptor' }
    $dacl=[Security.AccessControl.RawSecurityDescriptor]::new($descriptor).DiscretionaryAcl
    $grant=@($dacl | Where-Object { $_.SecurityIdentifier.Value -ceq $ControlUserSid })
    if ($grant.Count -ne 1 -or $grant[0].AccessMask -ne 21 -or $grant[0].AceType -ne 'AccessAllowed') {
        throw 'Operator has unexpected SCM rights'
    }
    Invoke-Probe 'available'
    $first=(Read-MaintenanceRegistration).ProcessId
    Invoke-Probe 'available'
    if (!$first -or (Read-MaintenanceRegistration).ProcessId -ne $first) { throw 'Expected one on-demand service instance' }
    Test-StoppedFixture
    Wait-MaintenanceExit
    # Keep the SCM grant unchanged and change only the private operator
    # binding. A still-authorized caller must not pass the pipe check.
    [IO.File]::WriteAllText($sidFile,'S-1-5-19',[Text.Encoding]::ASCII)
    Invoke-Probe 'denied'
    Wait-MaintenanceExit
    [IO.File]::WriteAllText($sidFile,$ControlUserSid,[Text.Encoding]::ASCII)
    Invoke-Probe 'available'
    Wait-MaintenanceExit
    Revoke-Maintenance
    Wait-MaintenanceExit -Deleted
    Invoke-Probe 'missing'
    Write-Host 'PASS LocalSystem SCM registration, ACL, on-demand pipe, reconnect, SID refusal, idle exit and uninstall'
} finally {
    if (Read-MaintenanceRegistration) {
        Revoke-Maintenance
        Wait-MaintenanceExit -Deleted
    }
    # A clean runner starts without this directory. Never recurse into unknown files.
    if (Test-Path -LiteralPath $maintenanceDir) {
        Open-ProtectedDirectory $maintenanceDir $privateAcl -VerifyOnly
        foreach ($name in @('control.sid','znet-maintainer.exe','transaction.lock','maintenance.log')) {
            [IO.File]::Delete((Join-Path $maintenanceDir $name))
        }
        [IO.Directory]::Delete($maintenanceDir)
    }
    if (Test-Path -LiteralPath $installRoot) {
        [IO.File]::Delete((Join-Path $installRoot 'service.lock'))
        [IO.Directory]::Delete($installRoot)
    }
}

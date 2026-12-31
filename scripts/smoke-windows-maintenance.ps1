#Requires -RunAsAdministrator
# Disposable GitHub-hosted runner only. The daemon, firewall, interfaces, DNS,
# routing table and user profiles are outside the scope of this smoke check.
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
$removal=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'uninstall-windows-service.ps1'))
$begin=$removal.IndexOf('$maintenance =')
$end=$removal.IndexOf('$service = if')
if ($begin -lt 0 -or $end -le $begin) { throw 'Missing maintenance removal' }
$remove=$removal.Substring($begin,$end-$begin)
if ($remove -match 'ZNetDaemon|Remove-|Stop-|Start-') { throw 'Unsafe removal scope' }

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
    Wait-MaintenanceExit
    # Keep the SCM grant unchanged and change only the private operator
    # binding. A still-authorized caller must not pass the pipe check.
    [IO.File]::WriteAllText($sidFile,'S-1-5-19',[Text.Encoding]::ASCII)
    Invoke-Probe 'denied'
    Wait-MaintenanceExit
    [IO.File]::WriteAllText($sidFile,$ControlUserSid,[Text.Encoding]::ASCII)
    Invoke-Probe 'available'
    Wait-MaintenanceExit
    & ([scriptblock]::Create($remove))
    Wait-MaintenanceExit -Deleted
    Invoke-Probe 'missing'
    Write-Host 'PASS LocalSystem SCM registration, ACL, on-demand pipe, reconnect, SID refusal, idle exit and uninstall'
} finally {
    if (Read-MaintenanceRegistration) {
        & ([scriptblock]::Create($remove))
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
    if (Test-Path -LiteralPath $installRoot) { [IO.Directory]::Delete($installRoot) }
}

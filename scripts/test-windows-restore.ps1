# Run with -NoProfile from a non-elevated shell, including PowerShell on macOS.
# The commands in the production recovery script act on the objects below.
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '../crates/znet-daemon/src/windows_mode/restore.ps1'
$program = [scriptblock]::Create([IO.File]::ReadAllText($path))
$marker = 'z-net-managed-test'
$guid = '265f84d1-56fa-4bf4-b16b-296ecf13fd98'
$prefix = '0.0.0.0/1'
function Assert-True($value, $description) {
    if (!$value) { throw "Assertion failed: $description" }
}
function Invoke-Plan($op) {
    $p = $script:record | ConvertFrom-Json
    $answer = & $program
    if ($op -ne 'restore') { return $answer }
    $report = $answer | ConvertFrom-Json
    if (!$report -or $null -eq $report.pending) { throw 'missing restoration receipt' }
    if ($report.pending.Count) {
        $p | Add-Member -Force -NotePropertyName pending -NotePropertyValue @($report.pending)
        $script:record = $p | ConvertTo-Json -Depth 5
        throw ($report.errors -join ', ')
    }
}
function Expect-Conflict($operation, $reason) {
    try { Invoke-Plan $operation | Out-Null } catch {
        if ($_.Exception.Message -like "*$reason*") { return }
        throw
    }
    throw "Did not reject $reason"
}

# Keep the test independent of the registry, networking stack and driver.
function Get-NetAdapter { $script:devices }
function Get-NetRoute { $script:table }
function Get-NetIPAddress { $script:addresses }
function Get-NetIPInterface { $script:nic }
function Get-DnsClientNrptRule { $script:policies }
function Get-DnsClientNrptPolicy { $script:effective }
function Get-DnsClientServerAddress { [pscustomobject]@{ ServerAddresses = $script:dns } }
function Get-ItemProperty {
    param($LiteralPath)
    Assert-True ($LiteralPath.EndsWith("\{$script:guid}")) 'registry adapter GUID'
    [pscustomobject]@{NameServer=($script:dns -join ',')}
}
function Find-NetRoute { [pscustomobject]@{InterfaceIndex=$script:preferred} }
function Remove-DnsClientNrptRule {
    param($Name,[switch]$Force)
    Assert-True ($Name -eq 'ours') 'foreign NRPT rule'
    $script:policies = @($script:policies | Where-Object { $_.Name -ne $Name })
}
function Set-DnsClientServerAddress {
    param([Parameter(ValueFromPipeline)]$InputObject, $ServerAddresses, [switch]$ResetServerAddresses)
    process {
        if ($ResetServerAddresses) { $script:dns = @() }
        else { $script:dns = @($ServerAddresses) }
    }
}
function Remove-NetRoute {
    param([Parameter(ValueFromPipeline)]$InputObject, $Confirm)
    process {
        Assert-True ($InputObject.InterfaceIndex -eq 11) 'foreign route'
        $script:table = @($script:table | Where-Object { $_ -ne $InputObject })
    }
}
function Remove-NetIPAddress {
    param([Parameter(ValueFromPipeline)]$InputObject, $Confirm)
    process {
        Assert-True ($InputObject.IPAddress -eq '100.127.255.1') 'foreign address'
        $script:addresses = @()
    }
}
function Set-NetIPInterface {
    param($InterfaceIndex,$AddressFamily,$NlMtuBytes,$PolicyStore,$Dhcp)
    Assert-True ($InterfaceIndex -eq 11) 'foreign interface'
    if ($NlMtuBytes) { $script:nic.NlMtuBytes = $NlMtuBytes }
    if ($Dhcp -and !$script:ignoreDhcp) { $script:nic.Dhcp = $Dhcp }
}
function netsh {
    Assert-True (($args -join ' ') -eq 'interface ipv4 set address name=11 static 10.0.0.2 255.255.255.0') 'original static IP and mask'
    if ($script:dropStatic) {
        $script:addresses = @()
        $script:LASTEXITCODE = 1
        return
    }
    $script:addresses = @([pscustomobject]@{InterfaceIndex=11;IPAddress='10.0.0.2';PrefixLength=24})
    $script:LASTEXITCODE = 0
}
function New-Fixture([switch]$Static) {
    $script:ignoreDhcp = $false
    $script:dropStatic = $false
    $script:devices = @(
        [pscustomobject]@{ifIndex=11; InterfaceGuid=$guid; Name='znet0'}
        [pscustomobject]@{ifIndex=7; InterfaceGuid='{8ea90fd6-866e-4d81-b2b5-a80470ef59ea}'; Name='Ethernet'}
    )
    $script:nic = [pscustomobject]@{NlMtuBytes=1500; Dhcp='Enabled'}
    $script:dns = @()
    $script:addresses = @()
    if ($Static) {
        $script:nic.Dhcp = 'Disabled'
        $script:dns = @('192.0.2.53','192.0.2.54')
        $script:addresses = @([pscustomobject]@{InterfaceIndex=11;IPAddress='10.0.0.2';PrefixLength=24})
    }
    $script:table = @([pscustomobject]@{DestinationPrefix=$prefix; InterfaceIndex=7; NextHop='192.0.2.1'})
    $script:record = @{
        index=11; physical=7; guid=''; physical_guid=''; dns=@(); ip=$null; prefix=$null; use_dns=$true
        dhcp=$false; mtu=0; target_mtu=1360; routes=@(@{index=11;prefix=$prefix;via='0.0.0.0'})
    } | ConvertTo-Json -Depth 5
    $script:record = Invoke-Plan 'capture'
    $script:policies = @(
        [pscustomobject]@{Name='other';Comment='third-party';Namespace='.example.org';NameServers='192.0.2.1'}
        [pscustomobject]@{Name='ours';Comment=$marker;Namespace='.';NameServers='198.18.0.1'}
    )
    $script:effective = @($script:policies[1])
    $script:preferred = 11
    $script:table += [pscustomobject]@{DestinationPrefix=$prefix;InterfaceIndex=11;NextHop='0.0.0.0'}
    $script:nic.NlMtuBytes = 1360
    $script:nic.Dhcp = 'Disabled'
    $script:addresses = @([pscustomobject]@{InterfaceIndex=11;IPAddress='100.127.255.1';PrefixLength=30})
    $script:dns = @('198.18.0.1')
}
foreach ($static in @($false,$true)) {
    New-Fixture -Static:$static
    Invoke-Plan 'verify'
    Assert-True ((Invoke-Plan 'inspect') -eq 'healthy') 'healthy active policy'
    Invoke-Plan 'restore'
    Invoke-Plan 'restore'
    Assert-True ($table.Count -eq 1 -and $table[0].InterfaceIndex -eq 7) 'foreign route preserved'
    Assert-True ($policies.Count -eq 1 -and $policies[0].Name -eq 'other') 'foreign NRPT preserved'
    Assert-True ($nic.NlMtuBytes -eq 1500) 'MTU'
    if ($static) {
        Assert-True (($dns -join ',') -eq '192.0.2.53,192.0.2.54' -and $addresses[0].IPAddress -eq '10.0.0.2') 'static settings'
    } else {
        Assert-True (!$dns.Count -and !$addresses.Count -and $nic.Dhcp -eq 'Enabled') 'automatic settings'
    }
}
New-Fixture
$preferred = 7
Expect-Conflict 'inspect' 'another interface owns'
$preferred = 11
$table = @($table[0])
Assert-True ((Invoke-Plan 'inspect') -eq "11|$prefix") 'missing route report'
New-Fixture
$dns = @('203.0.113.53')
Invoke-Plan 'restore'
Assert-True (($dns -join ',') -eq '203.0.113.53') 'external DNS preserved'
New-Fixture
$dns += '203.0.113.53'
Expect-Conflict 'restore' 'mixed DNS'
Assert-True ($dns.Count -eq 2 -and $table.Count -eq 1) 'partial restoration'
New-Fixture
$devices[0].InterfaceGuid = $devices[1].InterfaceGuid
Expect-Conflict 'restore' 'adapter index reused'
Assert-True ($dns[0] -eq '198.18.0.1' -and $table.Count -eq 2) 'reused adapter untouched'
# A vanished temporary adapter is different from the same adapter reindexed.
New-Fixture
$devices = @($devices[1])
$table = @($table[0])
Invoke-Plan 'restore'
Assert-True ($policies.Count -eq 1 -and $table.Count -eq 1) 'removed adapter still cleans up NRPT'
New-Fixture
$devices[0].ifIndex = 14
$table[1].InterfaceIndex = 14
$addresses[0].InterfaceIndex = 14
Expect-Conflict 'restore' 'adapter index changed'
$parts = ($record | ConvertFrom-Json).pending
Assert-True ($parts -contains 'dns' -and $parts -contains 'address' -and $parts -contains 'mtu' -and $parts -contains 'route-0') 'moved adapter evidence retained'
Assert-True ($policies.Count -eq 1 -and $table.Count -eq 2 -and $dns[0] -eq '198.18.0.1') 'unambiguous NRPT restored independently'
$devices[0].ifIndex = 11
$table[1].InterfaceIndex = 11
$addresses[0].InterfaceIndex = 11
Invoke-Plan 'restore'
Assert-True ($dns.Count -eq 0 -and $table.Count -eq 1 -and $nic.Dhcp -eq 'Enabled') 'retry original index'
New-Fixture
$policies[1].Namespace = '.changed'
Expect-Conflict 'restore' 'conflicting NRPT'
Assert-True ($policies.Count -eq 2) 'modified rule preserved'
# After an incomplete restore, routes recreated by another owner must survive.
$again = [pscustomobject]@{DestinationPrefix=$prefix;InterfaceIndex=11;NextHop='0.0.0.0'}
$table += $again
$policies = @($policies[0])
$nic.NlMtuBytes = 1360
$dns = @('198.18.0.1')
Invoke-Plan 'restore'
Assert-True ($table.Count -eq 2 -and $nic.NlMtuBytes -eq 1360 -and $dns[0] -eq '198.18.0.1') 'retry touches only pending NRPT'
New-Fixture -Static
$dropStatic = $true
Expect-Conflict 'restore' 'address restoration failed'
Assert-True (!$addresses.Count -and $nic.Dhcp -eq 'Disabled') 'netsh interrupted before adding static IP'
$dropStatic = $false
Invoke-Plan 'restore'
Assert-True ($addresses.Count -eq 1 -and $addresses[0].IPAddress -eq '10.0.0.2') 'retry interrupted static reset'
New-Fixture -Static
$dropStatic = $true
Expect-Conflict 'restore' 'address restoration failed'
$nic.Dhcp = 'Enabled'
Invoke-Plan 'restore'
Assert-True (!$addresses.Count -and $nic.Dhcp -eq 'Enabled') 'external DHCP change preserved on static retry'
New-Fixture -Static
$dropStatic = $true
Expect-Conflict 'restore' 'address restoration failed'
$addresses = @([pscustomobject]@{InterfaceIndex=11;IPAddress='192.0.2.12';PrefixLength=24})
Invoke-Plan 'restore'
Assert-True ($addresses[0].IPAddress -eq '192.0.2.12') 'external static address preserved on static retry'
New-Fixture
$ignoreDhcp = $true
Expect-Conflict 'restore' 'DHCP restoration failed'
Assert-True (!$addresses.Count -and $nic.Dhcp -eq 'Disabled') 'interrupted after own address removal'
$ignoreDhcp = $false
Invoke-Plan 'restore'
Assert-True ($nic.Dhcp -eq 'Enabled') 'retry when own address is gone'
New-Fixture
$addresses = @([pscustomobject]@{InterfaceIndex=11;IPAddress='192.0.2.12';PrefixLength=24})
Invoke-Plan 'restore'
Assert-True ($nic.Dhcp -eq 'Disabled' -and $addresses[0].IPAddress -eq '192.0.2.12') 'external static address preserved'
'PASS  Windows recovery plan on simulated adapters, routes and DNS'

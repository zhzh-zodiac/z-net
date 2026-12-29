# $p is typed JSON supplied by znetd, $marker is specific to this takeover.
$adapters = @(Get-NetAdapter -IncludeHidden)
$adapter = $adapters | Where-Object { $_.ifIndex -eq $p.index }
$physical = $adapters | Where-Object { $_.ifIndex -eq $p.physical }
$routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore)
function Find-ExactRoute($r) {
    $routes | Where-Object { $_.DestinationPrefix -eq $r.prefix -and $_.InterfaceIndex -eq $r.index -and $_.NextHop -eq $r.via }
}
function Get-StaticDns($guid) {
    # Network cmdlets can emit a GUID with or without braces. The registry
    # always uses the braced form. Compare only the IPv4 DNS values we own.
    $id = ([guid]$guid).ToString('B')
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$id"
    $val = (Get-ItemProperty -LiteralPath $key).NameServer
    @($val -split '[,\s]+' | Where-Object { $_ } | ForEach-Object {
        $addr = [ipaddress]$_
        if ($addr.AddressFamily -eq 'InterNetwork') { $addr.ToString() }
    })
}
function Read-Adapter {
    Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $p.index
}
function Read-Mtu {
    $item = Read-Adapter
    $value = if ($item.NlMtuBytes) { $item.NlMtuBytes } else { $item.NlMtu }
    if ([int]$value -lt 576) { throw 'cannot verify interface MTU' }
    [int]$value
}
function Read-Address {
    Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -eq $p.index -and $_.IPAddress -notlike '169.254.*' }
}
function Read-Managed {
    Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $marker }
}
function Test-OriginalDns {
    ((@(Get-StaticDns $p.guid) -join ',') -eq ($p.dns -join ','))
}
if ($op -eq 'capture') {
    if (!$adapter.InterfaceGuid -or !$physical.InterfaceGuid -or $adapter.Name -ne 'znet0') { throw 'cannot identify network adapters' }
    $p.guid = [string]$adapter.InterfaceGuid
    $p.physical_guid = [string]$physical.InterfaceGuid
    $ipif = Read-Adapter
    $p.mtu = Read-Mtu
    $p.dhcp = $ipif.Dhcp -eq 'Enabled'
    $p.dns = @(Get-StaticDns $p.guid)
    if ($p.dns -contains '198.18.0.1') { throw 'unowned adapter DNS' }
    $ips = @(Read-Address)
    if ($ips.Count -gt 1) { throw 'ambiguous adapter address' }
    if ($ips.Count) {
        $p.ip = $ips[0].IPAddress
        $p.prefix = [int]$ips[0].PrefixLength
    }
    foreach ($r in $p.routes) { if (Find-ExactRoute $r) { throw "route already exists: $($r.prefix)" } }
    $p | ConvertTo-Json -Depth 5 -Compress
    return
}
$ownsAdapter = $adapter -and [string]$adapter.InterfaceGuid -eq $p.guid
if ($op -eq 'identity') {
    if (!$ownsAdapter) { throw 'Wintun identity changed' }
    return
}
if ($op -in @('verify','inspect')) {
    if (!$ownsAdapter -or [string]$physical.InterfaceGuid -ne $p.physical_guid) { throw 'adapter changed during takeover' }
    if ((Read-Mtu) -ne $p.target_mtu -or !(Read-Address | Where-Object { $_.IPAddress -eq '100.127.255.1' -and $_.PrefixLength -eq 30 })) { throw 'adapter verification failed' }
    $missing = @()
    foreach ($r in $p.routes) {
        $exact = @(Find-ExactRoute $r)
        if ($exact.Count -eq 1) { continue }
        if ($exact.Count -or ($routes | Where-Object { $_.DestinationPrefix -eq $r.prefix -and $_.InterfaceIndex -eq $r.index })) { throw "conflicting route: $($r.prefix)" }
        $missing += "$($r.index)|$($r.prefix)"
    }
    if ($missing.Count -and $op -eq 'verify') { throw 'required route verification failed' }
    if ($p.use_dns) {
        $owned = @(Read-Managed)
        if ($owned.Count -ne 1 -or ($owned.Namespace -join ',') -ne '.' -or ($owned.NameServers -join ',') -ne '198.18.0.1') { throw 'NRPT verification failed' }
        if ((@(Get-StaticDns $p.guid) -join ',') -ne '198.18.0.1') { throw 'adapter DNS verification failed' }
        if ($op -eq 'inspect') {
            $effective = @(Get-DnsClientNrptPolicy -Effective | Where-Object { $_.Namespace -contains '.' })
            $active = Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceIndex $p.index
            if ($effective.Count -ne 1 -or ($effective.NameServers -join ',') -ne '198.18.0.1' -or
                ($active.ServerAddresses -join ',') -ne '198.18.0.1') { throw 'external DNS policy takes precedence' }
            if (!$missing.Count) {
                $best = Find-NetRoute -RemoteIPAddress '198.18.0.1' | Select-Object -First 1
                if ($best.InterfaceIndex -ne $p.index) { throw 'another interface owns the DNS route' }
            }
        }
    }
    if ($op -eq 'inspect') {
        if ($missing.Count) { $missing } else { 'healthy' }
    }
    return
}
if ($op -ne 'restore') { throw 'unknown network recovery operation' }

# The caller persists only these failed parts of a composite operation. Keep
# the route indices stable by referring to positions in the original plan.
$issues = @()
$pending = @()
# A missing temporary adapter can be skipped, but a surviving GUID with a
# different index may still own the captured address, DNS, MTU or routes.
$movedTun = @($adapters | Where-Object { $_.ifIndex -ne $p.index -and [string]$_.InterfaceGuid -eq $p.guid } | Select-Object -ExpandProperty ifIndex)
$movedPhysical = @($adapters | Where-Object { $_.ifIndex -ne $p.physical -and [string]$_.InterfaceGuid -eq $p.physical_guid } | Select-Object -ExpandProperty ifIndex)
$hasTun = $adapter -or $movedTun.Count
function Assert-OriginalTun {
    if (!$adapter) { throw 'adapter index changed' }
    if (!$ownsAdapter) { throw 'adapter index reused' }
}
function Test-Needed($key) {
    $null -eq $p.pending -or $p.pending -contains $key
}
if ($p.use_dns -and (Test-Needed 'nrpt')) {
    try {
        foreach ($rule in @(Read-Managed)) {
            if (($rule.Namespace -join ',') -ne '.' -or ($rule.NameServers -join ',') -ne '198.18.0.1') { throw 'conflicting NRPT changes' }
            Remove-DnsClientNrptRule -Name $rule.Name -Force
        }
        if (Read-Managed) { throw 'NRPT removal failed' }
    } catch { $pending += 'nrpt'; $issues += $_.Exception.Message }
}
if ($p.use_dns -and (Test-Needed 'dns') -and $hasTun) {
    try {
        Assert-OriginalTun
        $current = @(Get-StaticDns $p.guid)
        if ($current -contains '198.18.0.1') {
            if ($current.Count -ne 1) { throw 'mixed DNS settings' }
            $v4 = Get-DnsClientServerAddress -InterfaceIndex $p.index -AddressFamily IPv4
            if ($p.dns.Count) { $v4 | Set-DnsClientServerAddress -ServerAddresses $p.dns }
            else { $v4 | Set-DnsClientServerAddress -ResetServerAddresses }
            if (!(Test-OriginalDns)) { throw 'adapter DNS restoration failed' }
        }
    } catch { $pending += 'dns'; $issues += $_.Exception.Message }
}
for ($i = 0; $i -lt $p.routes.Count; $i++) {
    if (!(Test-Needed "route-$i")) { continue }
    $r = $p.routes[$i]
    try {
        $found = @(Find-ExactRoute $r)
        if (!$found.Count) {
            $moved = if ($r.index -eq $p.index) { $movedTun } else { $movedPhysical }
            if ($moved -and ($routes | Where-Object { $moved -contains $_.InterfaceIndex -and $_.DestinationPrefix -eq $r.prefix -and $_.NextHop -eq $r.via })) {
                throw "adapter index changed for route $($r.prefix)"
            }
            continue
        }
        if ($found.Count -ne 1 -or ($r.index -eq $p.index -and !$ownsAdapter) -or
            ($r.index -eq $p.physical -and [string]$physical.InterfaceGuid -ne $p.physical_guid) -or
            ($r.index -ne $p.index -and $r.index -ne $p.physical)) { throw 'route identity changed' }
        $found | Remove-NetRoute -Confirm:$false
        $routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore)
        if (Find-ExactRoute $r) { throw "route still present: $($r.prefix)" }
    } catch { $pending += "route-$i"; $issues += $_.Exception.Message }
}
if ($hasTun -and (Test-Needed 'mtu')) {
    try {
        Assert-OriginalTun
        if ((Read-Mtu) -eq $p.target_mtu -and $p.mtu -ne $p.target_mtu) {
            Set-NetIPInterface -InterfaceIndex $p.index -AddressFamily IPv4 -NlMtuBytes $p.mtu -PolicyStore ActiveStore
            if ((Read-Mtu) -ne $p.mtu) { throw 'MTU restoration failed' }
        }
    } catch { $pending += 'mtu'; $issues += $_.Exception.Message }
}
if ($hasTun -and (Test-Needed 'address')) {
    try {
        Assert-OriginalTun
        $current = @(Read-Address)
        $ownsAddress = $current.IPAddress -contains '100.127.255.1'
        if ($ownsAddress -and ($current.Count -ne 1 -or $current[0].PrefixLength -ne 30)) { throw 'mixed adapter addresses' }
        # netsh can fail after clearing our address. Retry only a recorded
        # failure on this same empty adapter, never a new IP or DHCP setting.
        $retryStatic = $p.ip -and !$p.dhcp -and !$current.Count -and
            ($p.pending -contains 'address') -and (Read-Adapter).Dhcp -eq 'Disabled'
        if ($ownsAddress -or $retryStatic) {
            if ($p.ip -and !$p.dhcp) {
                $mask = (0..3 | ForEach-Object { [int](256 - [math]::Pow(2, (8 - [math]::Max(0,[math]::Min(8,([int]$p.prefix - 8 * $_)))))) }) -join '.'
                & netsh interface ipv4 set address "name=$($p.index)" static $p.ip $mask | Out-Null
                if ($LASTEXITCODE -or !(Read-Address | Where-Object { $_.IPAddress -eq $p.ip -and $_.PrefixLength -eq $p.prefix })) { throw 'address restoration failed' }
            } else {
                $current | Remove-NetIPAddress -Confirm:$false
                $current = @(Read-Address)
                if ($current.IPAddress -contains '100.127.255.1') { throw 'address still present' }
            }
        }
        # A previous attempt can have removed our address and failed before
        # restoring DHCP. Never replace an unrelated static address on retry.
        if ($p.dhcp -and !$current.Count -and (Read-Adapter).Dhcp -ne 'Enabled') {
            Set-NetIPInterface -InterfaceIndex $p.index -AddressFamily IPv4 -Dhcp Enabled
            if ((Read-Adapter).Dhcp -ne 'Enabled') { throw 'DHCP restoration failed' }
        }
    } catch { $pending += 'address'; $issues += $_.Exception.Message }
}
@{ pending = $pending; errors = $issues } | ConvertTo-Json -Compress

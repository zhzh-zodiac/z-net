#!/usr/bin/env bash
# CONFIG PRIVATE_KEY_FILE EASYTIER_TUN WG_UDP_PORT [OUT_IFACE=CIDR ...]
# With no destinations, only the two gateway services are reachable.
set -euo pipefail
umask 077
source "$(dirname "$0")/teardown-linux-mobile-gateway.sh"
(( $# >= 4 )) || die "usage: $0 CONFIG KEY_FILE ET_TUN WG_PORT [IFACE=CIDR ...]"
command -v python3 >/dev/null || die "Python 3.11+ required"
iface=$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["daemon"]["mobile_gateway"].get("interface","wg-znet0"))' "$1")
preflight
[[ -e /sys/module/wireguard ]] || modprobe wireguard || die "kernel WireGuard required"
[[ $3 =~ ^[a-zA-Z0-9_.-]{1,15}$ && -e /sys/class/net/$3/tun_flags ]] ||
    die "native EasyTier TUN required; --no-tun and unprivileged containers unsupported"
ip -o link show dev "$3" up | grep . >/dev/null || die "EasyTier TUN down"
tmp=$(mktemp -d /run/znet-mobile.XXXXXXXX)
trap 'rm -f "$tmp/wg" "$tmp/rules" "$tmp/address"; rmdir "$tmp"' EXIT
if nft list table inet ZNET_MOBILE_GW >/dev/null 2>&1; then
    echo 'delete table inet ZNET_MOBILE_GW' >"$tmp/rules"
fi
python3 - "$tmp" "$iface" "$@" <<'PY'
import base64, ipaddress as ip, json, pathlib, re, subprocess, sys, tomllib
out, iface, config, key, et, port, *routes = sys.argv[1:]
out = pathlib.Path(out)
c = tomllib.load(open(config, 'rb'))['daemon']['mobile_gateway']
def require(ok, message):
    if not ok:
        sys.exit(message)
def check_key(s):
    b = base64.b64decode(s, validate=True)
    require(len(b)==32 and any(b) and base64.b64encode(b).decode()==s, 'invalid WireGuard key')
    return s
require(c.get('enabled') is True and iface==c.get('interface','wg-znet0'), 'gateway disabled or interface changed')
net = ip.ip_network(c['tunnel_cidr'])
addr = ip.ip_address(c['listen_ip'])
require(net.prefixlen>0 and addr in net and not addr.is_unspecified and not addr.is_multicast, 'invalid listen address')
family = 'ip' if net.version==4 else 'ip6'
control, dns = c.get('control_port',10797), c.get('dns_port',5353)
require(all(type(p)==int and 0<p<=65535 for p in (control,dns,int(port))) and control not in range(10798,10802) and dns!=control,'invalid ports')
require(not pathlib.Path(key).stat().st_mode & 0o077, 'use chmod 600 for private key')
private = check_key(pathlib.Path(key).read_text().strip())
wg = [f'[Interface]\nPrivateKey = {private}\nListenPort = {int(port)}']
ids, keys, ips = set(), set(), {addr}
for d in c.get('devices', []):
    a, k = ip.ip_address(d['tunnel_ip']), check_key(d['public_key'])
    require(not a.is_unspecified and not a.is_multicast and a in net and a not in ips and k not in keys and d['id'] not in ids,'invalid/duplicate peer')
    ips.add(a); keys.add(k); ids.add(d['id'])
    if not d.get('revoked',False):
        wg.append(f'[Peer]\nPublicKey = {k}\nAllowedIPs = {a}/{net.max_prefixlen}')
(out/'wg').write_text('\n'.join(wg)+'\n')
(out/'address').write_text(f'{addr}/{net.prefixlen}')
if routes:
    flag = '/proc/sys/net/ipv4/ip_forward' if net.version==4 else '/proc/sys/net/ipv6/conf/all/forwarding'
    require(pathlib.Path(flag).read_text().strip()=='1', f'enable forwarding first: {flag}')
forward, nat = [], []
for route in routes:
    dev, raw = route.split('=',1)
    dest = ip.ip_network(raw)
    require(re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}',dev) and dev!=iface and dest.version==net.version and not dest.overlaps(net),'invalid forwarding rule')
    path = json.loads(subprocess.check_output(['ip','-j','route','get',str(next(dest.hosts()))]))
    require(path[0].get('dev')==dev, 'target not reachable via requested interface')
    match = f'iifname "{iface}" oifname "{dev}" {family} saddr {net} {family} daddr {dest}'
    forward.append(match+' accept')
    nat.append(match+' masquerade')
with (out/'rules').open('a') as f:
    print(f'''table inet ZNET_MOBILE_GW {{
 comment "z-net-mobile-{iface}"
 chain input {{
  type filter hook input priority -10; policy accept;
  iifname "{iface}" {family} daddr {addr} tcp dport {control} accept
  iifname "{iface}" {family} daddr {addr} udp dport {dns} accept
  iifname "{iface}" drop
 }}
 chain ZNET_MOBILE_GW {{
  type filter hook forward priority -10; policy accept;
  iifname "{iface}" tcp dport 10798 drop
  {chr(10).join(forward)}
  iifname "{iface}" drop
  oifname "{iface}" ct state established,related accept
  oifname "{iface}" drop
 }}
 chain snat {{
  type nat hook postrouting priority srcnat; policy accept;
  {chr(10).join(nat)}
 }}
}}''',file=f)
PY
nft -c -f "$tmp/rules"
# Down before replacing peers. A partial installation must never forward traffic.
if ip link show dev "$iface" >/dev/null 2>&1; then
    ip link set dev "$iface" down
    ip address flush dev "$iface" scope global
else
    ip link add dev "$iface" type wireguard
    ip link set dev "$iface" alias "$owner" || { ip link delete dev "$iface"; exit 1; }
fi
trap 'cleanup' ERR
wg setconf "$iface" "$tmp/wg"
nft -f "$tmp/rules"
ip address add "$(cat "$tmp/address")" dev "$iface"
ip link set dev "$iface" mtu 1380 up
trap - ERR

#!/usr/bin/env bash
set -euo pipefail
# Standalone cleanup also works after the EasyTier TUN has disappeared.
die() { echo "$*" >&2; exit 1; }
preflight() {
    [[ $(uname -s) == Linux ]] || die "Linux required"
    for tool in ip wg nft flock; do command -v "$tool" >/dev/null || die "missing $tool"; done
    local caps
    caps=$(awk '/^CapEff:/{print $2}' /proc/self/status)
    (( (16#$caps & 4096) != 0 )) || die "root with CAP_NET_ADMIN required; unprivileged containers unsupported"
    [[ $iface =~ ^wg-znet[0-9]{1,8}$ ]] || die "expected wg-znetN"
    exec 9>/run/znet-mobile-gateway.lock
    flock -x 9
    owner="z-net-mobile-$iface"
    nft list tables >/dev/null
    if nft list table inet ZNET_MOBILE_GW >/dev/null 2>&1; then
        nft list table inet ZNET_MOBILE_GW | grep -F "comment \"$owner\"" >/dev/null || die "foreign table"
    fi
    if ip link show dev "$iface" >/dev/null 2>&1; then
        [[ $(cat "/sys/class/net/$iface/ifalias") == "$owner" ]] || die "foreign interface"
        wg show "$iface" public-key >/dev/null || die "not WireGuard"
    fi
}
cleanup() {
    if ip link show dev "$iface" >/dev/null 2>&1; then
        ip link delete dev "$iface" || return 1
    fi
    if nft list table inet ZNET_MOBILE_GW >/dev/null 2>&1; then
        nft delete table inet ZNET_MOBILE_GW
    fi
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    iface=${1:-wg-znet0}
    preflight
    cleanup
fi

#!/bin/bash
# Unload the helper and remove its socket. System config is preserved.
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo 'Run with sudo.' >&2; exit 1; fi
plist=/Library/LaunchDaemons/com.znet.daemon.plist
launchctl bootout system/com.znet.daemon 2>/dev/null || true
rm -f "$plist" /var/run/znetd.sock
echo 'z-net helper removed; configuration preserved.'

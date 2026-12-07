#!/bin/bash
# z-net macOS emergency network reset script.
# Stops znetd/easytier-core, removes residual takeover routes and 198.18.0.1 DNS,
# and flushes DNS caches. Your z-net configuration files are preserved.
set +e

if [[ $EUID -ne 0 ]]; then
  echo 'Please run with sudo: sudo bash reset-network-macos.sh' >&2
  exit 1
fi

echo '==> [1/4] Stopping z-net daemon and EasyTier processes...'
launchctl bootout system/com.znet.daemon 2>/dev/null || true
pkill -9 znetd easytier-core 2>/dev/null || true

echo '==> [2/4] Removing residual takeover routes...'
route -n delete -net 0.0.0.0/1 2>/dev/null || true
route -n delete -net 128.0.0.0/1 2>/dev/null || true
route -n delete -net 198.18.0.0/15 2>/dev/null || true
route -n delete -net 10.144.144.0/24 2>/dev/null || true

echo '==> [3/4] Restoring network services pointing to 198.18.0.1 DNS...'
networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | grep -v '^\*' | while IFS= read -r s; do
  if networksetup -getdnsservers "$s" 2>/dev/null | grep -qx '198.18.0.1'; then
    echo "    resetting DNS on: $s"
    networksetup -setdnsservers "$s" Empty 2>/dev/null || true
  fi
done

echo '==> [4/4] Flushing macOS DNS cache...'
dscacheutil -flushcache 2>/dev/null || true
killall -HUP mDNSResponder 2>/dev/null || true

echo ''
echo 'z-net emergency network reset completed. Direct internet access should now be restored.'

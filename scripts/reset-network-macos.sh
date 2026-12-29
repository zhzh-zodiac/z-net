#!/bin/bash
# The helper takes the machine lease before touching any recorded resources.
set -eu
if [[ $EUID -ne 0 ]]; then echo 'Administrator privileges required' >&2; exit 1; fi
helper=/usr/local/libexec/znet/znetd
[[ -x "$helper" ]] || { echo "Missing z-net recovery helper" >&2; exit 1; }
if launchctl print system/com.znet.daemon >/dev/null 2>&1; then
  launchctl bootout system/com.znet.daemon
fi
for attempt in {1..45}; do
  if "$helper" --recover-network; then exit 0; fi
  if ! pgrep -x znetd >/dev/null; then exit 1; fi
  sleep 1
done
echo 'z-net network owner has not released its lease' >&2
exit 1

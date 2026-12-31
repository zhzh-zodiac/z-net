#!/bin/bash
# Unload the helper. Only znetd may reclaim a stale socket. System config is preserved.
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo 'Run with sudo.' >&2; exit 1; fi
plist=/Library/LaunchDaemons/com.znet.daemon.plist
tool="${1:-$(dirname "$0")/znetd}"
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
lock=/usr/local/libexec/.znet-install.lock
/usr/bin/shlock -p "$$" -f "$lock" || { echo '另一个后台维护操作仍在运行' >&2; exit 1; }
trap 'rm -f "$lock"' EXIT
profile='/Library/Application Support/z-net/znet.toml'
operation=idle
if [[ -e "$profile.handoff-v1.json" || -e "$profile.service-upgrade.json" ]]; then
  operation=$("$tool" --record-service-stop "$profile")
  [[ "$operation" == pending || "$operation" == idle ]] || exit 1
fi
# Only the root helper installed by z-net is in scope. A missing launchd
# label alone cannot prove that an earlier generation has stopped.
managed_pids() {
  /bin/ps -axww -o uid=,pid=,comm= | /usr/bin/awk -v exe="/usr/local/libexec/znet/$1" '$1 == 0 && $3 == exe {print $2}'
}
helper_loaded() {
  local result=0
  launchctl print system/com.znet.daemon >/dev/null 2>&1 || result=$?
  case "$result" in
    0) return 0 ;;
    113) return 1 ;; # launchd did not find this service
    *) echo "Cannot query z-net service (launchctl $result)" >&2; exit 1 ;;
  esac
}
old_pids=$(managed_pids znetd)
if helper_loaded; then
  launchctl bootout system/com.znet.daemon
fi
for ((i=0; i<90; i++)); do
  if ! helper_loaded; then break; fi
  sleep 0.5
done
if helper_loaded; then
  echo 'z-net service is still loaded' >&2
  exit 1
fi
# Detached pre-lock helpers can survive a previous bootout. Recheck each
# captured identity before TERM. Never force-kill or unlink on timeout.
for pid in $old_pids; do
  if [[ "$(/bin/ps -ww -p "$pid" -o uid=,comm= | /usr/bin/awk '$1 == 0 {print $2}' || true)" == /usr/local/libexec/znet/znetd ]]; then
    kill -TERM "$pid" 2>/dev/null || true
  fi
done
for ((i=0; i<90; i++)); do
  live=$(managed_pids znetd)
  core=$(managed_pids easytier-core)
  if [[ -z "$live$core" ]]; then break; fi
  sleep 0.5
done
if [[ -n "$live$core" ]] || helper_loaded; then
  echo "z-net shutdown incomplete (daemon: $live, core: $core); refusing to replace the helper" >&2
  exit 1
fi
if [[ "$operation" == pending ]]; then "$tool" --retire-service "$profile"; fi
m=/Library/LaunchDaemons/com.znet.maintainer.plist
if [[ -f "$m" ]]; then
  result=0
  /bin/launchctl print system/com.znet.maintainer >/dev/null 2>&1 || result=$?
  case "$result" in 0) /bin/launchctl bootout system/com.znet.maintainer ;; 113) ;; *) exit 1 ;; esac
  rm -f "$m" '/Library/Application Support/z-net-maintenance/znet-maintainer'
fi
rm -f "$plist"
echo 'z-net helper removed; configuration preserved.'

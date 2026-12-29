#!/bin/bash
# Install or replace the root launchd helper. Existing system config is kept.
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo 'Run with sudo.' >&2; exit 1; fi
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
source_bin="${1:-$repo_root/target/release/znetd}"
if [[ ! -f "$source_bin" ]]; then echo "Missing $source_bin" >&2; exit 1; fi
[[ -x "$(dirname "$source_bin")/znet-cli" ]] || { echo "Missing znet-cli" >&2; exit 1; }
helper=/usr/local/libexec/znet/znetd
config='/Library/Application Support/z-net/znet.toml'
log_dir='/Library/Logs/z-net'
log_file="$log_dir/znetd.log"
plist=/Library/LaunchDaemons/com.znet.daemon.plist
install -d -m 755 "$(dirname "$helper")" "$(dirname "$config")" "$log_dir"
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
for ((i=0; i<60; i++)); do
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
for ((i=0; i<60; i++)); do
  live=$(managed_pids znetd)
  core=$(managed_pids easytier-core)
  if [[ -z "$live$core" ]]; then break; fi
  sleep 0.5
done
if [[ -n "$live$core" ]] || helper_loaded; then
  echo "z-net shutdown incomplete (daemon: $live, core: $core); refusing to replace the helper" >&2
  exit 1
fi
rm -f "$helper"
install -m 755 "$source_bin" "$helper"
xattr -d com.apple.quarantine "$helper" 2>/dev/null || true
source_bin_dir="$(dirname "$source_bin")"
helper_dir="$(dirname "$helper")"
for companion in easytier-core easytier-cli; do
  if [[ -f "$source_bin_dir/$companion" ]]; then
    rm -f "$helper_dir/$companion"
    install -m 755 "$source_bin_dir/$companion" "$helper_dir/$companion"
    xattr -d com.apple.quarantine "$helper_dir/$companion" 2>/dev/null || true
  fi
done
if [[ ! -f "$config" ]]; then
  user="${SUDO_USER:-}"
  if [[ -z "$user" ]]; then echo 'SUDO_USER is required to migrate config.' >&2; exit 1; fi
  user_home="$(dscl . -read "/Users/$user" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')"
  old="$user_home/Library/Application Support/z-net/znet.toml"
  if [[ ! -f "$old" ]]; then echo "Missing config $old" >&2; exit 1; fi
  install -m 600 "$old" "$config"
fi
control_uid="${SUDO_UID:-0}"
[[ "$control_uid" =~ ^[0-9]+$ ]] || { echo 'Invalid SUDO_UID' >&2; exit 1; }
cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.znet.daemon</string>
  <key>ProgramArguments</key><array>
    <string>/usr/local/libexec/znet/znetd</string><string>--service</string>
    <string>--config</string><string>/Library/Application Support/z-net/znet.toml</string>
    <string>--socket</string><string>/var/run/znetd.sock</string>
  </array>
  <key>EnvironmentVariables</key><dict><key>ZNET_CONTROL_UID</key><string>$control_uid</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>SoftResourceLimits</key><dict>
    <key>NumberOfFiles</key><integer>65536</integer>
  </dict>
  <key>HardResourceLimits</key><dict>
    <key>NumberOfFiles</key><integer>65536</integer>
  </dict>
  <key>StandardOutPath</key><string>/Library/Logs/z-net/znetd.log</string>
  <key>StandardErrorPath</key><string>/Library/Logs/z-net/znetd.log</string>
</dict></plist>
PLIST
chown root:wheel "$plist"
chmod 644 "$plist"
launchctl enable system/com.znet.daemon 2>/dev/null || true
bootstrapped=0
for ((i=0; i<6; i++)); do
  if launchctl bootstrap system "$plist" 2>/dev/null; then
    bootstrapped=1
    break
  fi
  sleep 1
done
if [[ $bootstrapped -eq 0 ]]; then
  launchctl bootstrap system "$plist"
fi
for ((i=0; i<30; i++)); do
  if [[ -S /var/run/znetd.sock ]] && "$source_bin_dir/znet-cli" --socket /var/run/znetd.sock status >/dev/null 2>&1; then echo 'z-net helper installed and ready.'; exit 0; fi
  sleep 1
done
echo 'Helper did not answer a status request on /var/run/znetd.sock' >&2
exit 1

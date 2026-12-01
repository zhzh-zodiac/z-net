#!/bin/bash
# Install or replace the root launchd helper. Existing system config is kept.
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo 'Run with sudo.' >&2; exit 1; fi
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
source_bin="${1:-$repo_root/target/release/znetd}"
if [[ ! -f "$source_bin" ]]; then echo "Missing $source_bin" >&2; exit 1; fi
helper=/usr/local/libexec/znet/znetd
config='/Library/Application Support/z-net/znet.toml'
plist=/Library/LaunchDaemons/com.znet.daemon.plist
install -d -m 755 "$(dirname "$helper")" "$(dirname "$config")"
install -m 755 "$source_bin" "$helper"
if [[ ! -f "$config" ]]; then
  user="${SUDO_USER:-}"
  if [[ -z "$user" ]]; then echo 'SUDO_USER is required to migrate config.' >&2; exit 1; fi
  user_home="$(dscl . -read "/Users/$user" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')"
  old="$user_home/Library/Application Support/z-net/znet.toml"
  if [[ ! -f "$old" ]]; then echo "Missing config $old" >&2; exit 1; fi
  install -m 600 "$old" "$config"
fi
cat > "$plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.znet.daemon</string>
  <key>ProgramArguments</key><array>
    <string>/usr/local/libexec/znet/znetd</string><string>--service</string>
    <string>--config</string><string>/Library/Application Support/z-net/znet.toml</string>
    <string>--socket</string><string>/var/run/znetd.sock</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
PLIST
chown root:wheel "$plist"
chmod 644 "$plist"
launchctl bootout system/com.znet.daemon 2>/dev/null || true
rm -f /var/run/znetd.sock
launchctl bootstrap system "$plist"
for ((i=0; i<30; i++)); do
  if [[ -S /var/run/znetd.sock ]]; then echo 'z-net helper installed and ready.'; exit 0; fi
  sleep 1
done
echo 'Helper did not create /var/run/znetd.sock' >&2
exit 1

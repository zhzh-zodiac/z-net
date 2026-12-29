#!/bin/bash
# Canonical installer, also embedded in znetd for the desktop elevation prompt.
set -Eeuo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
if [[ $EUID -ne 0 ]]; then echo 'Run with sudo.' >&2; exit 1; fi
umask 077
source_bin="${1:-$(dirname "$0")/znetd}"
if [[ $# == 0 && ! -x "$source_bin" ]]; then source_bin="$(dirname "$0")/../target/release/znetd"; fi
source_cfg="${2:-}"
control_uid="${3:-${SUDO_UID:-0}}"
auto_start="${4:-preserve}"
[[ "$control_uid" =~ ^[0-9]+$ ]] || { echo 'Invalid control uid' >&2; exit 1; }
source_bin_dir="$(dirname "$source_bin")"
helper_dir=/usr/local/libexec/znet
helper="$helper_dir/znetd"
target_dir='/Library/Application Support/z-net'
target_cfg="$target_dir/znet.toml"
plist=/Library/LaunchDaemons/com.znet.daemon.plist
log_dir='/Library/Logs/z-net'
for path in "$target_dir" "$target_cfg" "$helper_dir" "$plist" "$log_dir" "$log_dir/znetd.log" /usr/local/libexec; do
  if [[ -L "$path" ]]; then echo "Unexpected link $path" >&2; exit 1; fi
done
# Never reset the mode of an existing profile directory on upgrade.
for path in /usr/local/libexec "$target_dir" "$log_dir"; do
  if [[ ! -d "$path" ]]; then install -d -o root -g wheel -m 755 "$path"; fi
  mode=$(stat -f '%Lp' "$path")
  if [[ "$(stat -f '%u' "$path")" != 0 ]] || (( (8#$mode & 0022) != 0 )); then
    echo "Untrusted service directory: $path" >&2
    exit 1
  fi
done
if [[ -d "$helper_dir" ]]; then
  [[ "$(stat -f '%u' "$helper_dir")" == 0 && ! -L "$helper" ]]
fi
op=$(/usr/bin/uuidgen | tr -d '-')
stage=$(mktemp -d "/usr/local/libexec/.znet-restore.$op.XXXXXX")
install -d -m 755 "$stage/new"
for name in znetd znet-cli easytier-core easytier-cli; do
  src="$source_bin_dir/$name"
  if [[ "$name" == znetd ]]; then src="$source_bin"; fi
  [[ -f "$src" && -x "$src" && ! -L "$src" ]] || { echo "Missing $name" >&2; exit 1; }
  install -m 755 "$src" "$stage/new/$name"
  cmp -s "$src" "$stage/new/$name"
  xattr -d com.apple.quarantine "$stage/new/$name" 2>/dev/null || true
done
# Keep an independent control client outside both replaceable directories.
install -m 755 "$stage/new/znet-cli" "$stage/cli"
"$stage/new/easytier-core" --znet-underlay-index 1 --znet-owner-stdin --version >/dev/null
version=$("$stage/new/znetd" --version | awk '{print $2}')
[[ -n "$version" && "$("$stage/cli" --version | awk '{print $2}')" == "$version" ]]
rpc() { "$stage/cli" --socket /var/run/znetd.sock "$@"; }
field() { /usr/bin/plutil -extract "$1" raw -o - -; }
write_phase() { printf '%s\n' "$1" > "$stage/phase.new"; mv -f "$stage/phase.new" "$stage/phase"; }
migrate_profile() {
  local source_cfg=$1 target_cfg=$2 target_dir=$3 src cache dst entry new
  if [[ -f "$target_cfg" ]]; then return; fi
  [[ -f "$source_cfg" && ! -L "$source_cfg" ]] || { echo 'Missing user profile' >&2; return 1; }
  src="$(dirname "$source_cfg")/subscriptions"
  dst="$target_dir/subscriptions"
  new="$(mktemp -d "$target_dir/.migration.XXXXXX")"
  install -m 600 "$source_cfg" "$new/znet.toml"
  cmp -s "$source_cfg" "$new/znet.toml"
  if [[ -e "$src" || -L "$src" ]]; then
    [[ -d "$src" && ! -L "$src" && ! -e "$dst" && ! -L "$dst" ]] || return 1
    cache="$new/subscriptions"
    install -d -m 700 "$cache"
    for entry in "$src"/*.json; do
      if [[ ! -e "$entry" && ! -L "$entry" ]]; then continue; fi
      [[ -f "$entry" && ! -L "$entry" ]] || return 1
      install -m 600 "$entry" "$cache/"
      cmp -s "$entry" "$cache/$(basename "$entry")"
    done
  fi
  "$stage/new/znetd" --check-config "$new/znet.toml" >/dev/null
  if [[ -d "$new/subscriptions" ]]; then mv "$new/subscriptions" "$dst"; fi
  if ! mv "$new/znet.toml" "$target_cfg"; then
    if [[ -n "${cache:-}" && -d "$dst" ]]; then mv "$dst" "$new/subscriptions"; fi
    return 1
  fi
  rmdir "$new"
}

if [[ ! -f "$target_cfg" && -z "$source_cfg" ]]; then
  user="${SUDO_USER:-}"
  [[ -n "$user" ]] || { echo 'SUDO_USER is required for first install.' >&2; exit 1; }
  home="$(dscl . -read "/Users/$user" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')"
  source_cfg="$home/Library/Application Support/z-net/znet.toml"
fi
migrate_profile "$source_cfg" "$target_cfg" "$target_dir"
"$stage/new/znetd" --check-config "$target_cfg" > "$stage/candidate"
original_plist=
if [[ -f "$plist" ]]; then
  original_plist="$stage/previous.plist"
  cp -p "$plist" "$original_plist"
  previous_uid=$(/usr/bin/plutil -extract EnvironmentVariables.ZNET_CONTROL_UID raw -o - "$plist" 2>/dev/null || true)
  if [[ "$previous_uid" =~ ^[0-9]+$ ]]; then control_uid="$previous_uid"; fi
fi
if [[ "$auto_start" == preserve ]]; then
  entries=$(/bin/launchctl print-disabled system)
  if ! grep -Eq '^[[:space:]]*disabled services[[:space:]]*=[[:space:]]*\{' <<< "$entries" ||
     ! grep -Eq '\}[[:space:]]*$' <<< "$entries"; then
    echo 'Cannot verify the existing launchd startup preference.' >&2
    exit 1
  fi
  if grep -Eq '"com\.znet\.daemon"[[:space:]]*=>[[:space:]]*(true|disabled)' <<< "$entries"; then auto_start=manual; else auto_start=automatic; fi
fi
cat > "$stage/service.plist" <<PLIST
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
chown root:wheel "$stage/service.plist"
chmod 644 "$stage/service.plist"

/usr/bin/plutil -lint "$stage/service.plist" >/dev/null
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
stop_owned() {
local old_pids
same_plist "$1" || { echo "Service registration changed. Verify ownership before repair." >&2; return 1; }
old_pids=$(managed_pids znetd)
# The original job must still match the preflight PID (or remain absent).
# A failed new job can have exited already. Check its staged plist instead.
if [[ $# == 2 && "$old_pids" != "${2:-}" ]]; then return 1; fi
if helper_loaded; then
  if [[ $# == 2 && -z "${2:-}" ]]; then return 1; fi
  launchctl bootout system/com.znet.daemon
elif [[ $# == 2 && -n "${2:-}" ]]; then
  return 1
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
}
same_plist() {
  [[ ! -L "$plist" ]] || return 1
  if [[ -n "$1" ]]; then
    [[ -f "$1" && -f "$plist" ]] && cmp -s "$plist" "$1"
  else
    [[ ! -e "$plist" ]]
  fi
}
start_owned() {
  same_plist "$1" || return 1
  /bin/launchctl enable system/com.znet.daemon
  if [[ "$auto_start" == manual ]]; then restore_disabled=1; fi
  /bin/launchctl bootstrap system "$plist"
}
restore_disabled=0
cleanup_autostart() {
  local rc=$?
  trap - EXIT
  if [[ $restore_disabled -eq 1 ]]; then
    if ! /bin/launchctl disable system/com.znet.daemon; then
      echo 'Failed to restore disabled auto-start state' >&2
      exit 1
    fi
  fi
  exit "$rc"
}
trap cleanup_autostart EXIT
old_pid=
prepared=0
stopped=0
new_started=0
moved=0
loaded=0
verified_network=0
receipt=verified
verify_service() {
  local expected=$1 result local_state reply action=$2 outcome
  for ((j=0;j<55;j++)); do
    if reply=$(rpc upgrade-status 2>/dev/null); then
      [[ "$(field launch_mode <<< "$reply")" == service && "$(field version <<< "$reply")" == "$expected" ]] || return 1
      [[ "$(field pid <<< "$reply")" == "$(managed_pids znetd)" ]] || return 1
      [[ "$(field config <<< "$reply")" == "$(field config < "$stage/candidate")" ]] || return 1
      local_state=$(field state <<< "$reply")
      if [[ "$local_state" == restore-failed ]]; then return 1; fi
      if [[ "$local_state" == paused || "$local_state" == running || "$local_state" == offline ]]; then
        if [[ $prepared == 1 ]]; then
          [[ "$(field handoff <<< "$reply")" == "$op" ]] || return 1
          result=$(rpc "$action" "$op") || return 1
          [[ "$(field id <<< "$result")" == "$op" ]] || return 1
          outcome=$(field state <<< "$result") || return 1
          case "$action/$outcome" in
            upgrade-finish/verified|upgrade-cancel/cancelled) ;;
            upgrade-finish/pending|upgrade-cancel/pending) receipt=pending ;;
            *) return 1 ;;
          esac
        elif field handoff <<< "$reply" >/dev/null 2>&1; then
          # A new install has no transfer. A non-null ID is another installer's.
          return 1
        fi
        if [[ "$local_state" == offline ]]; then receipt=pending; fi
        return 0
      fi
    fi
    sleep 1
  done
  return 1
}
recover_service() {
  # A command substitution must only propagate failure to the main installer.
  if [[ $BASH_SUBSHELL != 0 ]]; then exit 1; fi
  trap - ERR
  write_phase repair-required || echo "Could not persist repair marker." >&2
  echo "Installation failed. Preserve $stage for repair." >&2
  if [[ "$stopped" == 0 && $prepared == 1 ]]; then rpc upgrade-cancel "$op" || true; fi
  if [[ $new_started == 1 ]]; then
    # A failed first install has no previous helper. It still owns a KeepAlive
    # job and possibly a live takeover. Stop it before restoring any files.
    stop_owned "$stage/service.plist"
    same_plist "$stage/service.plist" || exit 1
    mv "$plist" "$stage/failed.plist" || exit 1
    "$helper" --recover-network || exit 1
    if [[ $moved == 0 && $loaded == 0 && ! -e "$stage/previous.plist" ]]; then
      mv "$helper_dir" "$stage/failed" || exit 1
      write_phase first-install-stopped
      exit 1
    fi
  fi
  if [[ $stopped == 1 && $moved == 0 && $loaded == 1 && $verified_network == 1 ]]; then
    "$helper" --check-config "$target_cfg" >/dev/null
    start_owned "$stage/previous.plist"
    verify_service "$old_version" upgrade-cancel
    write_phase rolled-back
  elif [[ $moved == 1 && -x "$stage/previous/znetd" && -f "$stage/previous.plist" ]]; then
    # A different installer may have taken ownership while the helper was stopped.
    if [[ -e "$plist" || -L "$plist" ]]; then
      same_plist "$stage/service.plist" || same_plist "$stage/previous.plist" || exit 1
    fi
    # Never restore an incompatible executable or bypass pending network recovery.
    "$stage/previous/znetd" --check-config "$target_cfg" >/dev/null
    if [[ -d "$helper_dir" ]]; then mv "$helper_dir" "$stage/failed"; fi
    mv "$stage/previous" "$helper_dir"
    install -m 644 "$stage/previous.plist" "$plist"
    if [[ $loaded == 1 ]]; then
      start_owned "$stage/previous.plist"
      verify_service "$old_version" upgrade-cancel
    fi
    write_phase rolled-back
  fi
  exit 1
}
trap recover_service ERR
write_phase preflight
if [[ -x "$helper" ]]; then
  old_version=$("$helper" --version | awk '{print $2}')
fi
if helper_loaded; then
  loaded=1
  [[ -x "$helper" && -f "$stage/previous.plist" ]]
  # An older service needs an explicit manual stop and restoration check first.
  rpc upgrade-status > "$stage/before" || { echo 'Cannot confirm running helper. Stop it normally and verify restoration first.' >&2; exit 1; }
  old_pid=$(field pid < "$stage/before")
  [[ "$old_pid" =~ ^[1-9][0-9]*$ && "$old_pid" == "$(managed_pids znetd)" ]]
  [[ "$(field version < "$stage/before")" == "$old_version" ]]
  "$helper" --check-config "$target_cfg" >/dev/null
  prepared=1
  rpc upgrade-prepare "$op" service "$version" > "$stage/accepted"
  [[ "$(field config < "$stage/accepted")" == "$(field config < "$stage/candidate")" ]]
  for ((i=0;i<45;i++)); do
    reply=$(rpc upgrade-status)
    [[ "$(field handoff <<< "$reply")" == "$op" && "$(field launch_mode <<< "$reply")" == service ]]
    [[ "$(field pid <<< "$reply")" == "$(field pid < "$stage/before")" ]]
    [[ "$(field config <<< "$reply")" == "$(field config < "$stage/candidate")" ]]
    state=$(field state <<< "$reply")
    if [[ "$state" == paused ]]; then break; fi
    [[ "$state" != restore-failed ]]
    sleep 1
  done
  [[ "$state" == paused ]]
elif [[ -n "$(managed_pids znetd)" ]]; then
  echo 'Unconfirmed old instance, refusing replacement' >&2; exit 1
fi
write_phase stopping
stop_owned "$original_plist" "$old_pid"
stopped=1
"$stage/new/znetd" --recover-network
"$stage/new/znetd" --check-config "$target_cfg" > "$stage/checked"
[[ "$(field config < "$stage/checked")" == "$(field config < "$stage/candidate")" ]]
same_plist "$original_plist"
verified_network=1
write_phase moving-old
if [[ -d "$helper_dir" ]]; then mv "$helper_dir" "$stage/previous"; moved=1; fi
write_phase moving-new
mv "$stage/new" "$helper_dir"
same_plist "$original_plist"
install -o root -g wheel -m 644 "$stage/service.plist" "$plist"
write_phase starting
new_started=1
start_owned "$stage/service.plist"
verify_service "$version" upgrade-finish
trap - ERR
write_phase "$receipt"
echo "z-net helper $version $receipt. Recovery directory: $stage"

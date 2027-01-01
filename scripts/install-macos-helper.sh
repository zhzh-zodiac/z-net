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
repair_only=${6:-normal}
# Maintenance is only invoked by the installed program using its embedded
# installer. Validate every writable ancestor before creating the shared lock.
trusted_directory() {
  local mode
  [[ -d "$1" && ! -L "$1" && "$(stat -f '%u' "$1")" == 0 ]] || return 1
  mode=$(stat -f '%Lp' "$1") || return 1
  (( (8#$mode & 0022) == 0 )) || return 1
  # A permissive ACL must not silently override the POSIX mode.
  /bin/ls -lde "$1" | awk 'END {exit NR != 1}' || return 1
}
trusted_file() {
  local mode
  [[ -f "$1" && ! -L "$1" && "$(stat -f '%u' "$1")" == 0 ]] || return 1
  # znetd can also be hard-linked inside its root-only repair directory.
  [[ "$1" == "$helper" || "$(stat -f '%l' "$1")" == 1 ]] || return 1
  mode=$(stat -f '%Lp' "$1") || return 1
  (( (8#$mode & 0022) == 0 )) || return 1
  /bin/ls -lde "$1" | awk 'END {exit NR != 1}' || return 1
}
maintenance_root='/Library/Application Support/z-net-maintenance'
maintenance_plist=/Library/LaunchDaemons/com.znet.maintainer.plist
if [[ "$repair_only" == maintenance ]]; then
  for path in /usr/local /usr/local/libexec /Library '/Library/Application Support' /Library/LaunchDaemons "$maintenance_root" "$maintenance_root/private" "$target_dir" "$log_dir"; do
    trusted_directory "$path" || exit 1
  done
  trusted_file "$target_cfg" && trusted_file "$plist" && trusted_file "$maintenance_plist" || exit 1
  [[ "$(/usr/bin/plutil -extract EnvironmentVariables.ZNET_CONTROL_UID raw -o - "$maintenance_plist")" == "$control_uid" ]] || exit 1
fi
if [[ "$repair_only" == repair ]]; then
  [[ -f "$target_cfg" && -f "$plist" && -x "$helper" ]] || exit 1
  auto_start=preserve
fi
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
  [[ "$(stat -f '%u' "$helper_dir")" == 0 && ! -L "$helper" ]] || exit 1
fi
# shlock checks whether the recorded installer PID is still alive.
lock=/usr/local/libexec/.znet-install.lock
/usr/bin/shlock -p "$$" -f "$lock" || { echo '另一个后台维护操作仍在运行' >&2; exit 1; }
# Only the fresh preflight copy is disposable. Recovery later points
# $stage at the original operation, which must survive every failure.
scratch=
cleanup_preflight() {
  if [[ -n "$scratch" && -d "$scratch" && ! -L "$scratch" ]]; then
    rm -f "$scratch/new/"{znetd,znet-cli,easytier-core,easytier-cli} "$scratch/"{cli,candidate,previous.plist,service.plist,maintenance.plist,znet-maintainer} || true
    if [[ -d "$scratch/new" ]]; then rmdir "$scratch/new" 2>/dev/null || true; fi
    rmdir "$scratch" 2>/dev/null || true
  fi
  rm -f "$lock"
}
trap cleanup_preflight EXIT
action_mode=${5:-install}
# The on-demand service supplies a registered UID, fixed verb and, only for
# apply/recovery, a previously verified private directory. Never pick an
# executable from the caller's home directory or system PATH.
fast=0
if [[ "$repair_only" == maintenance ]]; then
  parent=${7:-}
  [[ -z "$parent" || "$parent" =~ ^[a-f0-9]{32}$ ]] || exit 1
  [[ "$(/usr/bin/plutil -extract EnvironmentVariables.ZNET_CONTROL_UID raw -o - "$plist")" == "$control_uid" ]] || exit 1
  if [[ -d "$helper_dir" ]]; then
    trusted_directory "$helper_dir" || exit 1
    for name in znetd znet-cli easytier-core easytier-cli; do
      trusted_file "$helper_dir/$name" || exit 1
    done
  elif [[ "$action_mode" != recover ]]; then
    exit 75
  fi
  case "$action_mode" in
    apply)
      [[ -n "$parent" && -n "${8:-}" && -n "${9:-}" && "$source_bin" != "$helper" ]] || exit 1
      ;;
    recover) ;;
    status|stop|start|restart|enable|disable)
      [[ "$source_bin" == "$helper" ]] || exit 1
      fast=1
      if [[ "$action_mode" == start && -f "$target_cfg.handoff-v1.json" ]]; then fast=0; fi
      ;;
    *) exit 1 ;;
  esac
  if [[ "$source_bin" != "$helper" ]]; then
    [[ "$source_bin_dir" == "$maintenance_root/private/"* &&
       "$(cd "$source_bin_dir" && pwd -P)" == "$source_bin_dir" ]] || exit 1
    trusted_directory "$source_bin_dir" || exit 1
    for name in znetd znet-cli easytier-core easytier-cli; do trusted_file "$source_bin_dir/$name" || exit 1; done
  fi
fi
op=$(/usr/bin/uuidgen | tr -d '-')
stage=$(mktemp -d "/usr/local/libexec/.znet-restore.$op.XXXXXX")
if [[ "$repair_only" == repair || $fast == 1 || "$action_mode" == recover || ( "$action_mode" == start && "$repair_only" == maintenance ) ]]; then scratch=$stage; fi
if [[ $fast == 1 ]]; then
  control_cli="$helper_dir/znet-cli"
else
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
  [[ -n "$version" && "$("$stage/cli" --version | awk '{print $2}')" == "$version" ]] || exit 1
  control_cli="$stage/cli"
fi
rpc() { "$control_cli" --socket /var/run/znetd.sock "$@"; }
field() { /usr/bin/plutil -extract "$1" raw -o - -; }
write_phase() { printf '%s\n' "$1" > "$stage/phase.new"; mv -f "$stage/phase.new" "$stage/phase"; }
migrate_profile() {
  local source_cfg=$1 target_cfg=$2 target_dir=$3 src cache dst entry new
  if [[ -f "$target_cfg" ]]; then return; fi
  dst="$target_dir/subscriptions"
  local pending="$target_dir/.pending-import"
  [[ ! -L "$pending" && ! -L "$dst" ]] || return 1
  if [[ ! -d "$pending" ]]; then
    [[ ! -e "$pending" ]] || return 1
    [[ -f "$source_cfg" && ! -L "$source_cfg" ]] || { echo 'Missing user profile' >&2; return 1; }
    src="$(dirname "$source_cfg")/subscriptions"
    new="$(mktemp -d "$target_dir/.migration.XXXXXX")"
    install -m 600 "$source_cfg" "$new/znet.toml"
    cmp -s "$source_cfg" "$new/znet.toml"
    if [[ -e "$src" || -L "$src" ]]; then
      [[ -d "$src" && ! -L "$src" ]] || return 1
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
    # v0.0.45 could publish the cache before the profile without a journal.
    # Only adopt an exact snapshot. Never rename over a pre-existing cache.
    if [[ -e "$dst" ]]; then
      [[ -d "$new/subscriptions" && -d "$dst" ]] || return 1
      local unsafe
      unsafe=$(find "$dst" ! -type d ! -type f -print) || return 1
      [[ -z "$unsafe" ]] && diff -qr "$new/subscriptions" "$dst" || return 1
      mv "$new/subscriptions" "$new/expected"
    elif [[ -d "$new/subscriptions" ]]; then
      cp -R "$new/subscriptions" "$new/expected"
    fi
    # Publish a complete snapshot before either final rename. A retry must
    # use the same snapshot even when the user's profile has since changed.
    mv "$new" "$pending"
  fi
  [[ -f "$pending/znet.toml" && ! -L "$pending/znet.toml" ]] || return 1
  "$stage/new/znetd" --check-config "$pending/znet.toml" >/dev/null
  if [[ -d "$pending/expected" ]]; then
    if [[ -d "$pending/subscriptions" ]]; then
      [[ ! -e "$dst" ]] || return 1
      mv "$pending/subscriptions" "$dst"
    fi
    [[ -d "$dst" && -z "$(find "$dst" ! -type d ! -type f -print)" ]] || return 1
    diff -qr "$pending/expected" "$dst" || return 1
  elif [[ -e "$dst" ]]; then return 1
  fi
  mv "$pending/znet.toml" "$target_cfg"
  if [[ -d "$pending/expected" ]]; then rm -rf "$pending/expected"; fi
  rmdir "$pending"
}

if [[ ! -f "$target_cfg" && -z "$source_cfg" && ! -d "$target_dir/.pending-import" ]]; then
  user="${SUDO_USER:-}"
  [[ -n "$user" ]] || { echo 'SUDO_USER is required for first install.' >&2; exit 1; }
  home="$(dscl . -read "/Users/$user" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')"
  source_cfg="$home/Library/Application Support/z-net/znet.toml"
fi
if [[ $fast == 1 ]]; then
  "$helper" --check-config "$target_cfg" > "$stage/candidate" || exit 75
else
  migrate_profile "$source_cfg" "$target_cfg" "$target_dir"
  "$stage/new/znetd" --check-config "$target_cfg" > "$stage/candidate"
fi
check_idle_handoff() {
  local remaining
  remaining=$(field handoff_remaining_secs < "$1") || return 1
  [[ "$remaining" =~ ^[0-9]+$ ]] || return 1
  if [[ "$remaining" != 0 || "$(field handoff_present < "$1" 2>/dev/null || true)" == true ]]; then
    echo "上次交接尚未确认（兼容窗口剩余 ${remaining} 秒）。请核对备份和服务归属。" >&2
    return 1
  fi
}
# Before any policy change, bind transport-only recovery to the same
# registered job and to an outstanding operation in the system profile.
require_repair_job() {
  local job pid
  [[ "$(field handoff_present < "$repair_observation")" == true ||
     -n "$(field rollback_id < "$repair_observation")" ]] || {
    echo '后台未响应，未找到中断的升级，未更改服务。' >&2
    return 1
  }
  job=$(launchctl print system/com.znet.daemon) || return 1
  pid=$(awk '$1 == "pid" && $2 == "=" {print $3}' <<< "$job")
  [[ "$(awk '$1 == "path" && $2 == "=" {print $3}' <<< "$job")" == "$plist" &&
     "$(awk '$1 == "program" && $2 == "=" {print $3}' <<< "$job")" == "$helper" &&
     ( -z "$pid" || "$pid" =~ ^[1-9][0-9]*$ ) && "$pid" == "$(managed_pids znetd)" ]] || return 1
}
original_plist=
if [[ -f "$plist" ]]; then
  original_plist="$stage/previous.plist"
  cp -p "$plist" "$original_plist"
  previous_uid=$(/usr/bin/plutil -extract EnvironmentVariables.ZNET_CONTROL_UID raw -o - "$plist" 2>/dev/null || true)
  if [[ "$previous_uid" =~ ^[0-9]+$ ]]; then control_uid="$previous_uid"; fi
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
if [[ "$repair_only" == repair ]]; then
  repair_observation="$stage/candidate"
  require_repair_job
fi
# A hard kill bypasses EXIT. Repair the temporary enable before reading policy.
manual_marker="$target_dir/.restore-manual-start"
if [[ -e "$manual_marker" || -L "$manual_marker" ]]; then
  [[ ! -L "$manual_marker" && "$(stat -f '%u' "$manual_marker")" == 0 ]] || exit 1
  /bin/launchctl disable system/com.znet.daemon
  rm -f "$manual_marker"
fi
if [[ "$auto_start" == preserve ]]; then
  entries=$(/bin/launchctl print-disabled system)
  if ! grep -Eq '^[[:space:]]*disabled services[[:space:]]*=[[:space:]]*\{' <<< "$entries" ||
     ! grep -Eq '\}[[:space:]]*$' <<< "$entries"; then
    echo 'Cannot verify the existing launchd startup preference.' >&2
    exit 1
  fi
  policy=$(awk '/"com\.znet\.daemon"/ {
      gsub(/[[:space:]]/, "")
      if (++seen > 1 || !sub(/^"com\.znet\.daemon"=>/, "") || !length($0)) exit 1
      print $0
    }' <<< "$entries")
  case "$policy" in
    disabled|true) auto_start=manual ;;
    enabled|false|"") auto_start=automatic ;;
    *) echo '无法确认后台自启偏好，已停止操作。' >&2; exit 1 ;;
  esac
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
stop_owned() {
local old_pids
same_plist "$1" || { echo "Service registration changed. Verify ownership before repair." >&2; return 1; }
old_pids=$(managed_pids znetd)
# The original job must still match the preflight PID (or remain absent).
# A failed new job can have exited already. Check its staged plist instead.
if [[ $# == 2 && "$old_pids" != "${2:-}" ]]; then return 1; fi
if helper_loaded; then
  if [[ ${repair_only:-normal} == repair ]]; then require_repair_job || return 1; fi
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
  if [[ "$auto_start" == manual ]]; then
    : > "$manual_marker" || return 1
    restore_disabled=1
  fi
  /bin/launchctl enable system/com.znet.daemon
  /bin/launchctl bootstrap system "$plist"
}
restore_disabled=0
cleanup_autostart() {
  local rc=$?
  trap - EXIT
  if [[ $restore_disabled -eq 1 ]]; then
    if ! /bin/launchctl disable system/com.znet.daemon; then
      echo 'Failed to restore disabled auto-start state' >&2
      rc=1
    else
      rm -f "$manual_marker"
    fi
  fi
  if [[ -n "${lock:-}" ]]; then cleanup_preflight; fi
  exit "$rc"
}
trap cleanup_autostart EXIT
verify_profile=
old_pid=
legacy=0
legacy_paused=0
prepared=0
stopped=0
loaded=0
verified_network=0
receipt=verified
protocol=$(field service_protocol < "$stage/candidate")
[[ "$protocol" == 2 ]] || exit 1
if [[ -n "$original_plist" ]]; then
  [[ "$(field Label < "$plist")" == com.znet.daemon &&
     "$(field ProgramArguments.0 < "$plist")" == "$helper" &&
     "$(field ProgramArguments.1 < "$plist")" == --service &&
     "$(field ProgramArguments.3 < "$plist")" == "$target_cfg" ]] || { echo '服务路径或配置不符，请先核对登记信息。' >&2; exit 1; }
fi
# Run only after acquiring shlock and checking both the on-disk and live
# registrations. A PID-less loaded job can be restarting, never call it stopped.
maintenance_action() {
  local pid job registered_pid old current auto=1 live=0 pending=0 handoff prior
  [[ -n "$original_plist" && "$(field ProgramArguments.2 < "$plist")" == --config &&
     "$(field ProgramArguments.4 < "$plist")" == --socket &&
     "$(field ProgramArguments.5 < "$plist")" == /var/run/znetd.sock ]] || exit 1
  local key
  for key in ProgramArguments.6 Program UserName RootDirectory; do
    if field "$key" < "$plist" >/dev/null 2>&1; then exit 1; fi
  done
  same_plist "$original_plist" || exit 1
  pid=$(managed_pids znetd)
  if helper_loaded; then
    job=$(launchctl print system/com.znet.daemon) || exit 1
    registered_pid=$(awk '$1 == "pid" && $2 == "=" {print $3}' <<< "$job")
    [[ "$(awk '$1 == "path" && $2 == "=" {print $3}' <<< "$job")" == "$plist" &&
       "$(awk '$1 == "program" && $2 == "=" {print $3}' <<< "$job")" == "$helper" &&
       "$registered_pid" == "$pid" ]] || exit 1
    if [[ ! "$pid" =~ ^[1-9][0-9]*$ ]]; then
      [[ -z "$pid" && ( "$action_mode" == recover || "$action_mode" == stop ) ]] || exit 75
    fi
    live=1
  else
    [[ -z "$pid" && -z "$(managed_pids easytier-core)" ]] || exit 1
    # The Rust status path checks any listener without sending it a request.
    if [[ "$action_mode" != status && -S /var/run/znetd.sock ]] && rpc upgrade-status >/dev/null 2>&1; then
      echo 'znet-maintenance: 控制端点已有其他实例，未更改服务。' >&2
      exit 1
    fi
  fi
  handoff=$(field handoff_present < "$stage/candidate")
  prior=$(field rollback_id < "$stage/candidate")
  if [[ "$action_mode" == recover ]]; then
    if [[ "$handoff" == false && -z "$prior" ]]; then
      if [[ $live == 0 ]]; then "$stage/new/znetd" --recover-network; fi
      exit 0
    fi
    return 0
  fi
  if [[ "$action_mode" == stop ]]; then
    "$helper" --record-service-stop "$target_cfg" >/dev/null
    if [[ $live == 1 ]]; then
      if [[ -n "$pid" ]]; then stop_owned "$original_plist" "$pid"; else stop_owned "$original_plist"; fi
    fi
    "$helper" --recover-network
    exit 0
  fi
  if [[ -n "$prior" ]]; then exit 75; fi
  if [[ "$handoff" == true ]]; then
    local id backups phase
    id=$(field id < "$target_cfg.handoff-v1.json")
    [[ "$id" =~ ^[a-fA-F0-9]{32}$ ]] || exit 75
    backups=(/usr/local/libexec/.znet-restore."$id".*)
    [[ ${#backups[@]} == 1 && ! -L "${backups[0]}" && "$(stat -f '%u:%Lp' "${backups[0]}")" == 0:700 ]] || exit 75
    phase=$(cat "${backups[0]}/phase")
    [[ "$phase" == pending-start || ( "$phase" == starting && "$(field stop_requested < "$stage/candidate")" == true ) ]] || exit 75
    [[ "$action_mode" == start ]] && return 0
    [[ "$action_mode" == status && $live == 0 ]] || exit 75
    pending=1
  fi
  if [[ "$action_mode" == apply ]]; then
    old=$("$helper" --version | awk '{print $2}')
    [[ "$old" == "$1" && "$version" == "$2" ]] || exit 1
    printf '%s\n' "$parent" > "$stage/operation"
    # This witness is local metadata, never read from a caller's package.
    # Moving the directory during rollback restores its previous witness too.
    printf '%s' "$parent" > "$stage/new/.maintenance-operation"
    chmod 400 "$stage/new/.maintenance-operation"
    trusted_file "$stage/new/.maintenance-operation" || exit 1
    return 0
  fi
  case "$action_mode" in
    status)
      current=$(field version < "$stage/candidate")
      if [[ $live == 1 ]]; then
        local reply profile
        profile=$(field config < "$stage/candidate") || exit 75
        reply=$(rpc upgrade-status) || exit 75
        [[ "$(field pid <<< "$reply")" == "$pid" && "$(field launch_mode <<< "$reply")" == service &&
           -n "$profile" && "$(field config <<< "$reply")" == "$profile" &&
           "$(field version <<< "$reply")" == "${current#v}" && "$(field service_protocol <<< "$reply")" == 2 &&
           "$(field service_ready <<< "$reply")" == true ]] || exit 75
      fi
      if [[ "$auto_start" == manual ]]; then auto=0; fi
      printf '%s %s %s %s\n' "$current" "$live" "$auto" "$pending"
      ;;
    enable|disable) /bin/launchctl "$action_mode" system/com.znet.daemon ;;
    start|restart)
      if [[ $live == 1 ]]; then
        if [[ "$action_mode" == start ]]; then exit 0; fi
        stop_owned "$original_plist" "$pid"
      fi
      "$helper" --recover-network
      start_owned "$original_plist"
      local i reply
      for ((i=0;i<45;i++)); do
        if reply=$(rpc upgrade-status 2>/dev/null) &&
           [[ "$(field service_ready <<< "$reply")" == true && "$(field pid <<< "$reply")" == "$(managed_pids znetd)" ]]; then
          exit 0
        fi
        sleep 1
      done
      echo 'znet-maintenance: 后台启动超时，请检查控制接口。' >&2
      exit 1
      ;;
    *) exit 1 ;;
  esac
  exit 0
}
if [[ "$repair_only" == maintenance ]]; then maintenance_action "${8:-}" "${9:-}"; fi
# Only the explicit administrator install may add or replace this component.
# The administrator must have independently verified the complete distribution.
# An ad-hoc signature alone is not proof of the publisher.
prepare_maintenance() {
  local src="$source_bin_dir/znet-maintainer" dest="$stage/znet-maintainer" path
  [[ "$control_uid" =~ ^[1-9][0-9]{0,9}$ && "$control_uid" -lt 4294967295 &&
     -x "$src" && -f "$src" && ! -L "$src" ]] || { echo '请使用可信完整安装包，并指定本机管理用户。' >&2; exit 1; }
  for path in /usr/local /usr/local/libexec /Library '/Library/Application Support' /Library/LaunchDaemons "$target_dir" "$log_dir"; do
    trusted_directory "$path" || exit 1
  done
  for path in "$maintenance_root" "$maintenance_root/private"; do
    if [[ -e "$path" || -L "$path" ]]; then trusted_directory "$path" || exit 1; fi
  done
  for path in "$maintenance_plist" "$maintenance_root/znet-maintainer"; do
    if [[ -e "$path" || -L "$path" ]]; then trusted_file "$path" || exit 1; fi
  done
  install -o root -g wheel -m 755 "$src" "$dest"
  cmp -s "$src" "$dest"
  xattr -d com.apple.quarantine "$dest" 2>/dev/null || true
  /usr/bin/codesign --verify --strict "$dest"
  [[ "$("$dest" --version)" == "znet-maintainer $version" ]] || { echo '维护程序版本不匹配' >&2; exit 1; }
  cat > "$stage/maintenance.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.znet.maintainer</string>
  <key>ProgramArguments</key><array>
    <string>$maintenance_root/znet-maintainer</string><string>--serve</string>
  </array>
  <key>EnvironmentVariables</key><dict><key>ZNET_CONTROL_UID</key><string>$control_uid</string></dict>
  <key>Sockets</key><dict><key>Control</key><dict>
    <key>SockPathName</key><string>$maintenance_root/control.sock</string>
    <key>SockPathOwner</key><integer>$control_uid</integer>
    <key>SockPathMode</key><integer>384</integer>
    <key>SockType</key><string>stream</string>
  </dict></dict>
  <key>Umask</key><integer>63</integer>
</dict></plist>
PLIST
  /usr/bin/plutil -lint "$stage/maintenance.plist" >/dev/null
}
# Failure here must not roll back an independently verified daemon. Publish
# the executable and plist by same-volume rename, restoring only our own files.
register_maintenance() (
  trap - ERR INT TERM HUP EXIT
  # This subshell owns all state. In macOS Bash 3.2 function-local values
  # can be unwound before EXIT. Roll back synchronously on every failure.
  exe="$maintenance_root/znet-maintainer" job=0 replaced=0 bootstrapped=0
  if [[ ! -d "$maintenance_root" ]]; then install -d -o root -g wheel -m 755 "$maintenance_root"; fi
  if [[ ! -d "$maintenance_root/private" ]]; then install -d -o root -g wheel -m 700 "$maintenance_root/private"; fi
  [[ "$(stat -f '%u:%Lp' "$maintenance_root/private")" == 0:700 ]] || exit 1
  if [[ -f "$maintenance_plist" ]]; then
    [[ "$(field Label < "$maintenance_plist")" == com.znet.maintainer &&
       "$(field ProgramArguments.0 < "$maintenance_plist")" == "$exe" ]] || {
      echo '维护程序登记失败，原有登记信息不匹配。' >&2
      exit 1
    }
    cp -p "$maintenance_plist" "$stage/old-maintenance.plist"
  fi
  if [[ -f "$exe" ]]; then cp -p "$exe" "$stage/old-maintainer"; fi
  old=$(launchctl print system/com.znet.maintainer 2>/dev/null) || job=$?
  case "$job" in
    0)
      # launchctl also prints a nested path for each Unix socket. Match
      # the job's direct properties only, retaining spaces in program paths.
      [[ -f "$maintenance_plist" ]] || { echo '维护程序登记失败，缺少系统登记文件。' >&2; exit 1; }
      awk -v expected_plist="$maintenance_plist" -v expected_exe="$exe" '
        /^[[:space:]]+[^[:space:]]/ {
          match($0, /^[[:space:]]+/)
          if (!top) top = RLENGTH
          if (RLENGTH != top) next
          if ($1 == "path" && $2 == "=") {
            ++paths
            sub(/^[[:space:]]*path[[:space:]]*=[[:space:]]*/, "")
            if ($0 == expected_plist) ++matched_path
          } else if ($1 == "program" && $2 == "=") {
            ++programs
            sub(/^[[:space:]]*program[[:space:]]*=[[:space:]]*/, "")
            if ($0 == expected_exe) ++matched_exe
          }
        }
        END {
          if (paths == 1 && programs == 1 && matched_path == 1 && matched_exe == 1) exit 0
          printf "maintenance identity mismatch (plist %d/%d, program %d/%d)\n", matched_path, paths, matched_exe, programs
          exit 1
        }' <<< "$old" >&2 || { echo '维护程序登记失败，系统服务归属不符。' >&2; exit 1; }
      if [[ -S "$maintenance_root/control.sock" && ! -L "$maintenance_root/control.sock" &&
            "$(stat -f '%u:%Lp' "$maintenance_root/control.sock")" == "$control_uid:600" ]] && cmp -s "$exe" "$stage/znet-maintainer" &&
         cmp -s "$maintenance_plist" "$stage/maintenance.plist"; then exit 0; fi
      ;;
    113) ;;
    *) exit 1 ;;
  esac
  restore_registration() {
    trap - EXIT HUP INT TERM
    set +e
    if [[ $bootstrapped == 1 ]]; then launchctl bootout system/com.znet.maintainer; fi
    if [[ $replaced == 1 ]]; then
      if [[ -f "$stage/old-maintainer" ]]; then
        install -o root -g wheel -m 755 "$stage/old-maintainer" "$exe.$op" && mv -f "$exe.$op" "$exe"
      else rm -f "$exe"; fi
      if [[ -f "$stage/old-maintenance.plist" ]]; then
        install -o root -g wheel -m 644 "$stage/old-maintenance.plist" "$maintenance_plist.$op" && mv -f "$maintenance_plist.$op" "$maintenance_plist"
      else rm -f "$maintenance_plist"; fi
      if [[ $job == 0 ]]; then launchctl bootstrap system "$maintenance_plist"; fi
    fi
    rm -f "$exe.$op" "$maintenance_plist.$op"
    echo '后台已安装，但维护程序登记失败，请用可信完整安装包修复。' >&2
    exit 1
  }
  trap restore_registration EXIT HUP INT TERM
  install -o root -g wheel -m 755 "$stage/znet-maintainer" "$exe.$op" || restore_registration
  install -o root -g wheel -m 644 "$stage/maintenance.plist" "$maintenance_plist.$op" || restore_registration
  if [[ $job == 0 ]]; then launchctl bootout system/com.znet.maintainer || restore_registration; fi
  replaced=1
  mv -f "$exe.$op" "$exe" || restore_registration
  mv -f "$maintenance_plist.$op" "$maintenance_plist" || restore_registration
  launchctl bootstrap system "$maintenance_plist" || restore_registration
  bootstrapped=1
  [[ -S "$maintenance_root/control.sock" && ! -L "$maintenance_root/control.sock" &&
     "$(stat -f '%u:%Lp' "$maintenance_root/control.sock")" == "$control_uid:600" ]] || restore_registration
  trap - EXIT HUP INT TERM
)
if [[ "$action_mode" == install && "$repair_only" == normal ]]; then prepare_maintenance; fi
# A v1 daemon forgets expired handoffs. A later v0.0.45 install made while
# the job was stopped could finish successfully without consuming the file.
# Only that specific, proven replacement supersedes a failed v1 transaction.
verified_v045_replacement() {
  local failed=$1 profile=$2 marker=$3 receipt
  for receipt in /usr/local/libexec/.znet-restore.*; do
    [[ "$receipt" != "$failed" && -d "$receipt" && ! -L "$receipt" &&
       "$(stat -f '%u:%Lp' "$receipt")" == 0:700 ]] || continue
    trusted_directory "$receipt" && trusted_file "$receipt/phase" && trusted_file "$receipt/candidate" &&
      trusted_file "$receipt/cli" && trusted_file "$receipt/service.plist" || continue
    [[ "$receipt/phase" -nt "$failed/phase" && "$receipt/phase" -nt "$marker" &&
       "$(cat "$receipt/phase")" == verified &&
       "$(field version < "$receipt/candidate")" == 0.0.45 &&
       "$(field config < "$receipt/candidate")" == "$profile" ]] || continue
    same_plist "$receipt/service.plist" && cmp -s "$receipt/cli" "$helper_dir/znet-cli" || continue
    return 0
  done
  return 1
}

archive_superseded_v1() {
  local marker="$target_cfg.handoff-v1.json" id failed profile owner live pid job name
  local matches instance
  # Share ConfigFileLock with v1. FD 9 is scoped to this function call.
  /usr/bin/lockf -s -t 0 9 || { echo '配置正在变更，请稍后重试后台更新。' >&2; exit 1; }
  # Recheck the candidate snapshot under the same lock as the rename.
  "$stage/new/znetd" --check-config "$target_cfg" | cmp -s - "$stage/candidate" || {
    echo '交接或配置已变化，请刷新后重试。' >&2
    exit 1
  }
  trusted_file "$marker" || return 1
  id=$(field id < "$marker") || return 1
  [[ "$id" =~ ^[A-Fa-f0-9]{32}$ && "$(field mode < "$marker")" == service &&
     "$(field version < "$marker")" == 0.0.43 && "$(field target < "$marker")" == 0.0.45 ]] || return 1
  matches=(/usr/local/libexec/.znet-restore."$id".*)
  failed=${matches[0]}
  [[ ${#matches[@]} == 1 && -d "$failed" && ! -L "$failed" &&
     "$(stat -f '%u:%Lp' "$failed")" == 0:700 ]] || return 1
  trusted_directory "$failed" || return 1
  for name in candidate before phase cli; do trusted_file "$failed/$name" || return 1; done
  for name in previous new candidate.sha superseded.handoff-v1.json; do
    [[ ! -e "$failed/$name" && ! -L "$failed/$name" ]] || return 1
  done
  if field service_protocol < "$failed/candidate" >/dev/null 2>&1; then return 1; fi
  profile=$(field config < "$stage/candidate") || return 1
  owner=$(field owner < "$marker") || return 1
  [[ -n "$profile" && -n "$owner" && "$(cat "$failed/phase")" == repair-required &&
     "$(field config < "$marker")" == "$profile" &&
     "$(field version < "$failed/candidate")" == 0.0.45 &&
     "$(field config < "$failed/candidate")" == "$profile" &&
     "$(field version < "$failed/before")" == 0.0.43 &&
     "$(field config < "$failed/before")" == "$profile" &&
     "$(field launch_mode < "$failed/before")" == service &&
     "$(field instance_id < "$failed/before")" == "$owner" ]] || return 1
  trusted_directory "$helper_dir" && trusted_directory "$failed/failed" || return 1
  for name in znetd znet-cli easytier-core easytier-cli; do
    trusted_file "$helper_dir/$name" && trusted_file "$failed/failed/$name" &&
      cmp -s "$helper_dir/$name" "$failed/failed/$name" || return 1
  done
  cmp -s "$failed/cli" "$helper_dir/znet-cli" && verified_v045_replacement "$failed" "$profile" "$marker" || return 1
  pid=$(managed_pids znetd) || return 1
  job=$(launchctl print system/com.znet.daemon) || return 1
  [[ "$pid" =~ ^[1-9][0-9]*$ &&
     "$(awk '$1 == "pid" && $2 == "=" {print $3}' <<< "$job")" == "$pid" &&
     "$(awk '$1 == "path" && $2 == "=" {print $3}' <<< "$job")" == "$plist" &&
     "$(awk '$1 == "program" && $2 == "=" {print $3}' <<< "$job")" == "$helper" ]] || return 1
  [[ "$(field id < "$marker")" == "$id" && ! -e "$target_cfg.service-upgrade.json" &&
     ! -L "$target_cfg.service-upgrade.json" ]] || return 1
  live=$(rpc upgrade-status) || return 1
  instance=$(field instance_id <<< "$live") || return 1
  [[ "$(field pid <<< "$live")" == "$pid" && "$(field launch_mode <<< "$live")" == service &&
     "$(field version <<< "$live")" == 0.0.45 && "$(field config <<< "$live")" == "$profile" &&
     -n "$instance" && "$instance" != "$owner" ]] || return 1
  case "$(field state <<< "$live")" in paused|running|offline) ;; *) return 1 ;; esac
  grep -Eq '"handoff"[[:space:]]*:[[:space:]]*null[[:space:]]*[,}]' <<< "$live" || return 1
  # Keep the original receipt, never reuse its requested/was_active flags.
  mv -n "$marker" "$failed/superseded.handoff-v1.json" || exit 1
  [[ ! -e "$marker" && -f "$failed/superseded.handoff-v1.json" ]] || exit 1
}

reconcile_v1_install() {
  [[ "$action_mode" == install && "$repair_only" == normal &&
     "$(field handoff_present < "$stage/candidate")" == true &&
     "$(field handoff_expired < "$stage/candidate")" == true &&
     "$(field stop_requested < "$stage/candidate")" == false &&
     -z "$(field rollback_id < "$stage/candidate" || echo unknown)" ]] || return 0
  local candidate="$stage/candidate"
  if trusted_file "$target_cfg.lock" && archive_superseded_v1 9< "$target_cfg.lock"; then
    "$stage/new/znetd" --check-config "$target_cfg" > "$candidate"
    check_idle_handoff "$candidate"
  fi
}
reconcile_v1_install

# 0.0.38 has no upgrade-status, PID in status, or --check-config. Pin the
# job to launchd, the root process, the installed binary and the system profile.
legacy_status() {
  local pid=$1 report job
  job=$(launchctl print system/com.znet.daemon) || return 1
  [[ "$pid" =~ ^[1-9][0-9]*$ && "$pid" == "$(managed_pids znetd)" &&
     "$pid" == "$(awk '$1 == "pid" && $2 == "=" {print $3}' <<< "$job")" ]] || return 1
  report=$(rpc status --json) || return 1
  [[ "$(field data.version <<< "$report")" == 0.0.38 &&
     "$(field data.daemon_fingerprint <<< "$report")" == "$(stat -f '%z:%m' "$helper")" &&
     "$(field data.restore_retry_pending <<< "$report")" == false ]] || return 1
  if field data.restore_error <<< "$report" >/dev/null 2>&1; then return 1; fi
  local phase takeover
  phase=$(field data.phase <<< "$report") || return 1
  takeover=$(field data.takeover <<< "$report") || return 1
  echo "$phase/$takeover"
}
prepare_legacy() {
  local initial expected state i
  same_plist "$original_plist" || return 1
  [[ "$(field Label < "$plist")" == com.znet.daemon &&
     "$(field ProgramArguments.0 < "$plist")" == "$helper" &&
     "$(field ProgramArguments.1 < "$plist")" == --service &&
     "$(field ProgramArguments.2 < "$plist")" == --config &&
     "$(field ProgramArguments.3 < "$plist")" == "$target_cfg" &&
     "$(field ProgramArguments.4 < "$plist")" == --socket &&
     "$(field ProgramArguments.5 < "$plist")" == /var/run/znetd.sock ]] || return 1
  if field ProgramArguments.6 < "$plist" >/dev/null 2>&1; then return 1; fi
  old_pid=$(managed_pids znetd)
  cmp -s "$stage/legacy.toml" "$target_cfg" || return 1
  initial=$(legacy_status "$old_pid")
  expected=$(field auto_takeover < "$stage/candidate")
  case "$initial/$expected" in
    paused/false/false) return 0 ;;
    running/true/true)
      trap recover_service INT TERM HUP
      legacy_paused=1
      rpc pause-takeover >/dev/null
      ;;
    *) echo '请先在主控台暂停接管，等待网络还原后再更新后台服务。' >&2; return 1 ;;
  esac
  for ((i=0;i<45;i++)); do
    state=$(legacy_status "$old_pid")
    case "$state" in
      paused/false) return 0 ;;
      restore-failed/*) return 1 ;;
    esac
    sleep 1
  done
  echo '旧版后台未确认网络已还原，已取消替换。' >&2
  return 1
}
prepare_modern() {
  rpc upgrade-status > "$stage/before" || { echo 'Cannot confirm running helper. Stop it normally and verify restoration first.' >&2; exit 1; }
  old_pid=$(field pid < "$stage/before")
  [[ "$old_pid" =~ ^[1-9][0-9]*$ && "$old_pid" == "$(managed_pids znetd)" ]] || return 1
  [[ "$(field version < "$stage/before")" == "$old_version" ]] || return 1
  "$helper" --check-config "$target_cfg" >/dev/null
  [[ "$(field launch_mode < "$stage/before")" == service &&
     "$(field config < "$stage/before")" == "$(field config < "$stage/candidate")" ]] || return 1
  local old_protocol persist=0
  old_protocol=$(field service_protocol < "$stage/before" 2>/dev/null) || old_protocol=1
  if [[ "$old_protocol" == 1 && "$(field auto_takeover < "$stage/before")" == true ]]; then
    persist=1
    rpc disable-takeover >/dev/null
  fi
  if [[ $persist == 1 ]]; then
    for ((i=0;i<45;i++)); do
      reply=$(rpc upgrade-status)
      [[ "$(field pid <<< "$reply")" == "$old_pid" && "$(field launch_mode <<< "$reply")" == service ]] || return 1
      state=$(field state <<< "$reply")
      if [[ "$state" == paused ]]; then break; fi
      [[ "$state" != restore-failed ]] || return 1
      sleep 1
    done
    [[ "$(field auto_takeover <<< "$reply")" == false && "$(field requested <<< "$reply")" == false ]] || return 1
    [[ "$state" == paused ]] || { echo '旧后台未确认路由和 DNS 还原，未替换文件。' >&2; return 1; }
  fi
  prepared=1
  rpc upgrade-prepare "$op" service "$version" > "$stage/accepted"
  if [[ "$old_protocol" == 1 ]]; then
    [[ "$(field auto_takeover < "$stage/accepted")" == false && "$(field requested < "$stage/accepted")" == false ]] || return 1
  fi
  [[ "$(field config < "$stage/accepted")" == "$(field config < "$stage/candidate")" ]] || return 1
  for ((i=0;i<45;i++)); do
    reply=$(rpc upgrade-status)
    [[ "$(field handoff <<< "$reply")" == "$op" && "$(field launch_mode <<< "$reply")" == service ]] || return 1
    [[ "$(field pid <<< "$reply")" == "$(field pid < "$stage/before")" ]] || return 1
    [[ "$(field config <<< "$reply")" == "$(field config < "$stage/candidate")" ]] || return 1
    state=$(field state <<< "$reply")
    if [[ "$state" == paused ]]; then break; fi
    [[ "$state" != restore-failed ]] || return 1
    sleep 1
  done
  [[ "$state" == paused ]] || { echo '等待旧服务还原路由和 DNS 超时，已停止替换。' >&2; return 1; }
}
# The old executable cannot preflight a profile. Only restart 0.0.38
# with the byte-identical profile that was checked before the migration.
check_previous() {
  if [[ "$legacy" == 1 ]]; then
    cmp -s "$stage/legacy.toml" "$target_cfg"
  else
    "$1" --check-config "$target_cfg" >/dev/null
  fi
}
restart_previous() {
  start_owned "$stage/previous.plist"
  verify_previous
}
verify_previous() {
  local i pid state expected
  if [[ "$legacy" == 0 ]]; then
    verify_service "$old_version" upgrade-cancel
    return
  fi
  check_previous "$helper" || return 1
  expected=$(field auto_takeover < "$stage/candidate")
  for ((i=0;i<45;i++)); do
    pid=$(managed_pids znetd)
    if [[ -n "$pid" ]] && state=$(legacy_status "$pid"); then
      case "$state/$expected" in
        paused/false/false|running/true/true) return 0 ;;
      esac
    fi
    sleep 1
  done
  return 1
}
verify_service() {
  local expected=$1 result local_state reply action=$2 outcome instance
  local_state=unreachable
  for ((j=0;j<55;j++)); do
    if reply=$(rpc upgrade-status 2>/dev/null); then
      [[ "$(field launch_mode <<< "$reply")" == service && "$(field version <<< "$reply")" == "$expected" ]] || return 1
      [[ "$(field pid <<< "$reply")" == "$(managed_pids znetd)" ]] || return 1
      [[ "$(field config <<< "$reply")" == "$(field config < "${verify_profile:-$stage/candidate}")" ]] || return 1
      local_state=$(field state <<< "$reply")
      if [[ "$local_state" == restore-failed ]]; then return 1; fi
      if [[ "$local_state" == paused || "$local_state" == running || "$local_state" == offline ]]; then
        if [[ ${protocol:-1} == 2 && $action == upgrade-finish ]]; then
          instance=$(field instance_id <<< "$reply") || return 1
          [[ -n "$instance" && "$local_state" == paused && "$(field service_protocol <<< "$reply")" == 2 &&
             "$(field requested <<< "$reply")" == false ]] || return 1
          if [[ -f "$stage/before" ]]; then
            [[ "$instance" != "$(field instance_id < "$stage/before")" ]] || return 1
          fi
        elif [[ $legacy == 1 ]]; then
          local expected_takeover
          expected_takeover=$(field auto_takeover < "$stage/candidate") || return 1
          [[ "$(field auto_takeover <<< "$reply")" == "$expected_takeover" &&
             "$(field requested <<< "$reply")" == "$expected_takeover" ]] || return 1
        fi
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
  echo "后台 $expected 核验超时（$local_state），未确认控制接口或配置。" >&2
  return 1
}
recover_service() {
  # A command substitution must only propagate failure to the main installer.
  if [[ $BASH_SUBSHELL != 0 ]]; then exit 1; fi
  trap - ERR INT TERM HUP
  write_phase repair-required || echo "Could not persist repair marker." >&2
  echo "Installation failed. Preserve $stage for repair." >&2
  # 0.0.38 cannot cancel a pause via handoff. Restart only the original
  # service with unchanged saved intent. Never write set-takeover(true).
  if [[ "$stopped" == 0 && ${legacy_paused:-0} == 1 ]]; then
    check_previous "$helper" || exit 1
    same_plist "$original_plist" || exit 1
    for ((n=0; n<45; n++)); do
      phase=$(legacy_status "$old_pid") || exit 1
      if [[ "$phase" == paused/false ]]; then break; fi
      sleep 1
    done
    [[ "$phase" == paused/false ]] || exit 1
    check_previous "$helper" || exit 1
    stop_owned "$original_plist" "$old_pid"
    "$stage/new/znetd" --recover-network || exit 1
    check_previous "$helper" || exit 1
    restart_previous
    write_phase rolled-back
    exit 1
  fi
  if [[ $stopped == 0 ]]; then
    if [[ $prepared == 1 ]]; then rpc upgrade-cancel "$op" || true; fi
    exit 1
  fi
  if [[ $prepared == 1 ]]; then
    rollback_transaction
  elif [[ $loaded == 1 && $verified_network == 1 ]]; then
    check_previous "$helper"
    restart_previous
    write_phase rolled-back
  fi
  exit 1
}
# Resume only a previously staged operation. The same routine also handles
# errors in the live installer. Never infer ownership from an elapsed timeout.
check_manifest() {
  [[ -d "$1" && ! -L "$1" && -f "$2" ]] || return 1
  (cd "$1" && /usr/bin/shasum -a 256 -c "$2" >/dev/null)
}
# v0.0.45 predates the digest files. Pin both binaries once, only for
# the recorded service owner and profile. Never resume this old candidate.
import_v045_backup() {
  local original="$helper_dir" replacement="$stage/new" profile previous next part
  profile=$(field config < "$stage/candidate")
  [[ -f "$stage/previous.plist" && -f "$stage/before" &&
     "$(field version < "$stage/candidate")" == 0.0.45 && "$(field target < "$marker")" == 0.0.45 &&
     "$(field instance_id < "$stage/before")" == "$(field owner < "$marker")" &&
     "$(field launch_mode < "$stage/before")" == service &&
     "$(field config < "$stage/before")" == "$profile" &&
     "$(field version < "$stage/before")" == "$(field version < "$marker")" ]] || exit 1
  if [[ -d "$stage/previous" ]]; then original="$stage/previous"; fi
  # The 0.0.45 rollback moves the candidate away before restoring the old
  # directory and plist. A kill between any two of those renames is valid.
  if [[ -e "$stage/failed" || -L "$stage/failed" ]]; then
    [[ -d "$stage/failed" && ! -e "$replacement" && ! -L "$replacement" &&
       ( "$original" == "$helper_dir" || ! -e "$helper_dir" ) ]] || exit 1
    replacement="$stage/failed"
  elif [[ ! -d "$replacement" ]]; then
    [[ "$original" != "$helper_dir" ]] || exit 1
    replacement="$helper_dir"
  fi
  [[ ! -L "$original" && ! -L "$replacement" && ! -L "$original/znetd" && ! -L "$replacement/znetd" ]] || exit 1
  for part in znet-cli easytier-core easytier-cli; do
    [[ -f "$replacement/$part" && ! -L "$replacement/$part" ]] || exit 1
  done
  [[ -f "$stage/cli" && ! -L "$stage/cli" ]] && cmp -s "$replacement/znet-cli" "$stage/cli" || exit 1
  previous=$("$original/znetd" --check-config "$target_cfg")
  next=$("$replacement/znetd" --check-config "$target_cfg")
  [[ "$(field version <<< "$previous")" == "$(field version < "$marker")" ]] || {
    echo '历史升级记录与当前后台版本不符，无法核实后续安装。已保留现有服务和备份，请核对安装记录。' >&2
    exit 1
  }
  [[ "$(field version <<< "$next")" == 0.0.45 &&
     "$(field config <<< "$previous")" == "$profile" && "$(field config <<< "$next")" == "$profile" ]] || exit 1
  (cd "$original" && /usr/bin/shasum -a 256 znetd) > "$stage/original.sha.new"
  (cd "$replacement" && /usr/bin/shasum -a 256 znetd znet-cli easytier-core easytier-cli) > "$stage/candidate.sha.new"
  field version < "$marker" > "$stage/old-version"
  mv "$stage/original.sha.new" "$stage/original.sha"
  mv "$stage/candidate.sha.new" "$stage/candidate.sha"
}
# v1 hides expired transfers from upgrade-status and refuses upgrade-cancel.
# Check the live owner and the fresh disk observation before stopping it.
stop_interrupted_original() {
  local live pid instance proto active i
  pid=$(managed_pids znetd)
  [[ "$pid" =~ ^[1-9][0-9]*$ && "$(field version < "$marker")" == "$old_version" ]] || exit 1
  live=$(rpc upgrade-status) || {
    echo '原后台未响应，无法核验交接归属。请先正常停止后台服务，再重试修复。' >&2
    exit 1
  }
  instance=$(field instance_id <<< "$live")
  proto=$(field service_protocol <<< "$live" 2>/dev/null) || proto=1
  for ((i=0;i<45;i++)); do
    [[ -n "$instance" && "$(field instance_id <<< "$live")" == "$instance" &&
       "$(field pid <<< "$live")" == "$pid" && "$(field launch_mode <<< "$live")" == service &&
       "$(field config <<< "$live")" == "$current_profile" &&
       "$(field version <<< "$live")" == "$old_version" && "$(field state <<< "$live")" != restore-failed ]] || exit 1
    active=$(field handoff <<< "$live" 2>/dev/null) || active=
    if [[ "$proto" == 2 ]]; then
      # Unlike v1, a v2 service never expires a service handoff.
      [[ "$active" == "$op" && "$(field state <<< "$live")" == paused ]] || exit 1
      if [[ ${rolling:-0} == 1 ]]; then
        stop_owned "$stage/previous.plist" "$pid"
        return
      fi
      rpc upgrade-cancel "$op" >/dev/null
      write_phase cancelled
      if [[ "${action_mode:-}" == recover ]]; then exit 0; fi
      exit 1
    fi
    [[ "$proto" == 1 ]] || exit 1
    if [[ "$active" != "$op" ]]; then
      # plutil cannot extract a JSON null as a raw scalar. Require an
      # explicit null from the authenticated v1 response, never a missing key.
      [[ "$expired" == true && ( -z "$active" || "$active" == null ) ]] &&
        grep -Eq '"handoff"[[:space:]]*:[[:space:]]*null[[:space:]]*[,}]' <<< "$live" || { echo 'Previous handoff changed' >&2; exit 1; }
    fi
    if [[ "$(field state <<< "$live")" == paused && "$(field requested <<< "$live")" == false &&
          "$(field auto_takeover <<< "$live")" == false ]]; then
      stop_owned "$stage/previous.plist" "$pid"
      return
    fi
    if [[ $i == 0 ]]; then rpc disable-takeover >/dev/null; fi
    sleep 1
    live=$(rpc upgrade-status)
  done
  exit 1
}
rollback_transaction() {
  local rc=0 candidate_installed=0 original_running=0
  "$repair_bin" --service-receipt "$target_cfg" "$op" || rc=$?
  case "$rc" in
    0) write_phase verified; exit 0 ;;
    1) ;;
    *) echo '无法读取确认回执，保留服务和备份。' >&2; exit 1 ;;
  esac
  write_phase repair-required
  if [[ -d "$stage/previous" || ( ! -f "$stage/original.sha" && ! -d "$stage/new" ) ]]; then
    if [[ -d "$helper_dir" ]]; then
      check_manifest "$helper_dir" "$stage/candidate.sha" || exit 1
      candidate_installed=1
    fi
  elif [[ -f "$stage/original.sha" ]]; then
    check_manifest "$helper_dir" "$stage/original.sha" || exit 1
  fi
  if [[ -e "$plist" || -L "$plist" ]]; then
    same_plist "$stage/previous.plist" || same_plist "$stage/service.plist" || { echo "Service registration changed" >&2; exit 1; }
  fi
  if helper_loaded; then
    if [[ $candidate_installed == 1 ]]; then
      stop_owned "$stage/service.plist"
    else
      same_plist "$stage/previous.plist" || exit 1
      if [[ -z "$(managed_pids znetd)" ]]; then
        stop_owned "$stage/previous.plist"
      elif [[ -f "$target_cfg.handoff-v1.json" ]]; then
        stop_interrupted_original
      else
        original_running=1
      fi
    fi
  fi
  if [[ $original_running == 0 ]]; then
    [[ -z "$(managed_pids znetd)" ]] || exit 1
    # This offline call takes the machine lock, restores networking and saves
    # rollback_id before removing the v1 handoff. Repeating it is safe.
    "$repair_bin" --rollback-service "$target_cfg" "$op"
    prepared=0
    if [[ $candidate_installed == 1 ]]; then
      [[ ! -e "$stage/failed" ]] || exit 1
      mv "$helper_dir" "$stage/failed"
    fi
    if [[ -d "$stage/previous" ]]; then
      [[ ! -e "$helper_dir" ]] || exit 1
      if [[ -f "$stage/original.sha" ]]; then
        check_manifest "$stage/previous" "$stage/original.sha" || exit 1
        check_previous "$stage/previous/znetd"
      fi
      mv "$stage/previous" "$helper_dir"
    fi
    if [[ -f "$stage/previous.plist" ]]; then
      if ! same_plist "$stage/previous.plist"; then
        if [[ -e "$plist" ]]; then same_plist "$stage/service.plist" || exit 1; fi
        install -m 644 "$stage/previous.plist" "$plist.$op"
        mv -f "$plist.$op" "$plist"
      fi
      if [[ $loaded == 1 ]]; then restart_previous; fi
    elif [[ -e "$plist" ]]; then
      same_plist "$stage/service.plist" || exit 1
      mv "$plist" "$stage/failed.plist"
    fi
  else
    prepared=0
    verify_previous
  fi
  write_phase rolled-back
  "$repair_bin" --end-rollback "$target_cfg" "$op"
}
repair_bin="$stage/new/znetd"
prior=$(field rollback_id < "$stage/candidate")
if [[ "$(field handoff_present < "$stage/candidate")" == true || -n "$prior" ]]; then
  scratch=$stage
  marker="$target_cfg.handoff-v1.json"
  rolling=0
  if [[ -n "$prior" ]]; then rolling=1; else prior=$(field id < "$marker"); fi
  [[ "$prior" =~ ^[A-Fa-f0-9]{32}$ ]] || exit 1
  backups=(/usr/local/libexec/.znet-restore."$prior".*)
  backup=${backups[0]}
  [[ ${#backups[@]} == 1 && -d "$backup" && ! -L "$backup" &&
     "$(stat -f '%u:%Lp' "$backup")" == 0:700 ]] || exit 1
  if [[ -n "${parent:-}" && -f "$backup/operation" && "$(cat "$backup/operation")" != "$parent" ]]; then
    echo 'znet-maintenance: 待恢复的后台操作号不匹配。' >&2
    exit 1
  fi
  user_stopped=$(field stop_requested < "$stage/candidate" 2>/dev/null) || user_stopped=false
  # A reboot can reload a stopped job. Do not acknowledge the candidate
  # (which can resume takeover) just because launchd brought it back.
  if [[ "$user_stopped" == true && "$action_mode" != start ]] && helper_loaded; then
    echo '已停用的后台被系统重新拉起，请先停止后台，再手动启动核验。' >&2
    exit 1
  fi
  saved_profile=$(field config < "$backup/candidate")
  current_profile=$(field config < "$stage/candidate")
  v1_profile=$(field rollback_v1_config < "$stage/candidate" 2>/dev/null) || v1_profile=
  # A v1 daemon can save edits after the original files are back but before
  # --end-rollback. Only finish that restart. Never replay the file switch.
  if [[ "$rolling" == 1 && -n "$v1_profile" && ! -e "$marker" &&
        ! -e "$backup/previous" && -f "$backup/before" ]] && same_plist "$backup/previous.plist"; then
    [[ "$v1_profile" == "$saved_profile" && -n "$current_profile" ]] || exit 1
    check_manifest "$helper_dir" "$backup/original.sha" || exit 1
    verify_profile="$stage/candidate"
    stage=$backup
    op=$prior
    old_version=$(cat "$stage/old-version")
    actual=$("$helper" --check-config "$target_cfg")
    [[ "$(field version <<< "$actual")" == "$old_version" &&
       "$(field config <<< "$actual")" == "$current_profile" ]] || exit 1
    prepared=0
    if helper_loaded; then
      verify_service "$old_version" upgrade-cancel
    else
      [[ -z "$(managed_pids znetd)" ]] || exit 1
      "$repair_bin" --recover-network
      if [[ "$user_stopped" != true ]]; then restart_previous; fi
    fi
    write_phase rolled-back
    "$repair_bin" --end-rollback "$target_cfg" "$op"
    if [[ "$action_mode" == recover ]]; then exit 0; fi
    echo '已核验回退后的旧服务，请重新执行安装。' >&2
    exit 1
  fi
  binding=$(field rollback_config < "$stage/candidate" 2>/dev/null) || binding=$current_profile
  [[ "$saved_profile" == "$binding" ]] || exit 1
  verify_profile="$stage/candidate"
  if [[ -f "$marker" ]]; then
    [[ "$(field id < "$marker")" == "$prior" && "$(field mode < "$marker")" == service &&
       "$(field config < "$marker")" == "$binding" ]] || exit 1
  fi
  expired=$(field handoff_expired < "$stage/candidate")
  phase=$(cat "$backup/phase")
  stage=$backup
  op=$prior
  if [[ ! -f "$stage/candidate.sha" ]]; then
    if field service_protocol < "$stage/candidate" >/dev/null 2>&1; then exit 1; fi
    import_v045_backup
  fi
  if ! field service_protocol < "$stage/candidate" >/dev/null 2>&1; then phase=repair-required; fi
  prepared=1
  if [[ -f "$stage/was-running" || -f "$stage/before" ]]; then loaded=1; fi
  if [[ "$user_stopped" == true ]]; then loaded=0; fi
  if [[ -f "$stage/legacy.toml" ]]; then legacy=1; fi
  if [[ -f "$stage/old-version" ]]; then old_version=$(cat "$stage/old-version"); fi
  if [[ $rolling == 1 || "$phase" != pending-start && "$phase" != starting ]] ||
     [[ "$(field target < "$marker")" != "$version" ]]; then
    rollback_transaction
    if [[ "$action_mode" == recover ]]; then exit 0; fi
    echo '已恢复上次操作，请重新执行安装。' >&2
    exit 1
  fi
  same_plist "$stage/service.plist" || { echo "Service registration changed" >&2; exit 1; }
  check_manifest "$helper_dir" "$stage/candidate.sha" || exit 1
  for name in znetd znet-cli easytier-core easytier-cli; do cmp -s "$helper_dir/$name" "$(dirname "$repair_bin")/$name"; done
  stopped=1
  trap recover_service ERR
  if ! helper_loaded; then
    if [[ ( "$phase" == pending-start || "$user_stopped" == true ) && "$action_mode" != start ]]; then
      trap - ERR
      if [[ "$action_mode" == install && "${repair_only:-}" == normal ]]; then
        # The first administrator install may have been interrupted after
        # publishing the stopped job but before registering maintenance.
        (stage=$scratch; register_maintenance)
      fi
      echo '文件已更新，启动后验证'
      exit 0
    fi
    [[ -z "$(managed_pids znetd)" ]] || exit 1
    "$repair_bin" --verify-service "$target_cfg" "$op"
    start_owned "$stage/service.plist"
  fi
  verify_service "$version" upgrade-finish
  trap - ERR
  write_phase "$receipt"
  if [[ "$action_mode" == install && "${repair_only:-}" == normal ]]; then (stage=$scratch; register_maintenance); fi
  exit 0
fi
check_idle_handoff "$stage/candidate"
[[ "$repair_only" != repair ]] || exit 1
if [[ "$action_mode" == start ]]; then
  [[ -n "$original_plist" && -x "$helper" && -z "$(managed_pids znetd)" &&
     "$(field ProgramArguments.0 < "$plist")" == "$helper" &&
     "$(field Label < "$plist")" == com.znet.daemon ]] || exit 1
  if helper_loaded; then exit 1; fi
  "$stage/new/znetd" --recover-network
  start_owned "$original_plist"
  rm -f "$stage/new/"{znetd,znet-cli,easytier-core,easytier-cli} "$stage/cli"
  exit 0
fi
trap recover_service ERR
write_phase preflight
ln "$repair_bin" "$stage/repair"
repair_bin="$stage/repair"
(cd "$stage/new" && /usr/bin/shasum -a 256 znetd znet-cli easytier-core easytier-cli) > "$stage/candidate.sha"
if [[ -x "$helper" ]]; then
  (cd "$helper_dir" && /usr/bin/shasum -a 256 znetd) > "$stage/original.sha"
  old_version=$("$helper" --version | awk '{print $2}')
  echo "$old_version" > "$stage/old-version"
  if [[ "$old_version" == 0.0.38 ]]; then
    [[ "$(field strict < "$stage/candidate")" == false ]] || { echo "Cannot roll back binding configuration to 0.0.38" >&2; exit 1; }
    legacy=1
    install -m 600 "$target_cfg" "$stage/legacy.toml"
  fi
fi
if helper_loaded; then
  loaded=1
  touch "$stage/was-running"
  [[ -x "$helper" && -f "$stage/previous.plist" ]] || exit 1
  if [[ "$legacy" == 1 ]]; then
    prepare_legacy
  else
    prepare_modern
  fi
elif [[ -n "$(managed_pids znetd)" ]]; then
  echo 'Unconfirmed old instance, refusing replacement' >&2; exit 1
fi
write_phase stopping
if [[ $legacy == 1 ]]; then
  check_previous "$helper"
  if [[ $loaded == 1 ]]; then
    [[ "$(legacy_status "$old_pid")" == paused/false ]] || recover_service
  fi
fi
stop_owned "$original_plist" "$old_pid"
stopped=1
"$stage/new/znetd" --recover-network
"$stage/new/znetd" --check-config "$target_cfg" > "$stage/checked"
if [[ $prepared == 0 ]]; then check_idle_handoff "$stage/checked"; fi
if [[ "$(field config < "$stage/checked")" != "$(field config < "$stage/candidate")" ]]; then
  echo 'Configuration changed during service replacement' >&2
  recover_service
fi
if [[ "$legacy" == 1 ]]; then
  cmp -s "$stage/legacy.toml" "$target_cfg"
  cmp -s "$stage/candidate" "$stage/checked"
fi
same_plist "$original_plist"
verified_network=1
operation=--stage-service
if [[ $prepared == 1 ]]; then operation=--verify-service; fi
"$stage/new/znetd" "$operation" "$target_cfg" "$op"
prepared=1
write_phase moving-old
if [[ -d "$helper_dir" ]]; then mv "$helper_dir" "$stage/previous"; fi
write_phase moving-new
mv "$stage/new" "$helper_dir"
same_plist "$original_plist"
install -o root -g wheel -m 644 "$stage/service.plist" "$plist.$op"
mv -f "$plist.$op" "$plist"
if [[ $loaded == 0 && -n "$original_plist" ]]; then
  write_phase pending-start
  trap - ERR INT TERM HUP
  if [[ "$action_mode" == install && "$repair_only" == normal ]]; then register_maintenance; fi
  echo '文件已更新，启动后验证'
  exit 0
fi
write_phase starting
start_owned "$stage/service.plist"
verify_service "$version" upgrade-finish
trap - ERR INT TERM HUP
write_phase "$receipt"
if [[ "$action_mode" == install && "$repair_only" == normal ]]; then register_maintenance; fi
echo "z-net helper $version $receipt. Recovery directory: $stage"

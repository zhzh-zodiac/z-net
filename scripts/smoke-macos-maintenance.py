"""Ephemeral GitHub-hosted macOS runners only. No daemon or network operations."""
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target/debug/znet-maintainer"
EXPECTED = {
    "GITHUB_ACTIONS": "true",
    "CI": "true",
    "GITHUB_REPOSITORY": "zhzh-zodiac/z-net",
    "GITHUB_REF": "refs/heads/main",
    "ZNET_RUNNER_ENVIRONMENT": "github-hosted",
    "RUNNER_OS": "macOS",
}


def check_host():
    if (not __debug__ or sys.platform != "darwin" or os.geteuid() == 0
            or pwd.getpwuid(os.getuid()).pw_name != "runner"
            or any(os.getenv(key) != value for key, value in EXPECTED.items())
            or os.getenv("GITHUB_EVENT_NAME") not in {"push", "workflow_dispatch"}
            or not os.getenv("RUNNER_TEMP") or not os.getenv("GITHUB_WORKSPACE")
            or ROOT != Path(os.environ["GITHUB_WORKSPACE"]).resolve()):
        sys.exit("Refusing maintenance smoke outside the isolated GitHub-hosted macOS job")
    if not BINARY.is_file() or BINARY.is_symlink() or not os.access(BINARY, os.X_OK):
        sys.exit("Build the debug maintainer first")


def unregistered():
    result = subprocess.run([BINARY, "--probe"], text=True, capture_output=True, timeout=10)
    if result.returncode != 1 or json.loads(result.stdout).get("error") != "not_registered":
        sys.exit("Unexpected pre-existing or residual maintenance registration")


def harness():
    # Use the production plist, installation and removal fragments as-is.
    # All paths are fixed. Never import the surrounding daemon operations.
    installer = (ROOT / "scripts/install-macos-helper.sh").read_text()
    uninstaller = (ROOT / "scripts/uninstall-macos-helper.sh").read_text()
    field = next(line for line in installer.splitlines() if line.startswith("field() {"))
    template = installer[installer.index('cat > "$stage/maintenance.plist" <<PLIST'):
                         installer.index('\n}', installer.index('cat > "$stage/maintenance.plist" <<PLIST'))]
    register = installer[installer.index("register_maintenance() ("):installer.index(
        'if [[ "$action_mode" == install && "$repair_only" == normal ]]')]
    remove = uninstaller[uninstaller.index("m=/Library/LaunchDaemons/com.znet.maintainer.plist"):
                         uninstaller.index('rm -f "$plist"')]
    if any(word in field + template + register + remove for word in (
            "znetd", "com.znet.daemon", "sudo ", "rm -rf", "--recover-network")):
        sys.exit("Unexpected operations in maintenance registration fragment")
    return r'''
set -euo pipefail
umask 077
cd /
maintenance_root='/Library/Application Support/z-net-maintenance'
maintenance_plist=/Library/LaunchDaemons/com.znet.maintainer.plist
control_uid=$2
op=$(/usr/bin/uuidgen | tr -d '-')
stage="$maintenance_root/private/stage"
exe="$maintenance_root/znet-maintainer"
service=system/com.znet.maintainer
absent() {
  local rc=0
  /bin/launchctl print "$1" >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 113 ]]
}
absent "$service" && absent system/com.znet.daemon || exit 10
for path in "$maintenance_root" "$maintenance_plist" /Library/LaunchDaemons/com.znet.daemon.plist '/Library/Application Support/z-net' /usr/local/libexec/znet /var/run/znetd.sock; do
  [[ ! -e "$path" && ! -L "$path" ]] || exit 11
done
[[ "$control_uid" =~ ^[1-9][0-9]*$ && "$(id -u runner)" == "$control_uid" ]] || exit 12
for path in /Library '/Library/Application Support' /Library/LaunchDaemons; do
  [[ -d "$path" && ! -L "$path" && "$(stat -f '%u' "$path")" == 0 ]] || exit 13
  mode="$(stat -f '%Lp' "$path")"
  (( (8#$mode & 0022) == 0 )) || exit 13
done
# Claim a clean root atomically. Only remove this run's fixed artifacts.
mkdir -m 755 "$maintenance_root"
phase=staging
cleanup() {
  rc=$?
  trap - EXIT
  if [[ "$rc" != 0 ]]; then echo "maintenance smoke failed at $phase (exit $rc)" >&2; fi
  if [[ -f "$maintenance_plist" ]]; then
    cmp -s "$stage/maintenance.plist" "$maintenance_plist" || exit 14
    if ! absent "$service"; then /bin/launchctl bootout "$service" || exit 15; fi
    rm -f "$maintenance_plist"
  fi
  rm -f "$exe" "$exe.$op" "$maintenance_plist.$op" "$maintenance_root/control.sock"
  rm -f "$stage/znet-maintainer" "$stage/maintenance.plist" "$stage/old-maintainer" "$stage/old-maintenance.plist"
  rmdir "$stage" "$maintenance_root/private" "$maintenance_root" || exit 16
  exit "$rc"
}
trap cleanup EXIT
mkdir -m 700 "$maintenance_root/private" "$stage"
install -o root -g wheel -m 755 "$1" "$stage/znet-maintainer"
cmp -s "$1" "$stage/znet-maintainer"
''' + field + "\n" + template + "\n" + register + r'''
phase=initial-registration
register_maintenance
phase=initial-probe
job_pid() { /bin/launchctl print "$service" | awk '$1 == "pid" && $2 == "=" {print $3}'; }
probe() {
  local result
  result=$(/usr/bin/python3 -I -S - "$control_uid" "$exe" <<'CLIENT'
import subprocess, sys
try:
    result = subprocess.run(["/usr/bin/sudo", "-n", "-u", "#" + sys.argv[1], sys.argv[2], "--probe"],
                            timeout=20, text=True, stdout=subprocess.PIPE)
except subprocess.TimeoutExpired:
    sys.exit("Authenticated probe timed out")
print(result.stdout.strip())
sys.exit(result.returncode)
CLIENT
  ) || {
    echo "$result" >&2
    /bin/launchctl print "$service" | grep -E 'state = |pid = |last exit code|runs =' >&2 || :
    exit 17
  }
  echo "PROBE=$result"
}
[[ -z "$(job_pid)" ]] || exit 18
probe
first=$(job_pid)
[[ "$first" =~ ^[1-9][0-9]*$ && "$(ps -p "$first" -o uid= | tr -d ' ')" == 0 ]] || exit 19
# Reconcile an already registered service using real launchctl output,
# including the path containing spaces. An identical install must not restart.
phase=repeat-registration
register_maintenance
[[ "$(job_pid)" == "$first" ]] || exit 24
phase=peer-denial
# Root bypasses the socket's file permissions. The server must still reject
# its kernel UID rather than accepting it as the registered desktop user.
/usr/bin/python3 -I -S - "$maintenance_root/control.sock" <<'PROBE'
import socket, sys
with socket.socket(socket.AF_UNIX) as conn:
    conn.settimeout(5)
    conn.connect(sys.argv[1])
    request = b"znet-maintenance/1"
    try:
        conn.sendall(len(request).to_bytes(4, "big") + request)
        if conn.recv(1):
            sys.exit("unexpected reply to an unregistered peer")
    except (BrokenPipeError, ConnectionResetError):
        pass
PROBE
phase=idle-shutdown
# Idle shutdown should leave the socket and launchd registration intact.
for ((i=0; i<35; i++)); do
  if [[ -z "$(job_pid)" ]]; then break; fi
  sleep 1
done
[[ -z "$(job_pid)" && -S "$maintenance_root/control.sock" ]] || exit 20
phase=reactivation
probe
second=$(job_pid)
[[ "$second" =~ ^[1-9][0-9]*$ && "$first" != "$second" ]] || exit 21
phase=removal
cmp -s "$stage/maintenance.plist" "$maintenance_plist" || exit 22
''' + remove + r'''
absent "$service" && [[ ! -e "$maintenance_plist" && ! -e "$exe" ]] || exit 23
'''


if __name__ == "__main__":
    check_host()
    unregistered()
    result = subprocess.run([
        "/usr/bin/sudo", "-n", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
        "/bin/bash", "-c", harness(), "macos-smoke", str(BINARY), str(os.getuid()),
    ], capture_output=True, text=True, timeout=120)
    if result.returncode:
        sys.exit(f"launchd smoke failed ({result.returncode}) {result.stderr[-2000:]}")
    replies = [json.loads(line[6:]) for line in result.stdout.splitlines() if line.startswith("PROBE=")]
    if replies != [{"result": "available", "protocol": 1}] * 2:
        sys.exit("Missing authenticated launchd reply")
    unregistered()
    print("PASS  launchd registration, kernel UID enforcement, idle exit, reactivation and removal")

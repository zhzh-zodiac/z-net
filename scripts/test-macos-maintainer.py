"""Run only embedded maintenance fragments with mocked launchd in a private tree."""
import json
import os
from pathlib import Path
import plistlib
import socket
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).with_name("install-macos-helper.sh").read_text()
FIELD = next(line for line in SOURCE.splitlines() if line.startswith("field() {"))


def run(code, root, *args):
    # Permit read-only system utilities but no absolute service paths or service
    # manager invocation. Never execute a whole installer in this test.
    assert not any(item in code for item in (
        "/Library/", "/usr/local/", "/var/run/", "/bin/launchctl", "sudo ", "kill -"
    )), code
    return subprocess.run(
        ["/bin/bash", "-eu", "-o", "pipefail", "-c", FIELD + "\n" + code, "test", root, *args],
        cwd=root, env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=10)


def plist(maintenance_root):
    xml = SOURCE.split('cat > "$stage/maintenance.plist" <<PLIST\n', 1)[1].split('\nPLIST', 1)[0]
    value = plistlib.loads(xml.replace("$maintenance_root", str(maintenance_root))
                          .replace("$control_uid", "501").encode())
    assert value["Label"] == "com.znet.maintainer"
    assert value["ProgramArguments"] == [str(maintenance_root / "znet-maintainer"), "--serve"]
    assert value["EnvironmentVariables"] == {"ZNET_CONTROL_UID": "501"}
    assert not value.get("KeepAlive") and not value.get("RunAtLoad")
    assert value["Sockets"]["Control"] == {
        "SockPathName": str(maintenance_root / "control.sock"),
        "SockPathOwner": 501, "SockPathMode": 0o600, "SockType": "stream",
    }
    return value


def registration(root):
    fragment = SOURCE[SOURCE.index("register_maintenance() ("):SOURCE.index(
        'if [[ "$action_mode" == install && "$repair_only" == normal ]]')]
    code = r'''
stage=$1/stage
maintenance_root="$1/maintenance dir"
maintenance_plist=$1/registered.plist
op=test control_uid=501 old_present=$2 defect=$3
stat() {
  if [[ "$3" == */private ]]; then echo 0:700
  elif [[ "$defect" == owner ]]; then echo 999:600
  else echo 501:600; fi
}
install() {
  [[ $# == 8 && "$1" == -o && "$3" == -g && "$5" == -m ]] || exit 90
  cp "$7" "$8"
}
launchctl() {
  case "$1" in
    print)
      [[ "$old_present" == yes ]] || return 113
      echo "path = $maintenance_plist"
      echo "program = $maintenance_root/znet-maintainer"
      ;;
    bootout) echo stop >> events ;;
    bootstrap)
      local payload
      payload=$(cat "$maintenance_root/znet-maintainer")
      echo "launch-$payload" >> events
      if [[ "$defect" == bootstrap && "$payload" == new ]]; then return 9; fi ;;
    *) exit 91 ;;
  esac
}
''' + fragment + '\nregister_maintenance\n'
    for prior, defect, events in (
        ("no", "none", ["launch-new"]),
        ("no", "bootstrap", ["launch-new"]),
        ("no", "owner", ["launch-new", "stop"]),
        ("yes", "none", ["stop", "launch-new"]),
        ("yes", "bootstrap", ["stop", "launch-new", "launch-old"]),
        ("yes", "owner", ["stop", "launch-new", "stop", "launch-old"]),
        ("yes", "same", []),
    ):
        directory = root / (prior + "-" + defect)
        stage = directory / "stage"
        stage.mkdir(parents=True)
        base = directory / "maintenance dir"
        (base / "private").mkdir(parents=True)
        installed, registered = base / "znet-maintainer", directory / "registered.plist"
        candidate = plist(base)
        encoded = plistlib.dumps(candidate)
        (stage / "maintenance.plist").write_bytes(encoded)
        (stage / "znet-maintainer").write_text("new")
        (directory / "events").touch()
        if prior == "yes":
            registered.write_bytes(encoded if defect == "same" else plistlib.dumps(dict(candidate, Old=True)))
            installed.write_text("new" if defect == "same" else "old")
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(base / "control.sock"))
            result = run(code, directory, prior, defect)
        success = defect in ("none", "same")
        assert (result.returncode == 0) == success, (prior, defect, result)
        assert (directory / "events").read_text().splitlines() == events, (prior, defect, result)
        if not success:
            assert "维护程序登记失败" in result.stderr, result
        if success:
            assert installed.read_text() == "new" and registered.read_bytes() == encoded
        elif prior == "yes":
            assert installed.read_text() == "old" and plistlib.loads(registered.read_bytes())["Old"]
        else:
            assert not registered.exists() and not installed.exists(), result


def actions(root):
    fragment = SOURCE[SOURCE.index("maintenance_action() {"):SOURCE.index(
        'if [[ "$repair_only" == maintenance ]]; then maintenance_action')]
    fragment = (fragment.replace("/bin/launchctl", "launchctl")
                .replace("/var/run/znetd.sock", "mock-control.sock")
                .replace("/usr/local/libexec/.znet-restore.", "$stage/.znet-restore."))
    code = r'''
stage=$1
plist="$stage/job"
original_plist="$stage/original"
helper=mock_daemon target_cfg="$stage/config"
action_mode=$2 job_state=$3 scenario=$4 auto_start=manual
parent=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa version=0.0.47
trusted_file() { [[ -f "$1" && ! -L "$1" ]]; }
stat() { echo 0:700; }
same_plist() { cmp -s "$1" "$plist"; }
managed_pids() { if [[ "$job_state" == running && "$1" == znetd ]]; then echo 42; fi; }
helper_loaded() { [[ "$job_state" == running ]]; }
mock_daemon() {
  case "$1" in
    --version) echo "znetd 0.0.46" ;;
    --record-service-stop|--recover-network) echo "$1" >> events ;;
    *) exit 92 ;;
  esac
}
launchctl() {
  case "$1" in
    print)
      echo "path = $plist"
      echo "program = $helper"
      if [[ "$scenario" == other-job ]]; then echo "pid = 17"; else echo "pid = 42"; fi ;;
    enable|disable) echo "$1" >> events ;;
    *) exit 93 ;;
  esac
}
rpc() {
  [[ "$1" == upgrade-status && "$job_state" == running ]] || exit 94
  cat "$stage/report"
}
start_owned() { echo "start-$auto_start" >> events; job_state=running; }
stop_owned() { echo "stop-$2" >> events; job_state=stopped; }
''' + fragment + r'''
expected=0.0.46
if [[ "$scenario" == stale ]]; then expected=0.0.45; fi
maintenance_action "$expected" 0.0.47
echo continue >> events
'''
    for action, live, scenario, rc, events, response in (
        ("status", "running", "ok", 0, [], "0.0.46 1 0 0"),
        ("status", "stopped", "ok", 0, [], "0.0.46 0 0 0"),
        ("status", "stopped", "pending-start", 0, [], "0.0.46 0 0 1"),
        ("status", "running", "pending-start", 75, [], ""),
        ("status", "running", "moving-new", 75, [], ""),
        ("status", "running", "rolling", 75, [], ""),
        ("enable", "stopped", "ok", 0, ["enable"], ""),
        ("disable", "running", "ok", 0, ["disable"], ""),
        ("start", "stopped", "ok", 0, ["--recover-network", "start-manual"], ""),
        ("start", "stopped", "pending-start", 0, ["continue"], ""),
        ("stop", "running", "ok", 0, ["--record-service-stop", "stop-42", "--recover-network"], ""),
        ("restart", "running", "ok", 0, ["stop-42", "--recover-network", "start-manual"], ""),
        ("restart", "running", "other-job", 1, [], ""),
        ("apply", "running", "stale", 1, [], ""),
        ("apply", "running", "pending-start", 75, [], ""),
        ("apply", "stopped", "ok", 0, ["continue"], ""),
        ("recover", "stopped", "moving-new", 0, ["continue"], ""),
        ("recover", "stopped", "ok", 0, ["--recover-network"], ""),
        ("untrusted", "running", "ok", 1, [], ""),
    ):
        directory = root / f"{action}-{live}-{scenario}"
        directory.mkdir()
        (directory / "new").mkdir()
        for file in ("job", "original"):
            (directory / file).write_text(json.dumps(dict(
                ProgramArguments=["mock_daemon", "--service", "--config", "cfg", "--socket", "mock-control.sock"])))
        pending = scenario in ("pending-start", "moving-new")
        (directory / "candidate").write_text(json.dumps(dict(
            handoff_present=pending, rollback_id="active" if scenario == "rolling" else "", version="0.0.46")))
        (directory / "report").write_text(json.dumps(dict(
            pid=42, launch_mode="service", version="0.0.46", service_protocol=2, service_ready=True)))
        if pending:
            op = "a" * 32
            (directory / "config.handoff-v1.json").write_text(json.dumps(dict(id=op)))
            backup = directory / (".znet-restore." + op + ".fixture")
            backup.mkdir()
            (backup / "phase").write_text(scenario)
        (directory / "events").touch()
        result = run(code, directory, action, live, scenario)
        assert result.returncode == rc, (action, scenario, result)
        assert (directory / "events").read_text().splitlines() == events, result
        assert result.stdout.strip() == response, result
        if action == "apply" and rc == 0:
            assert (directory / "operation").read_text().strip() == "a" * 32
            marker = directory / "new/.maintenance-operation"
            assert marker.read_bytes() == b"a" * 32 and marker.stat().st_mode & 0o777 == 0o400


if __name__ == "__main__":
    if not __debug__ or sys.platform != "darwin" or os.geteuid() == 0:
        sys.exit("Run on macOS unprivileged with assertions enabled")
    with tempfile.TemporaryDirectory(dir="/tmp") as work:
        registration(Path(work))
        actions(Path(work))
    print("PASS  macOS on-demand registration rollback, maintenance verbs, stopped and interrupted handoff")

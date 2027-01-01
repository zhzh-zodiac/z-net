"""Run only embedded maintenance fragments with mocked launchd in a private tree."""
import json
import os
from pathlib import Path
import plistlib
import runpy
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
      echo "system/com.znet.maintainer = {"
      echo "  active count = 1"
      if [[ "$defect" != nested-only ]]; then echo "  path = $maintenance_plist"; fi
      if [[ "$defect" == duplicate ]]; then echo "  path = $maintenance_plist"; fi
      if [[ "$defect" == foreign ]]; then echo "  program = unrelated"
      else echo "  program = $maintenance_root/znet-maintainer"; fi
      echo "  sockets = {"
      echo "    Control = {"
      echo "      path = $maintenance_root/control.sock"
      echo "    }"
      echo "  }"
      echo "  nested = {"
      echo "    path = $maintenance_plist"
      echo "    program = $maintenance_root/znet-maintainer"
      echo "  }"
      echo "}"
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
        ("yes", "nested-only", []),
        ("yes", "duplicate", []),
        ("yes", "foreign", []),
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
        # A recovery without a live handoff uses the verified offline copy,
        # deliberately separate from the registered daemon mock.
        repair = directory / "new/znetd"
        repair.write_text('#!/bin/bash\n[[ "$1" == --recover-network ]] || exit 95\necho "$1" >> events\n')
        repair.chmod(0o700)
        for file in ("job", "original"):
            (directory / file).write_text(json.dumps(dict(
                ProgramArguments=["mock_daemon", "--service", "--config", "cfg", "--socket", "mock-control.sock"])))
        pending = scenario in ("pending-start", "moving-new")
        (directory / "candidate").write_text(json.dumps(dict(
            config="stable", handoff_present=pending, rollback_id="active" if scenario == "rolling" else "", version="0.0.46")))
        (directory / "report").write_text(json.dumps(dict(
            config="stable", pid=42, launch_mode="service", version="0.0.46", service_protocol=2, service_ready=True)))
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


def status_lifecycle(root):
    '''Keep the actual dispatcher, lock, parser, plist and cleanup in the loop.'''
    code = SOURCE[:SOURCE.index("# Only the explicit administrator install")]
    # No privileged shell, launchd API, processes, or host service paths. All
    # daemon and control invocations below must hit a fixture-local executable.
    code = code.replace("if [[ $EUID -ne 0 ]]; then", "if false; then")
    code = code.replace("/usr/local", "./local").replace("/Library", "./Library")
    code = code.replace("/var/run/znetd.sock", "./control.sock")
    code = code.replace("/bin/ps ", "mock_ps ").replace("/bin/launchctl", "launchctl")
    code = code.replace("launchctl ", "mock_launchctl ").replace("chown root:wheel", "mock_chown")
    code = code.replace('kill -TERM "$pid"', "exit 90")
    code = code[:code.index("migrate_profile() {")] + code[code.index('if [[ $fast == 1 ]]; then\n  "$helper"'):]
    assert all(word not in code for word in ("sudo ", "/Users/", "dscl ", "/bin/ps", "kill -", "/bin/launchctl"))
    # 'run' forbids even relative paths that resemble /Library/ or /usr/local/.
    code = code.replace("./Library", "./System")
    setup = r'''
shift
stat() { if [[ "$2" == %u ]]; then echo 0; else /usr/bin/stat "$@"; fi; }
mock_chown() { [[ "$1" == */.znet-restore.*/service.plist ]]; }
mock_ps() { if [[ -f running ]]; then echo "0 42 ./local/libexec/znet/znetd"; fi; }
mock_launchctl() {
  case "$1" in
    print)
      [[ "$2" == system/com.znet.daemon && -f running ]] || return 113
      echo "path = ./System/LaunchDaemons/com.znet.daemon.plist"
      echo "program = ./local/libexec/znet/znetd"
      echo "pid = 42" ;;
    print-disabled)
      [[ "$2" == system ]] || exit 91
      echo 'disabled services = {'
      echo '  "com.other.daemon" => disabled'
      if [[ -f preference ]]; then printf '  "com.znet.daemon" => %s\n' "$(cat preference)"; fi
      echo '}' ;;
    enable|disable)
      [[ "$2" == system/com.znet.daemon ]] || exit 92
      echo "${1}d" > preference ;;
    *) exit 93 ;;
  esac
}
'''
    directory = root / "lifecycle"
    program = directory / "local/libexec/znet"
    profile = directory / "System/Application Support/z-net"
    support = directory / "System/Application Support/z-net-maintenance"
    jobs = directory / "System/LaunchDaemons"
    for path in (program, profile, support / "private", jobs, directory / "System/Logs/z-net"):
        path.mkdir(parents=True)
    (profile / "znet.toml").touch()
    (jobs / "com.znet.maintainer.plist").write_bytes(plistlib.dumps(plist(support)))
    service = jobs / "com.znet.daemon.plist"
    template = code.split('cat > "$stage/service.plist" <<PLIST\n', 1)[1].split('\nPLIST', 1)[0]
    service.write_text(template.replace("$control_uid", "501"))
    (directory / "candidate").write_text(json.dumps(dict(
        version="0.0.47", config="stable", service_protocol=2, handoff_present=False, rollback_id="")))
    live = dict(version="0.0.47", config="stable", service_protocol=2,
                launch_mode="service", pid=42, service_ready=True, state="waiting")
    (directory / "report").write_text(json.dumps(live))
    (program / "znetd").write_text('''#!/bin/bash
[[ "$1" == --check-config && "$2" == './System/Application Support/z-net/znet.toml' ]] || exit 94
cat candidate
''')
    (program / "znet-cli").write_text('''#!/bin/bash
[[ "$1" == --socket && "$2" == ./control.sock && "$3" == upgrade-status ]] || exit 95
cat report
''')
    for name in ("easytier-core", "easytier-cli"):
        (program / name).write_text("#!/bin/bash\nexit 96\n")
    for file in directory.rglob("*"):
        file.chmod(0o755 if file.is_dir() or file.parent == program else 0o600)

    def action(verb, expected="", rc=0, uid="501"):
        result = run(setup + code, directory, "./local/libexec/znet/znetd", "", uid,
                     "preserve", verb, "maintenance", "", "", "")
        assert result.returncode == rc and result.stdout.strip() == expected, (
            verb, uid, result.returncode, result.stdout, result.stderr)
        assert not list(program.parent.glob(".znet-*")), list(program.parent.iterdir())

    action("status", "0.0.47 0 1 0")
    action("disable")
    action("status", "0.0.47 0 0 0")
    action("enable")
    action("status", "0.0.47 0 1 0")
    action("disable")
    action("status", "0.0.47 0 0 0")
    action("enable", rc=1, uid="502")
    action("status", "0.0.47 0 0 0")
    (directory / "preference").write_text("unknown")
    action("status", rc=1)
    (directory / "preference").write_text("true")
    (directory / "running").touch()
    action("status", "0.0.47 1 0 0")
    (directory / "report").write_text(json.dumps(dict(live, pid=888)))
    action("status", rc=75)
    (directory / "report").write_text(json.dumps(dict(live, service_ready=False)))
    action("status", rc=75)
    (directory / "report").write_text(json.dumps(dict(live, config="other")))
    action("status", rc=75)
    (directory / "running").unlink()
    action("status", "0.0.47 0 0 0")


def superseded_v1(work, daemon=None, profile=None):
    """Failed .43 -> .45, later verified .45, then administrator update."""
    import fcntl

    fragment = SOURCE[SOURCE.index("trusted_directory() {"):SOURCE.index("maintenance_root=")]
    fragment += SOURCE[SOURCE.index("check_idle_handoff() {"):SOURCE.index("# Before any policy")]
    fragment += SOURCE[SOURCE.index("same_plist() {"):SOURCE.index("start_owned() {")]
    fragment += SOURCE[SOURCE.index("verified_v045_replacement() {"):SOURCE.index("# 0.0.38 has no")]
    code = r'''
root=$1
stage=$root/fresh
target_cfg=$root/config
helper_dir=$root/active
helper=$helper_dir/znetd
plist=$root/current.plist
action_mode=install
repair_only=normal
stat() {
  case "$2" in
    %u) echo 0 ;;
    %u:%Lp) printf '0:'; /usr/bin/stat -f '%Lp' "$3" ;;
    *) /usr/bin/stat "$@" ;;
  esac
}
managed_pids() { echo 42; }
launchctl() {
  [[ "$1" == print && "$2" == system/com.znet.daemon ]] || exit 90
  printf 'pid = 42\npath = %s\nprogram = %s\n' "$plist" "$helper"
}
rpc() { [[ "$1" == upgrade-status ]] || exit 91; cat "$root/live"; }
''' + fragment.replace("/usr/local/libexec/", "$root/")
    op = "a" * 32
    cases = ("verified", "missing", "older", "wrong-config", "owner", "wrong-pid",
             "changed-cli", "changed-binary", "changed-plist", "linked", "archived",
             "active", "stopped", "rollback", "fresh", "v2", "other-target", "busy",
             "changed-snapshot", "reappeared")
    for case in (("verified",) if daemon else cases):
        root = work.resolve() / "superseded" / case
        failed = root / (".znet-restore." + op + ".fixture")
        later = root / (".znet-restore." + "b" * 32 + ".fixture")
        stage = root / "fresh"
        for directory in (failed / "failed", later, root / "active", stage / "new"):
            directory.mkdir(parents=True)
        for directory in (failed, failed / "failed", later, root / "active"):
            directory.chmod(0o700)
        config = root / "config"
        contents = profile or "auto_takeover=false"
        config.write_text(contents)
        digest = "p"
        if daemon:
            post = json.loads(subprocess.check_output([daemon, "--check-config", config], timeout=8))
            assert not post["handoff_present"] and not post["auto_takeover"]
            digest = post["config"]
        marker = root / "config.handoff-v1.json"
        archive = failed / "superseded.handoff-v1.json"
        original = json.dumps(dict(id=op, owner="old", version="0.0.43", config=digest,
                                   target="0.0.46" if case == "other-target" else "0.0.45",
                                   mode="service", requested=True, was_active=True,
                                   strict=False, created=1, was_online=True))
        marker.write_text(original)
        marker.chmod(0o600)
        (failed / "before").write_text(json.dumps(dict(
            config=digest, version="0.0.43", launch_mode="service",
            instance_id="other" if case == "owner" else "old")))
        replacement = dict(version="0.0.45", config=digest)
        (failed / "candidate").write_text(json.dumps(replacement))
        (later / "candidate").write_text(json.dumps(dict(
            replacement, config="other" if case == "wrong-config" else digest)))
        (failed / "phase").write_text("repair-required")
        (later / "phase").write_text("pending" if case == "missing" else "verified")
        for path in (marker, failed / "phase"):
            os.utime(path, (1000, 1000))
        if case == "older":
            os.utime(later / "phase", (900, 900))
        (later / "service.plist").write_text("plist")
        (root / "current.plist").write_text("different" if case == "changed-plist" else "plist")
        (later / "cli").write_text("changed" if case == "changed-cli" else "znet-cli")
        (failed / "cli").write_text("znet-cli")
        for name in ("znetd", "znet-cli", "easytier-core", "easytier-cli"):
            (root / "active" / name).write_text(name)
            (failed / "failed" / name).write_text(name)
        if case == "changed-binary":
            (root / "active/znetd").write_text("changed")
        if case == "linked":
            (later / "cli").unlink()
            (later / "cli").symlink_to(failed / "cli")
        if case == "archived":
            archive.write_text("preserve")
        if case == "v2":
            (root / "config.service-upgrade.json").write_text("{}")
        (root / "live").write_text(json.dumps(dict(
            replacement, instance_id="new", launch_mode="service", state="paused",
            pid=41 if case == "wrong-pid" else 42, requested=False,
            handoff={"id": op} if case == "active" else None)))
        check = stage / "new/znetd"
        if daemon:
            check.symlink_to(daemon)
            data = subprocess.check_output([daemon, "--check-config", config], timeout=8)
            assert json.loads(data)["handoff_expired"]
            (stage / "candidate").write_bytes(data)
        else:
            pre = dict(config=digest, stop_requested=case == "stopped", handoff_remaining_secs=0,
                       rollback_id=op if case == "rollback" else "", handoff_present=True,
                       handoff_expired=case != "fresh", auto_takeover=False)
            (stage / "candidate").write_text(json.dumps(pre))
            (root / "before").write_text(json.dumps(dict(pre, config="x") if case == "changed-snapshot" else pre))
            post = dict(pre, handoff_present=case == "reappeared", handoff_expired=False)
            (root / "after").write_text(json.dumps(post))
            check.write_text("""#!/bin/bash
[[ $# == 2 && "$1" == --check-config && "$2" -ef config ]] || exit 92
if [[ -e "$2.handoff-v1.json" ]]; then cat before; else cat after; fi
""")
            check.chmod(0o700)
        with (root / "config.lock").open("w") as lock:
            if case == "busy":
                fcntl.flock(lock, fcntl.LOCK_EX)
            result = run(code, root)
        expected = 1 if case in ("busy", "changed-snapshot", "reappeared") else 0
        assert result.returncode == expected, (case, result.stderr)
        assert config.read_text() == contents
        if case in ("verified", "reappeared"):
            assert not marker.exists() and archive.read_text() == original, (case, result.stderr)
            assert json.loads((stage / "candidate").read_text()) == post
            if case == "verified":
                assert run(code, root).returncode == 0 and archive.read_text() == original
        else:
            assert marker.read_text() == original, case
            assert (archive.read_text() == "preserve" if case == "archived" else not archive.exists()), case
    print("PASS  superseded v1 handoff with znetd preflight" if daemon else
          "PASS  superseded v1 handoff, evidence guards, concurrent changes and recheck")


if __name__ == "__main__":
    if not __debug__ or sys.platform != "darwin" or os.geteuid() == 0:
        sys.exit("Run on macOS unprivileged with assertions enabled")
    with tempfile.TemporaryDirectory(dir="/tmp") as work:
        registration(Path(work))
        actions(Path(work))
        status_lifecycle(Path(work))
        superseded_v1(Path(work))
        # The isolated maintenance job does not compile the daemon. Exercise
        # the actual interruption dispatcher against synthetic, offline files.
        # Full release CI already exercises it with historical binaries.
        if not os.getenv("ZNET_V1_DIR"):
            tests = runpy.run_path(str(Path(__file__).with_name("test-desktop-handoff.py")))
            resume = Path(work) / "rollback"
            resume.mkdir()
            tests["verify_interrupted_installer"](SOURCE.encode(), resume)
    print("PASS  macOS on-demand registration rollback, maintenance verbs, stopped and interrupted handoff")

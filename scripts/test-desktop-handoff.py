#!/usr/bin/env python3
"""Run unprivileged with [current-bin-dir] [previous-v0.0.38-bin-dir] [--interfaces].

Build znet-daemon and znet-cli in each checkout. Only temporary profiles,
local sockets and --dry-run processes are used. No real takeover or overlay.
"""
import hashlib
import json
import os
import runpy
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARGS = [arg for arg in sys.argv[1:] if arg != "--interfaces"]
BIN = Path(ARGS[0]).resolve() if ARGS else ROOT / "target/debug"
DAEMON = BIN / "znetd"
CLI = BIN / "znet-cli"
PROFILE = """
[network]
enabled = false
instance_name = "offline-test"
network_name = "isolated"
virtual_ipv4 = "10.144.0.2/24"

[daemon]
auto_takeover = false

[[outbounds]]
type = "direct"
name = "direct"
"""
RULE = """
[[scenes]]
id = "work"
name = "Work"
enabled = true
outbound = "direct"
rules = ["DOMAIN,example.test", "PROCESS-NAME,private-browser"]
"""


class Node:
    def __init__(self, folder, content):
        folder.mkdir(mode=0o700)
        self.profile = folder / "znet.toml"
        self.profile.write_text(content, encoding="utf8")
        self.address = str(folder / "test.sock")

    def rpc(self, cmd, reject=False, **values):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(self.address)
            client.sendall(json.dumps(dict(cmd=cmd, **values)).encode() + b"\n")
            with client.makefile("rb") as reader:
                result = json.loads(reader.readline())
        assert result["ok"] != reject, (cmd, result)
        return result.get("data")

    def cli(self, *args):
        result = subprocess.run([CLI, "--socket", self.address, *args],
                                check=True, timeout=10, stdout=subprocess.PIPE)
        return json.loads(result.stdout)

    @contextmanager
    def run(self, previous=None, *, crash=False):
        with (self.profile.parent / "output.log").open("a+") as log:
            proc = subprocess.Popen(
                [previous or DAEMON, "--dry-run", "--config", self.profile, "--socket", self.address],
                cwd=self.profile.parent, stdin=subprocess.PIPE, stdout=log,
                stderr=subprocess.STDOUT, env=dict(os.environ, ZNET_DESKTOP_OWNER_STDIN="1"))
            try:
                for _ in range(150):
                    if proc.poll() is not None:
                        log.seek(0)
                        raise AssertionError(log.read())
                    try:
                        if previous and self.rpc("status"):
                            break
                        if not previous and self.rpc("upgrade-status")["state"] == "dry-run":
                            break
                    except (FileNotFoundError, ConnectionRefusedError):
                        pass
                    time.sleep(0.04)
                else:
                    log.seek(0)
                    raise AssertionError(log.read())
                yield proc.pid
                if crash:
                    assert proc.poll() is None
                    proc.kill()
                    assert proc.wait(timeout=8) == -signal.SIGKILL
            finally:
                try:
                    already_exited = proc.poll() is not None
                    if previous and not already_exited:
                        # v0.0.38 dry-run waits for a process signal, even after
                        # it acknowledges the control shutdown command.
                        proc.terminate()
                    # New daemons must also notice the UI pipe disappearing.
                    proc.stdin.close()
                    if not already_exited:
                        assert proc.wait(timeout=8) == 0
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()


def exercise(directory):
    sender = Node(directory / "a", PROFILE + RULE)
    # Independent check-config and daemon processes randomize map order.
    profile = PROFILE + """
[[subscriptions]]
id = "office"
enabled = false
[subscriptions.region_selections]
hk = "sub:office/hk"
tw = "sub:office/tw"
sg = "sub:office/sg"
jp = "sub:office/jp"
us = "sub:office/us"
uk = "sub:office/uk"
"""
    receiver = Node(directory / "b", profile)
    check = json.loads(subprocess.check_output(
        [DAEMON, "--check-config", receiver.profile], timeout=8))
    assert check["handoff"] == 1 and not check["auto_takeover"]
    assert check["service_protocol"] == 2 and not check["handoff_present"]
    assert list(receiver.profile.parent.iterdir()) == [receiver.profile]
    assert receiver.profile.read_text() == profile
    with sender.run(), receiver.run() as pid:
        status = receiver.cli("upgrade-status")
        assert status["pid"] == pid and check["config"] == status["config"]
        packet = sender.rpc("sync-export", selection=["scene:work"])
        assert "private-browser" not in json.dumps(packet)
        preview = receiver.rpc("sync-preview", bundle=packet)
        assert preview["applied"] == ["scene:work"]
        assert receiver.profile.read_text() == profile
        sync = preview["id"]
        committed = receiver.rpc("sync-apply", id=sync)
        assert committed["state"] == "committed"
        assert receiver.rpc("sync-apply", id=sync) == committed
        assert "example.test" in receiver.profile.read_text()
        operation = secrets.token_hex(16)
        version = status["version"]
        before = receiver.cli("upgrade-prepare", operation, "dry-run", version)
        receiver.rpc("upgrade-finish", id=operation, reject=True)
        receiver.rpc("sync-undo", id=sync, reject=True)
        assert before["instance_id"] == status["instance_id"]
    with receiver.run() as new_pid:
        after = receiver.cli("upgrade-status")
        assert after["instance_id"] != before["instance_id"] and after["pid"] == new_pid
        assert after["handoff"] == operation and after["config"] == before["config"]
        assert receiver.cli("upgrade-finish", operation)["state"] == "verified"
        assert receiver.cli("upgrade-status")["handoff"] is None
        assert receiver.rpc("sync-result", id=sync) == committed
        assert receiver.rpc("sync-catalog")["undo_id"] == sync
        undo = receiver.rpc("sync-undo", id=sync)
        assert receiver.rpc("sync-apply", id=undo["id"])["undo"]
        assert "example.test" not in receiver.profile.read_text()
        assert receiver.cli("upgrade-status")["config"] == check["config"]
        receiver.cli("upgrade-prepare", operation, "dry-run", version)
        assert receiver.cli("upgrade-cancel", operation)["state"] == "cancelled"
    with receiver.run():
        assert receiver.rpc("sync-catalog")["undo_id"] is None
        assert receiver.cli("upgrade-status")["handoff"] is None


def interrupted(directory):
    source = Node(directory / "source", PROFILE + RULE)
    target = Node(directory / "interrupted", PROFILE)
    with source.run():
        packet = source.rpc("sync-export", selection=["scene:work"])
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client, target.run(crash=True):
        # Do not read the receipt. Crash this owned dry-run process as soon as
        # we observe the commit point, regardless of the journal's final phase.
        sync = target.rpc("sync-preview", bundle=packet)["id"]
        client.settimeout(5)
        client.connect(target.address)
        client.sendall(json.dumps({"cmd": "sync-apply", "id": sync}).encode() + b"\n")
        deadline = time.monotonic() + 8
        while "example.test" not in target.profile.read_text():
            assert time.monotonic() < deadline, "synchronization did not commit"
            time.sleep(0.002)
    committed = target.profile.read_bytes()
    with target.run(crash=True):
        receipt = target.rpc("sync-result", id=sync)
        assert receipt["state"] == "committed" and receipt["id"] == sync
        assert target.rpc("sync-apply", id=sync) == receipt
        assert target.profile.read_bytes() == committed
        op = secrets.token_hex(16)
        version = target.cli("upgrade-status")["version"]
        before = target.cli("upgrade-prepare", op, "dry-run", version)
    with target.run():
        after = target.cli("upgrade-status")
        assert after["instance_id"] != before["instance_id"] and after["handoff"] == op
        assert target.cli("upgrade-finish", op)["state"] == "verified"
        assert target.rpc("sync-catalog")["undo_id"] == sync
        undo = target.rpc("sync-undo", id=sync)
        assert target.rpc("sync-apply", id=undo["id"])["undo"]
        assert "example.test" not in target.profile.read_text()
        assert target.rpc("sync-catalog")["undo_id"] is None
    print("PASS  lost sync response, SIGKILL after disk commit and after upgrade prepare, restart and undo")


def verify_legacy_tcp(directory, previous):
    # Exercise the Windows wire protocol on loopback using a disposable token.
    # Use a separate profile with saved takeover enabled, but never attach a TUN.
    path = directory / "legacy-tcp.toml"
    path.write_text(PROFILE.replace("auto_takeover = false", "auto_takeover = true"))
    before = path.read_bytes()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        endpoint = f"tcp://127.0.0.1:{sock.getsockname()[1]}"
    env = dict(os.environ, ZNET_CONTROL_TOKEN=secrets.token_hex(32))
    daemon = previous / "znetd"
    proc = subprocess.Popen([daemon, "--dry-run", "--config", path, "--socket", endpoint],
                            cwd=directory, env=env, stdout=subprocess.DEVNULL)
    try:
        command = [CLI, "--socket", endpoint]
        for _ in range(100):
            assert proc.poll() is None
            reply = subprocess.run(command + ["status", "--json"], capture_output=True, env=env, timeout=5)
            if reply.returncode == 0:
                break
            time.sleep(0.05)
        assert reply.returncode == 0, reply.stderr
        data = json.loads(reply.stdout)["data"]
        assert data["version"] == "0.0.38" and not {"pid", "launch_mode", "instance_id"} & data.keys()
        meta = daemon.stat()
        assert data["daemon_fingerprint"] == f"{meta.st_size}:{int(meta.st_mtime)}"
        assert data["restore_retry_pending"] is False
        pause = subprocess.check_output(command + ["pause-takeover"], env=env, timeout=5)
        assert json.loads(pause)["enabled"] is False
    finally:
        proc.terminate()
        proc.wait(timeout=8)
    assert path.read_bytes() == before
    print("PASS  authenticated TCP to 0.0.38, fingerprint and runtime pause with saved takeover on")


def migrate(directory, previous):
    node = Node(directory / "old", PROFILE + 'bind_interface = "en7"\n' + RULE)
    old_bytes = node.profile.read_bytes()
    with node.run(previous / "znetd"):
        old = node.rpc("status")
        assert "upgrade-handoff" not in old.get("capabilities", [])
        assert node.cli("pause-takeover")["enabled"] is False
        assert node.profile.read_bytes() == old_bytes
        snapshot = node.rpc("export-snapshot")
        assert snapshot["version"] == 1

    with node.run():
        assert not node.cli("upgrade-status")["strict"]
        assert node.rpc("status")["auto_takeover"] is False
        assert node.profile.read_bytes() == old_bytes

    destination = Node(directory / "import-legacy", PROFILE)
    with destination.run():
        report = destination.rpc("sync-preview", bundle=snapshot)
        assert report["legacy"] and report["warnings"]
        assert "example.test" not in destination.profile.read_text()
        assert "scene:work" in report["applied"]
        destination.rpc("sync-apply", id=report["id"])
        result = destination.profile.read_text()
        assert "example.test" in result and "private-browser" not in result

    strict = Node(directory / "strict", PROFILE + """
[[outbounds]]
type = "direct-interface"
name = "office"
interface_id = "mac:en7:offline"
""")
    before = strict.profile.read_bytes()
    with strict.run():
        assert strict.cli("upgrade-status")["strict"]
    denied = subprocess.run(
        [previous / "znet-cli", "validate", "--config", strict.profile],
        timeout=8, capture_output=True)
    assert denied.returncode != 0 and b"direct-interface" in denied.stderr + denied.stdout
    assert strict.profile.read_bytes() == before
    print("PASS  legacy startup, v1 preview and import, strict downgrade refused")


def check_interfaces(directory):
    probe = Node(directory / "probe", PROFILE)
    with probe.run():
        rows = probe.rpc("list-interfaces")
        assert rows, "Needs a physical IPv4 interface on a Mac"
        assert len(set(r["id"] for r in rows)) == len(rows)
        assert all(r["id"].startswith("mac:en") and r["index"] > 0 for r in rows)

    # .test is deliberately excluded from Fake-IP by the built-in DNS policy.
    rule = RULE.replace("example.test", "office.example.org").replace(
        'outbound = "direct"', 'outbound = "office"')
    for index, identity in enumerate([rows[0]["id"], "mac:en8888:unavailable"]):
        profile = PROFILE + f"""
[[outbounds]]
type = "direct-interface"
name = "office"
interface_id = "{identity}"
""" + rule
        node = Node(directory / f"nic{index}", profile)
        with node.run():
            for _ in range(80):
                line = next(o for o in node.rpc("outbound-list") if o["name"] == "office")
                if index or "interface" in line:
                    break
                time.sleep(0.1)
            assert line["type"] == "direct-interface"
            if index:
                assert "interface" not in line and line.get("binding_error")
            else:
                assert line["interface"]["id"] == identity
                assert line["interface"]["dns"] == rows[0]["dns"]
            data = node.rpc("sync-export", selection=["scene:work"])
            assert data["lines"][0]["strict"] and identity not in json.dumps(data)
            assert node.cli("upgrade-status")["strict"]
        assert node.profile.read_text() == profile
    print("PASS  physical interface identification, DNS, missing binding and v2 privacy")


def verify_uninstall_pending(work):
    # Run only the lock/record and post-stop fragments against temporary files.
    src = (ROOT / "scripts/uninstall-macos-helper.sh").read_text()
    header = src[src.index("lock="):src.index("# Only the root")]
    header = header.replace("/usr/local/libexec/", '"$root"/').replace("/usr/bin/shlock", "mock_lock")
    header = header.replace("'/Library/Application Support/z-net/znet.toml'", '"$root/config"')
    finish = src[src.index('if [[ "$operation" == pending'):src.index('m=/Library/LaunchDaemons/')]
    finish += src[src.index('rm -f "$plist"'):src.index("echo 'z-net helper removed")]
    assert "/Library/" not in header + finish and "launchctl" not in header + finish
    fixture = r'''
root=$1
tool=mock_tool
plist="$root/registered"
mock_lock() { [[ "$2" == "$$" && "$4" == "$root/.znet-install.lock" && "$MODE" != busy ]]; }
mock_tool() {
  [[ "$2" == "$root/config" ]] || exit 99
  echo "$1" >> "$root/events"
  case "$1" in
    --record-service-stop) [[ "$MODE" != invalid ]] || return 2; echo pending ;;
    --retire-service) [[ "$MODE" != failed ]] || return 3 ;;
    *) exit 98 ;;
  esac
}
''' + header + 'echo stopped >> "$root/events"\n' + finish
    for mode, expected in [
        ("busy", []), ("invalid", ["--record-service-stop"]),
        ("failed", ["--record-service-stop", "stopped", "--retire-service"]),
        ("ok", ["--record-service-stop", "stopped", "--retire-service"]),
    ]:
        root = work / ("remove-" + mode)
        root.mkdir()
        for name in ("config", "config.handoff-v1.json", "registered", "events"):
            (root / name).touch()
        result = subprocess.run(["/bin/bash", "-eu", "-c", fixture, "remove", root],
                                env=dict(os.environ, MODE=mode), capture_output=True, timeout=4)
        assert (result.returncode == 0) == (mode == "ok"), result
        assert (root / "events").read_text().splitlines() == expected, result
        assert (root / "registered").exists() == (mode != "ok") and (root / "config").exists()


def verify_installer_owner(installer, stage):
    # Only load stop_owned and its read-only guard. Intercept bootout and exit
    # immediately, before any signal or system operation could be attempted.
    script = installer.decode()
    stop = script[script.index("stop_owned() {"):script.index("start_owned() {")]
    saved = stage / "saved.plist"
    saved.write_text("original")
    current = stage / "current.plist"
    harness = stop + r'''
plist=$1
helper_loaded() { [[ $JOB == 1 ]]; }
managed_pids() { if [[ $1 == znetd ]]; then echo "$LIVE_PID"; fi; }
launchctl() { echo "STOP"; exit 0; }
kill() { exit 42; }
sleep() { exit 43; }
if [[ $3 == rollback ]]; then stop_owned "$2"; else stop_owned "$2" "$3"; fi
echo "IDLE"
'''
    for content, job, pid, expected_pid, outcome in [
        ("original", 1, "42", "42", "STOP"),
        ("original", 1, "43", "42", None),
        ("other", 1, "42", "42", None),
        ("original", 0, "", "", "IDLE"),
        ("original", 1, "42", "", None),
        ("other", 1, "42", "rollback", None),
        ("original", 1, "42", "rollback", "STOP"),
    ]:
        current.write_text(content)
        result = subprocess.run(
            ["/bin/bash", "-eu", "-c", harness, "owner-test", current, saved, expected_pid],
            env=dict(os.environ, JOB=str(job), LIVE_PID=pid),
            text=True, capture_output=True, timeout=4,
        )
        assert result.returncode == int(outcome is None), (
            content, job, pid, expected_pid, result.returncode, result.stdout, result.stderr
        )
        assert result.stdout.strip() == (outcome or "")
    print("PASS  macOS service ownership checked before stop and rollback")


def verify_legacy_upgrade(installer, stage):
    # Exercise the actual 0.0.38 branch without access to launchd or root.
    script = installer.decode()
    field = next(line for line in script.splitlines() if line.startswith("field() {"))
    legacy = script[script.index("legacy_status() {"):script.index("prepare_modern() {")]
    previous = script[script.index("check_previous() {"):script.index("verify_service() {")]
    same = script[script.index("same_plist() {"):script.index("start_owned() {")]
    rollback = script[script.index("recover_service() {"):script.index("# Resume only a previously staged")]
    harness = field + "\n" + same + legacy + previous + rollback + r'''
stage=$1
legacy=1
legacy_paused=0
helper="$stage/znetd"
target_cfg="$stage/znet.toml"
plist="$stage/service.plist"
original_plist="$stage/previous.plist"
managed_pids() { echo 42; }
launchctl() { [[ $1 == print ]] || exit 21; echo "pid = $JOB"; }
rpc() {
  case "$*" in
    "status --json")
      if [[ -f "$stage/paused" && ! -f "$stage/resumed" ]]; then echo "$AFTER"; else echo "$BEFORE"; fi ;;
    pause-takeover) touch "$stage/paused" ;;
    *) exit 22 ;;
  esac
}
sleep() { exit 23; }
start_owned() { echo "restart"; touch "$stage/resumed"; }
stop_owned() { echo "stop"; }
write_phase() { echo "$1"; }
stopped=0
if [[ "$CASE" == fail-* ]]; then trap recover_service ERR; fi
prepare_legacy
if [[ "$CASE" == fail-* ]]; then
  if [[ "$CASE" == fail-user-edit ]]; then echo edited > "$target_cfg"; fi
  if [[ "$CASE" == fail-new-pid ]]; then JOB=43; fi
  if [[ "$CASE" == fail-signal ]]; then kill -TERM "$$"; fi
  false
fi
[[ $old_pid == 42 ]] || exit 24
check_previous "$helper"
restart_previous
'''
    helper = stage / "znetd"
    helper.write_text("legacy")
    recovery = stage / "new/znetd"
    recovery.parent.mkdir()
    recovery.write_text('#!/bin/bash\n[[ $1 == --recover-network ]] || exit 1\necho recover\n')
    recovery.chmod(0o700)
    fingerprint = f"{helper.stat().st_size}:{int(helper.stat().st_mtime)}"
    config = stage / "znet.toml"
    config.write_text("original")
    plist = dict(Label="com.znet.daemon", ProgramArguments=[
        str(helper), "--service", "--config", str(config), "--socket", "/var/run/znetd.sock"])
    good = dict(phase="paused", takeover=False, version="0.0.38",
                daemon_fingerprint=fingerprint, restore_retry_pending=False)
    running = dict(good, phase="running", takeover=True)
    for case, before, after, enabled, success in [
        ("paused", good, good, False, True),
        ("running", running, good, True, True),
        ("unknown", dict(good, version="0.0.37"), good, False, False),
        ("wrong-pid", good, good, False, False),
        ("other-plist", good, good, False, False),
        ("extra-arguments", good, good, False, False),
        ("wrong-binary", dict(good, daemon_fingerprint="other"), good, False, False),
        ("paused-temporarily", good, good, True, False),
        ("restore-error", running, dict(good, restore_error="pending"), True, False),
        ("retry", running, dict(good, restore_retry_pending=True), True, False),
        ("timeout", running, running, True, False),
        ("changed-profile", good, good, False, False),
        ("fail-marker", running, good, True, False),
        ("fail-signal", running, good, True, False),
        ("fail-user-edit", running, good, True, False),
        ("fail-new-pid", running, good, True, False),
    ]:
        config.write_text("original")
        (stage / "paused").unlink(missing_ok=True)
        (stage / "resumed").unlink(missing_ok=True)
        (stage / "candidate").write_text(json.dumps(dict(auto_takeover=enabled)))
        (stage / "legacy.toml").write_text("different" if case == "changed-profile" else "original")
        for name in ["previous.plist", "service.plist"]:
            job = dict(plist)
            if case == "other-plist":
                job["Label"] = "other"
            if case == "extra-arguments":
                job["ProgramArguments"] = plist["ProgramArguments"] + ["--dry-run"]
            (stage / name).write_text(json.dumps(job))
        result = subprocess.run(
            ["/bin/bash", "-eu", "-c", harness, "legacy-test", stage],
            env=dict(os.environ, CASE=case, JOB="43" if case == "wrong-pid" else "42",
                     BEFORE=json.dumps(dict(data=before)), AFTER=json.dumps(dict(data=after))),
            text=True, capture_output=True, timeout=8)
        assert (result.returncode == 0) == success, (case, result)
        if case in ("fail-marker", "fail-signal"):
            assert result.stdout.splitlines() == [
                "repair-required", "stop", "recover", "restart", "rolled-back"], (case, result)
        else:
            assert ("restart" in result.stdout) == success, (case, result)
            assert "stop" not in result.stdout, (case, result)
    print("PASS  macOS 0.0.38 paused/running, rollback, wrong owner, changed profile and failed restore")


def verify_migration_pause(installer, work):
    src = installer.decode()
    field = next(line for line in src.splitlines() if line.startswith("field() {"))
    prepare = src[src.index("prepare_modern() {"):src.index("# The old executable")]
    fixture = field + "\n" + prepare + r'''
stage=$1
old_version=0.0.45 version=2 target_cfg=profile op=$OP
helper=check_config
check_config() { :; }
managed_pids() { field pid <<< "$BEFORE"; }
sleep() { exit 21; }
rpc() {
  case "$1" in
    upgrade-status)
      if [[ -f "$stage/events" ]]; then echo "$AFTER"; else echo "$BEFORE"; fi ;;
    disable-takeover) echo disable >> "$stage/events" ;;
    upgrade-prepare) echo prepare >> "$stage/events"; echo "$ACCEPTED" ;;
    *) exit 22 ;;
  esac
}
prepare_modern
'''
    states = ["running", "waiting", "v2-waiting", "paused", "not-saved", "resumed"]
    if os.environ.get("ZNET_V1_DIR"):
        states.append("released")
    for state in states:
        root = work / ("migration-" + state)
        root.mkdir()
        (root / "candidate").write_text('{"config":"p"}')
        before = dict(state=state, pid=42, version="0.0.45", launch_mode="service",
                      requested=state != "paused", config="p", auto_takeover=True)
        after = dict(before, state="paused", handoff="abc", requested=False,
                     auto_takeover=state == "not-saved")
        accepted = dict(after, requested=state == "resumed")
        if state == "v2-waiting":
            before.update(state="waiting", service_protocol=2)
            accepted = dict(before)
            after.update(auto_takeover=True, service_protocol=2)
        if state == "released":
            source = Path(os.environ["ZNET_V1_DIR"]) / "normal"
            before, accepted, after = (json.loads((source / name).read_bytes())
                                       for name in ("before", "accepted", "paused"))
            (root / "candidate").write_text(json.dumps(dict(config=before["config"])))
        result = subprocess.run(["/bin/bash", "-eu", "-c", fixture, "migrate", root],
                                env=dict(os.environ, BEFORE=json.dumps(before), AFTER=json.dumps(after),
                                         ACCEPTED=json.dumps(accepted), OP=after["handoff"]),
                                capture_output=True, text=True, timeout=5)
        expected = [] if state == "v2-waiting" else ["disable"]
        if state != "not-saved":
            expected.append("prepare")
        assert (root / "events").read_text().splitlines() == expected, (state, result)
        assert bool(result.returncode) == (state in ("not-saved", "resumed")), (state, result)
    # Simulate a hard kill between temporary enable and the EXIT trap.
    policy = src[src.index('manual_marker='):src.index('if [[ "$auto_start" == preserve')]
    policy = policy.replace('/bin/launchctl disable system/com.znet.daemon', 'echo disable')
    assert "launchctl" not in policy
    mark = work / ".restore-manual-start"
    mark.touch()
    for expected in ("disable", ""):
        result = subprocess.run(["/bin/bash", "-eu", "-c",
                                 'target_dir=$1\nstat() { echo 0; }\n' + policy, "policy", work],
                                check=True, capture_output=True, text=True, timeout=5)
        assert result.stdout.strip() == expected and not mark.exists()
    print("PASS  macOS durable v1 pause and interrupted manual-start cleanup")


def verify_interrupted_installer(installer, work):
    # Run the actual re-entry dispatch in a new shell with a private fake
    # installation. No launchctl, system service directories or live sockets.
    src = installer.decode()
    field = next(line for line in src.splitlines() if line.startswith("field() {"))
    phase = next(line for line in src.splitlines() if line.startswith("write_phase() {"))
    same = src[src.index("same_plist() {"):src.index("start_owned() {")]
    recovery = src[src.index("recover_service() {"):src.index('check_idle_handoff "$stage/candidate"')]
    recovery = recovery.replace('/usr/local/libexec/.znet-restore.', '$root/.znet-restore.')
    assert '/usr/local/' not in recovery and 'launchctl' not in recovery
    verify = src[src.index("verify_previous() {"):src.index("recover_service() {")]
    harness = field + "\n" + phase + "\n" + same + verify + recovery.split('repair_bin="$stage/new/znetd"')[0] + r'''
root=$1
stage="$root/fresh"
helper_dir="$root/active"
helper="$helper_dir/znetd"
target_cfg="$root/config"
plist="$root/service.plist"
loaded=0 legacy=0 protocol=2 prepared=0 stopped=0 verified_network=0
action_mode=$3 version=$2
legacy_status() {
  [[ "$1" == 55 ]] || exit 95
  echo paused/false
}
stat() { echo 0:700; }
managed_pids() { if [[ -f "$root/job" ]]; then cat "$root/job"; fi; }
helper_loaded() { [[ -f "$root/job" ]]; }
stop_owned() {
  same_plist "$1" && [[ "$2" == "$(managed_pids znetd)" ]] || exit 96
  rm "$root/job"
  echo stop >> "$root/events"
}
rpc() { [[ "$1" == upgrade-status ]] || exit 97; cat "$root/live"; }
check_previous() {
  if [[ "$legacy" == 1 ]]; then cmp -s "$stage/legacy.toml" "$target_cfg"
  elif [[ -x "$1" ]]; then "$1" --check-config "$target_cfg" >/dev/null
  else [[ $(cat "$1") == old ]]; fi
}
restart_previous() {
  if helper_loaded; then exit 98; fi
  if [[ "$CUT" == restart ]]; then exit 93; fi
  echo restart >> "$root/events"
  echo 55 > "$root/job"
  echo '{"launch_mode":"service","version":"1","pid":55,"state":"paused","config":"p","handoff":null}' > "$root/live"
}
start_owned() { return 9; }
mv() {
  command mv "$@" || exit 1
  if [[ "$CUT" == move && "$1" == "$helper_dir" ]]; then exit 91; fi
}
''' + recovery[recovery.index('repair_bin="$stage/new/znetd"'):]
    op = "a" * 32
    historical = ("historical", "failed-moved", "failed-restored", "failed-ambiguous",
                  "failed-cli", "v1-restart", "v1-end", "v1-wrong-profile")
    released = (*historical, "expired", "foreign-owner") if os.environ.get("ZNET_V1_DIR") else ()
    dual = ("dual-reset", "dual", "dual-expired", "dual-foreign", "dual-silent")
    for case in (*released, *dual, "user-stop-starting", "user-stop-repair", "user-stop-reloaded", "legacy-end", "legacy-edited", "moving-old", "moving-new", "starting", "pending-start", "other-version",
                 "first-pre", "first-post", "cut-move", "cut-pending-move", "cut-end", "changed", "unknown"):
        root = work / case
        fresh = root / "fresh/new"
        fresh.mkdir(parents=True)
        stage = root / (".znet-restore." + op + ".fixture")
        stage.mkdir(mode=0o700)
        active = root / "active"
        meta = dict(config="p", service_protocol=2, handoff_expired=case in ("expired", "foreign-owner"), handoff_present=True, rollback_id="")
        (root / "config.handoff-v1.json").write_text(json.dumps(
            dict(id=op, mode="service", target="2", config="p")))
        (stage / "candidate").write_text(json.dumps(meta))
        (stage / "service.plist").write_text("new")
        (stage / "phase").write_text(dict.fromkeys(
            ["first-pre", "first-post"], "moving-new").get(case,
                case if case in ("moving-old", "moving-new", "pending-start") else "starting"))
        first = case.startswith("first")
        if not first:
            (stage / "previous.plist").write_text("old")
            (stage / "old-version").write_text("1")
            if case == "cut-pending-move":
                (stage / "phase").write_text("pending-start")
                (stage / "operation").write_text("b" * 32)
            elif case != "pending-start":
                (stage / "was-running").touch()
            old = active if case in (*dual, "moving-old", "expired", "foreign-owner") else stage / "previous"
            old.mkdir()
            (old / "znetd").write_text("old")
            (stage / "original.sha").write_text(hashlib.sha256(b"old").hexdigest() + "  znetd\n")
        if case in (*dual, "moving-old", "moving-new", "first-pre", "expired", "foreign-owner"):
            (stage / "new").mkdir()
            if not first:
                (root / "service.plist").write_text("old")
        else:
            active.mkdir()
            (root / "service.plist").write_text("other" if case == "changed" else "new")
        script = r'''#!/bin/bash
case "$1" in
  --service-receipt) if [[ "$CUT" == unknown ]]; then exit 2; fi; exit 1 ;;
  --verify-service|--recover-network) exit 0 ;;
  --rollback-service)
    [[ ! -e "$(dirname "$2")/job" && -e "$2.handoff-v1.json" || "$CUT" == retry ]] || exit 96
    if [[ -e "$2.no-replay" ]]; then exit 97; fi
    rm -f "$2.handoff-v1.json"; touch "$2.rolling" ;;
  --end-rollback) if [[ "$CUT" == end ]]; then exit 92; fi; rm -f "$2.rolling" ;;
  *) exit 95 ;;
esac
'''
        for name in ["znetd", "znet-cli", "easytier-core", "easytier-cli"]:
            (fresh / name).write_text(script)
            (fresh / name).chmod(0o700)
            if active.is_dir() and case not in (*dual, "moving-old", "expired", "foreign-owner"):
                (active / name).write_text(script)
        (stage / "candidate.sha").write_text(hashlib.sha256(script.encode()).hexdigest() + "  znetd\n")
        if case in released:
            dist = Path(os.environ["ZNET_V1_DIR"])
            source = dist / ("historical" if case in historical else "expired")
            shutil.copy2(source / "config.toml", root / "config")
            shutil.copy2(source / "config.toml.handoff-v1.json", root / "config.handoff-v1.json")
            shutil.copy2(source / "before", stage / "before")
            meta["config"] = json.loads((source / "before").read_bytes())["config"]
            if case in historical:
                # The released installer only saved candidate, before, cli, phase and plists.
                for name in ("old-version", "original.sha", "candidate.sha", "was-running"):
                    (stage / name).unlink()
                shutil.copy2(source / "candidate", stage / "candidate")
                shutil.copy2(dist / "0.0.43/znetd", old / "znetd")
                shutil.copy2(dist / "0.0.45/znetd", active / "znetd")
                shutil.copy2(active / "znet-cli", stage / "cli")
                if case.startswith("failed-"):
                    (root / "service.plist").rename(stage / "failed.plist")
                    active.rename(stage / "failed")
                    if case == "failed-restored":
                        old.rename(active)
                    if case == "failed-ambiguous":
                        (stage / "new").mkdir()
                    if case == "failed-cli":
                        (stage / "failed/znet-cli").write_text("other")
            else:
                shutil.copy2(dist / "0.0.45/znetd", old / "znetd")
                with (old / "znetd").open("rb") as binary:
                    digest = hashlib.sha256()
                    for block in iter(lambda: binary.read(1024 * 1024), b""):
                        digest.update(block)
                (stage / "original.sha").write_text(digest.hexdigest() + "  znetd\n")
                (stage / "old-version").write_text("0.0.45")
                (stage / "candidate").write_text(json.dumps(meta))
                shutil.copy2(source / "live", root / "live")
                live = json.loads((source / "live").read_bytes())
                if case == "foreign-owner":
                    (root / "live").write_text(json.dumps(dict(live, handoff="foreign")))
                (root / "job").write_text(str(live["pid"]))
                (stage / "phase").write_text("stopping")
        if case in dual:
            (root / "config.rolling").touch()
            meta["handoff_expired"] = case == "dual-expired"
            (root / "config.handoff-v1.json").write_text(json.dumps(
                dict(id=op, mode="service", version="1", target="2", config="p")))
            (root / "job").write_text("42")
            (root / "live").write_text(json.dumps(dict(
                launch_mode="service", version="1", service_protocol=2, pid=42,
                instance_id="restarted", state="paused", config="p",
                handoff={"dual-expired": None, "dual-foreign": "other"}.get(case, op))))
        if case == "dual-silent":
            (root / "live").unlink()
        if case == "dual-reset":
            meta.update(config="reset", rollback_config="p")
            live = json.loads((root / "live").read_text())
            (root / "live").write_text(json.dumps(dict(live, config="reset")))
        if case.startswith("legacy-"):
            (stage / "legacy.toml").write_text("original")
            (root / "config").write_text("original")
            (stage / "old-version").write_text("0.0.38")
            (stage / "candidate").write_text(json.dumps(dict(meta, auto_takeover=False)))
        if case.startswith("user-stop-"):
            meta["stop_requested"] = True
            if case == "user-stop-reloaded":
                (root / "job").write_text("42")
            if case == "user-stop-repair":
                (stage / "phase").write_text("repair-required")
        if case == "cut-pending-move":
            (old / ".maintenance-operation").write_text("c" * 32)
            (active / ".maintenance-operation").write_text("b" * 32)
        def invoke(cut, action="start", parent=""):
            meta["handoff_present"] = (root / "config.handoff-v1.json").exists()
            meta["rollback_id"] = op if (root / "config.rolling").exists() else ""
            (root / "fresh/candidate").write_text(json.dumps(meta))
            return subprocess.run(
                ["/bin/bash", "-Eeu", "-c", harness, "resume", root,
                 "3" if case == "other-version" else "2", action],
                env=dict(os.environ, CUT=cut, parent=parent), text=True, capture_output=True, timeout=45)
        cut = "end" if case == "v1-wrong-profile" or case.startswith("legacy-") else case.split("-")[-1]
        result = invoke(cut, "install" if case.startswith("user-stop-") else "start")
        if case == "user-stop-reloaded":
            assert result.returncode and "重新拉起" in result.stderr, result
            assert (root / "config.handoff-v1.json").exists() and not (root / "events").exists()
            continue
        if case == "user-stop-starting":
            assert result.returncode == 0 and "启动后验证" in result.stdout, result
            assert (root / "config.handoff-v1.json").exists() and not (root / "events").exists()
            result = invoke("retry")
        if case.startswith("legacy-"):
            assert result.returncode == 92 and (root / "config.rolling").exists(), result
            if case == "legacy-edited":
                (root / "config").write_text("edited")
            result = invoke("retry")
            if case == "legacy-edited":
                assert result.returncode and (root / "config.rolling").exists(), result
                assert (root / "config").read_text() == "edited"
                continue
        if case.startswith("v1-"):
            assert result.returncode == (93 if case == "v1-restart" else 92), (case, result)
            assert (root / "config.rolling").exists() and not (root / "config.handoff-v1.json").exists()
            (root / "config.no-replay").touch()
            meta["rollback_v1_config"] = meta["config"]
            if case != "v1-restart":
                live = json.loads((source / "edited-live").read_bytes())
                shutil.copy2(source / "edited.toml", root / "config")
                (root / "job").write_text(str(live["pid"]))
                (root / "live").write_text(json.dumps(live))
                meta["config"] = live["config"] if case == "v1-end" else "other"
            saved = (root / "config").read_bytes()
            result = invoke("retry")
            assert (root / "config").read_bytes() == saved
            if case == "v1-wrong-profile":
                assert result.returncode and (root / "config.rolling").exists()
                assert (root / "events").read_text().splitlines() == ["restart"]
                continue
        if case == "dual-silent":
            assert result.returncode and "正常停止后台服务" in result.stderr, result
            assert (root / "config.rolling").exists() and (root / "config.handoff-v1.json").exists()
            assert not (root / "events").exists()
            (root / "job").unlink()  # Operator stops the unresponsive job normally.
            result = invoke("retry")
        if case in ("dual-foreign", "dual-expired", "failed-ambiguous", "failed-cli"):
            assert result.returncode and (root / "config.handoff-v1.json").exists()
            assert not (root / "events").exists()
            continue
        if case.startswith("cut-"):
            assert result.returncode in (91, 92) and (root / "config.rolling").exists(), (case, result)
            if case == "cut-pending-move":
                # First explicit start failed. The second process has only the
                # verified source and backup, no active program or live job.
                assert result.returncode == 91 and not active.exists()
                assert (stage / "failed/.maintenance-operation").read_text() == "b" * 32
                assert (old / ".maintenance-operation").read_text() == "c" * 32
                assert not (root / "job").exists() and not (root / "events").exists()
                wrong = invoke("retry", "recover", "d" * 32)
                assert wrong.returncode and "操作号不匹配" in wrong.stderr, wrong
                assert not active.exists() and (root / "config.rolling").exists()
                result = invoke("retry", "recover", "b" * 32)
                assert result.returncode == 0, result
                assert (active / ".maintenance-operation").read_text() == "c" * 32
                assert not (root / "job").exists()
            else:
                result = invoke("retry")
        if case == "foreign-owner":
            assert result.returncode and "Previous handoff changed" in result.stderr, result
            assert (root / "job").exists() and not (root / "events").exists()
            assert (root / "config.handoff-v1.json").exists()
            continue
        if case in ("changed", "unknown"):
            assert result.returncode and (root / "config.handoff-v1.json").exists(), (case, result)
            assert ("无法读取确认回执" if case == "unknown" else "Service registration changed") in result.stderr, result
            assert not (root / "events").exists()
            assert (active / "znetd").read_text() == script
            continue
        assert (stage / "phase").read_text().strip() == "rolled-back", (case, result)
        assert not (root / "config.rolling").exists() and not (root / "config.handoff-v1.json").exists()
        if first:
            assert not active.exists() and not (root / "service.plist").exists()
        else:
            if case in released:
                version = "0.0.43" if case in historical else "0.0.45"
                if case in historical:
                    assert (stage / "failed/znetd").exists()
                assert subprocess.check_output([active / "znetd", "--version"]).startswith(f"znetd {version} ".encode())
            else:
                assert (active / "znetd").read_text() == "old"
            assert (root / "service.plist").read_text() == "old"
            events = (root / "events").read_text().splitlines() if (root / "events").exists() else []
            expected = [] if case in ("pending-start", "cut-pending-move") or case.startswith("user-stop-") else ["restart"]
            if case in ("expired", "dual", "dual-reset"):
                expected.insert(0, "stop")
            assert events == expected, (case, events)
            # Explicit recovery confirms a completed rollback. A failed
            # installation or first start must still report failure.
            assert result.returncode == (0 if case == "cut-pending-move" else 1), (case, result)
    print("PASS  macOS interrupted switch, failed start, first install and repeated rollback")


def verify_idle_handoff(installer, stage):
    script = installer.decode()
    field = next(line for line in script.splitlines() if line.startswith("field() {"))
    guard = script[script.index("check_idle_handoff() {"):script.index("original_plist=")] + 'check_idle_handoff "$stage/candidate"\n'
    assert script.index('check_idle_handoff "$stage/candidate"') < script.index("write_phase stopping")
    for remaining in (0, 143, None, "invalid"):
        (stage / "candidate").write_text(json.dumps({"handoff_remaining_secs": remaining}))
        result = subprocess.run(
            ["/bin/bash", "-eu", "-c", field + "\nstage=$1\n" + guard, "handoff-test", stage],
            text=True, capture_output=True, timeout=4,
        )
        assert (result.returncode == 0) == (remaining == 0), (remaining, result.stderr)
        if remaining == 143:
            assert "143 秒" in result.stderr
    repair = script[script.index("require_repair_job() {"):script.index("original_plist=")]
    harness = field + "\n" + repair + r'''
repair_observation=$1
plist=/test/daemon.plist
helper=/test/znetd
managed_pids() { echo 42; }
launchctl() {
  [[ "$1" == print ]] || exit 96
  printf 'path = %s\nprogram = %s\npid = %s\n' "$plist" "$PROGRAM" "$JOB_PID"
}
require_repair_job
'''
    for active, program, pid, allowed in [
        (True, "/test/znetd", "42", True), (False, "/test/znetd", "42", False),
        (True, "/test/other", "42", False), (True, "/test/znetd", "43", False),
    ]:
        (stage / "candidate").write_text(json.dumps(dict(handoff_present=active, rollback_id="")))
        result = subprocess.run(["/bin/bash", "-eu", "-c", harness, "repair", stage / "candidate"],
                                env=dict(os.environ, PROGRAM=program, JOB_PID=pid),
                                capture_output=True, timeout=4)
        assert (result.returncode == 0) == allowed, result
    cleanup = script[script.index("cleanup_preflight() {"):script.index("action_mode=")]
    scratch, saved = stage / "scratch", stage / "retained"
    (scratch / "new").mkdir(parents=True)
    (scratch / "new/znetd").touch()
    (scratch / "candidate").touch()
    saved.mkdir()
    (saved / "candidate").touch()
    result = subprocess.run(["/bin/bash", "-eu", "-c",
                             'scratch=$1; stage=$2; lock="$1.lock"\n' + cleanup + "exit 7",
                             "cleanup", scratch, saved], timeout=4)
    assert result.returncode == 7 and not scratch.exists() and (saved / "candidate").exists()
    print("PASS  macOS repair rejects missing markers and foreign jobs, preserves backup")


def verify_installer_receipts(installer, stage):
    # Load just the read-only receipt verifier, never the root installer.
    script = installer.decode()
    verifier = script[script.index("verify_service() {"):script.index("recover_service() {")]
    field = next(line for line in script.splitlines() if line.startswith("field() {"))
    (stage / "candidate").write_text('{"config":"A","auto_takeover":false}')
    harness = field + "\n" + verifier + r'''
stage=$1
op=ABCD
prepared=$3
legacy=$4
protocol=$5
receipt=verified
managed_pids() { echo 42; }
rpc() {
  if [[ "$1" == upgrade-status ]]; then echo "$STATUS"; else echo "$REPLY"; fi
}
verify_service v1 "$2" || exit 1
echo "$receipt"
'''
    for action, owner, outcome, expected in [
        ("finish", "ABCD", "verified", "verified"),
        ("finish", "ABCD", "pending", "pending"),
        ("cancel", "ABCD", "cancelled", "verified"),
        ("finish", "other", "verified", None),
        ("finish", "ABCD", "cancelled", None),
        ("cancel", "ABCD", "verified", None),
        ("finish", "ABCD", "waiting", None),
        ("finish", "ABCD", "v2-paused", "verified"),
        ("finish", "ABCD", "v2-running", None),
        ("finish", "ABCD", "v2-offline", None),
        ("finish", None, "unprepared", "verified"),
        ("finish", "another-install", "unprepared", None),
        ("finish", None, "legacy", "verified"),
        ("finish", None, "legacy-changed", None),
    ]:
        modern = outcome.startswith("v2-")
        status = dict(launch_mode="service", pid=42, version="v1", instance_id="new",
                      state=outcome[3:] if modern else "paused", service_protocol=2,
                      config="A", handoff=owner, auto_takeover=False,
                      requested=outcome == "legacy-changed")
        result = subprocess.run(
            ["/bin/bash", "-eu", "-c", harness, "receipt-test", stage, "upgrade-" + action,
             "0" if outcome == "unprepared" or outcome.startswith("legacy") else "1",
             "1" if outcome.startswith("legacy") else "0", "2" if modern else "1"],
            env=dict(os.environ, STATUS=json.dumps(status),
                     REPLY=json.dumps(dict(id="ABCD", state="verified" if modern else outcome))),
            text=True, capture_output=True, timeout=4,
        )
        assert result.returncode == int(expected is None), (action, owner, outcome, result.stderr)
        if expected:
            assert result.stdout.strip() == expected
    print("PASS  macOS installer verified, pending, cancelled and invalid handoff receipts")


if __name__ == "__main__":
    if not __debug__ or os.name != "posix" or os.geteuid() == 0:
        sys.exit("Run unprivileged on macOS/Linux with Python assertions enabled.")
    if sys.platform == "darwin":
        installer = subprocess.check_output([DAEMON, "--print-service-installer"], timeout=5)
        assert installer == (ROOT / "scripts/install-macos-helper.sh").read_bytes()
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="znet-smoke-") as work:
        if sys.platform == "darwin":
            verify_uninstall_pending(Path(work))
            verify_installer_owner(installer, Path(work))
            verify_idle_handoff(installer, Path(work))
            harness = runpy.run_path(str(ROOT / "scripts/test-macos-maintainer.py"))
            harness["superseded_v1"](Path(work), DAEMON, PROFILE)
            verify_migration_pause(installer, Path(work))
            verify_interrupted_installer(installer, Path(work))
            verify_installer_receipts(installer, Path(work))
            verify_legacy_upgrade(installer, Path(work))
        exercise(Path(work))
        interrupted(Path(work))
        if len(ARGS) > 1:
            verify_legacy_tcp(Path(work), Path(ARGS[1]).resolve())
            migrate(Path(work), Path(ARGS[1]).resolve())
        if "--interfaces" in sys.argv:
            check_interfaces(Path(work))
    print("PASS  daemon/CLI, v2 selective sync, owner EOF, restart, upgrade, undo and cancel")

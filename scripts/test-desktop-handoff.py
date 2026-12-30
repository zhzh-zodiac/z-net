#!/usr/bin/env python3
"""Run unprivileged with [current-bin-dir] [previous-v0.0.38-bin-dir] [--interfaces].

Build znet-daemon and znet-cli in each checkout. Only temporary profiles,
local sockets and --dry-run processes are used. No real takeover or overlay.
"""
import json
import os
import secrets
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
    rollback = script[script.index("recover_service() {"):script.index("trap recover_service ERR")]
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
        ("finish", None, "unprepared", "verified"),
        ("finish", "another-install", "unprepared", None),
        ("finish", None, "legacy", "verified"),
        ("finish", None, "legacy-changed", None),
    ]:
        status = dict(launch_mode="service", pid=42, version="v1", state="paused",
                      config="A", handoff=owner, auto_takeover=False,
                      requested=outcome == "legacy-changed")
        result = subprocess.run(
            ["/bin/bash", "-eu", "-c", harness, "receipt-test", stage, "upgrade-" + action,
             "0" if outcome == "unprepared" or outcome.startswith("legacy") else "1",
             "1" if outcome.startswith("legacy") else "0"],
            env=dict(os.environ, STATUS=json.dumps(status),
                     REPLY=json.dumps(dict(id="ABCD", state=outcome))),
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
            verify_installer_owner(installer, Path(work))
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

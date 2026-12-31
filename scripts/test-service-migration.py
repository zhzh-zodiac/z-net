"""CI only. Use the released daemon code to produce independent v1 transfers."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(os.environ["RUNNER_TEMP"]) / "znet-v1"
OUT.mkdir()
EXE = "znetd.exe" if os.name == "nt" else "znetd"
for version, commit in [
    ("0.0.43", "048c0b09bd6542ba3f0d1304baaa2e85a86283b5"),
    ("0.0.45", "e9753b04cd9d4cba17890db6989fe97ee22f76ac"),
]:
    src = OUT / version
    src.mkdir()
    subprocess.run(["git", "fetch", "--no-tags", "--depth=1", "origin", commit], cwd=ROOT, check=True)
    archive = OUT / "release.zip"
    subprocess.run(["git", "archive", "--format=zip", "-o", archive, commit], cwd=ROOT, check=True)
    with zipfile.ZipFile(archive) as files:
        files.extractall(src)
    examples = src / "crates/znet-daemon/examples"
    examples.mkdir(exist_ok=True)
    shutil.copyfile(ROOT / "scripts/service-v1-fixture.rs", examples / "v1_fixture.rs")
    build = OUT / "build"
    env = dict(os.environ, ZNET_VERSION=version, CARGO_TARGET_DIR=str(build),
               CARGO_PROFILE_DEV_DEBUG="0", CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "build", "--locked", "-p", "znet-daemon", "--bin", "znetd",
                    "--example", "v1_fixture"], cwd=src, env=env, check=True)
    shutil.copy2(build / "debug" / EXE, src / EXE)
    subprocess.run([build / "debug/examples" / EXE.replace("znetd", "v1_fixture"), OUT], check=True)
    result = subprocess.check_output([src / EXE, "--check-config", OUT / "historical/config.toml"])
    assert json.loads(result)["version"] == version
    if version == "0.0.45":
        installer = "install-windows-service.ps1" if os.name == "nt" else "install-macos-helper.sh"
        embedded = subprocess.check_output([src / EXE, "--print-service-installer"])
        assert embedded.splitlines() == (src / "scripts" / installer).read_bytes().splitlines()
        (OUT / "historical/candidate").write_bytes(result)

shutil.rmtree(OUT / "build")

# Isolate the test target version from workflow_dispatch labels (including 0.0.0-dev).
subprocess.run(["cargo", "test", "--locked", "-p", "znet-daemon", "--lib",
                "consume_released_v1_transfers", "--", "--ignored", "--nocapture"],
               cwd=ROOT, env=dict(os.environ, ZNET_VERSION="0.0.46", ZNET_V1_DIR=str(OUT)), check=True)
with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as fp:
    print(f"ZNET_V1_DIR={OUT}", file=fp)

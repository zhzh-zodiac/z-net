#!/usr/bin/env bash
# Build the desktop sidecar in an isolated checkout. No installed helper is touched.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
rev=8428a89d2dabc94c97d370ec607c6ca142473626
source_repo="${EASYTIER_SOURCE:-https://github.com/EasyTier/EasyTier.git}"
case "$(uname -s)" in
  Darwin) suffix="" ;;
  MINGW*|MSYS*) suffix=".exe" ;;
  *) echo "Use macOS or Git Bash on Windows" >&2; exit 1 ;;
esac
out="${1:-$root/easytier}"
mkdir -p "$out" "$root/target"
out="$(cd "$out" && pwd)"
if [[ "$suffix" == ".exe" && ! -f "$out/Packet.dll" ]]; then
  echo "Place Packet.dll from the EasyTier Windows x64 release in $out before building" >&2
  exit 1
fi
work="$(mktemp -d "$root/target/et-src.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
git init -q "$work"
git -C "$work" -c core.autocrlf=false fetch -q --no-tags --depth=1 "$source_repo" "$rev"
git -C "$work" -c core.autocrlf=false checkout -q --detach FETCH_HEAD
[[ "$(git -C "$work" rev-parse HEAD)" == "$rev" ]]
git -C "$work" apply --check "$root/patches/easytier/underlay.patch"
git -C "$work" apply "$root/patches/easytier/underlay.patch"
if [[ "$suffix" == ".exe" ]]; then
  git -C "$work" apply "$root/patches/easytier/windows-msvc.patch"
fi
cp "$root/patches/easytier/underlay.rs" "$work/easytier/src/"
(
  cd "$work"
  export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
  export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"
  cargo build --locked --release --target-dir ../et-target -p easytier --bin easytier-core
  bin="../et-target/release/easytier-core$suffix"
  if [[ "$suffix" == ".exe" ]]; then
    # Windows loads Packet.dll even for --version. Keep it next to the test exe.
    mkdir "$work/smoke"
    cp "$bin" "$out/Packet.dll" "$work/smoke/"
    bin="$work/smoke/easytier-core.exe"
  fi
  echo "Checking easytier-core$suffix with --znet-underlay-index"
  "$bin" --znet-underlay-index 1 --znet-owner-stdin --version || {
    status=$?
    echo "EasyTier startup check failed (exit $status)" >&2
    exit "$status"
  }
  install -m 755 "$bin" "$out/easytier-core$suffix"
)

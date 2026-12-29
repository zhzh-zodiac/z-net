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
  "$bin" --znet-underlay-index 1 --version
  install -m 755 "$bin" "$out/easytier-core$suffix"
)

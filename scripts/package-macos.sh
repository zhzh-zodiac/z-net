#!/bin/bash
# Build a portable z-net bundle for macOS (z-net.app + bundled znetd/znet-cli/znet-maintainer).
#
# Usage:
#   ./scripts/package-macos.sh [--out-dir <dir>] [--dmg] [--tar] [--skip-build]
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd -P)"
source "$repo_root/scripts/package-output.sh"
arch="$(uname -m)"
out_dir="dist/z-net-macos-${arch}"
make_dmg=0
make_tar=0
skip_build=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out|--out-dir)
      [[ $# -ge 2 ]] || { echo "Missing value for --out-dir" >&2; exit 1; }
      out_dir="$2"
      shift 2
      ;;
    --tar)
      make_tar=1
      shift
      ;;
    --dmg)
      make_dmg=1
      shift
      ;;
    --skip-build)
      skip_build=1
      shift
      ;;
    -h|--help)
      sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "$out_dir" = /* ]]; then
  out="$out_dir"
else
  out="$repo_root/$out_dir"
fi
package_validate_output "$out"
if [[ $make_dmg -eq 1 && ( -d "${package_target}.dmg" || -L "${package_target}.dmg" ) ]]; then
  echo "Unsafe archive path: ${package_target}.dmg" >&2
  exit 1
fi

app_src="$repo_root/apps/flutter/build/macos/Build/Products/Release/z-net.app"
if [[ $make_tar -eq 1 && ( -d "${package_target}.tar.gz" || -L "${package_target}.tar.gz" ) ]]; then
  echo "Unsafe archive path: ${package_target}.tar.gz" >&2
  exit 1
fi

znetd_src="$repo_root/target/release/znetd"
cli_src="$repo_root/target/release/znet-cli"
maintainer_src="$repo_root/target/release/znet-maintainer"

if [[ $skip_build -eq 0 ]]; then
  echo "==> cargo build --release (znetd, znet-cli, znet-maintainer)"
  (cd "$repo_root" && cargo build --release -p znet-daemon -p znet-cli -p znet-maintainer)

  echo "==> flutter build macos --release"
  (cd "$repo_root/apps/flutter" && flutter build macos --release --dart-define="ZNET_VERSION=${ZNET_VERSION:-}")
fi

for f in "$znetd_src" "$cli_src" "$maintainer_src"; do
  [[ -f "$f" ]] || { echo "Missing binary: $f" >&2; exit 1; }
done
[[ -d "$app_src" ]] || { echo "Missing Flutter app bundle: $app_src" >&2; exit 1; }

echo "==> staging bundle for $package_target"
package_stage

cp -R "$app_src" "$out/z-net.app"
install -m 755 "$znetd_src" "$out/z-net.app/Contents/MacOS/znetd"
install -m 755 "$cli_src" "$out/z-net.app/Contents/MacOS/znet-cli"
install -m 755 "$maintainer_src" "$out/z-net.app/Contents/MacOS/znet-maintainer"
for et_bin in easytier-core easytier-cli; do
  et_src=""
  for cand in "$repo_root/easytier/$et_bin" "$repo_root/$et_bin" "$(command -v "$et_bin" 2>/dev/null || true)"; do
    if [[ -n "$cand" && -f "$cand" ]]; then
      et_src="$cand"
      break
    fi
  done
  if [[ "$et_bin" == easytier-core ]] && { [[ -z "$et_src" ]] || ! "$et_src" --znet-underlay-index 1 --znet-owner-stdin --version; }; then
    echo 'Missing compatible EasyTier core. Run scripts/build-easytier.sh first.' >&2
    exit 1
  fi
  [[ -n "$et_src" && -x "$et_src" ]] || { echo "Missing $et_bin" >&2; exit 1; }
  if [[ -n "$et_src" ]]; then
    install -m 755 "$et_src" "$out/z-net.app/Contents/MacOS/$et_bin"
    install -m 755 "$et_src" "$out/$et_bin"
    echo "==> $et_bin <- $et_src"
  fi
done

mkdir -p "$out/z-net.app/Contents/Resources"
cp -R "$repo_root/patches/easytier" "$out/z-net.app/Contents/Resources/"

# Re-sign ad-hoc after embedding binaries into Contents/MacOS so Apple Silicon
# AMFI does not reject the modified bundle.
echo "==> codesign --force --deep --sign - z-net.app"
codesign --force --deep --sign - "$out/z-net.app"

# Also expose CLI/daemon and helper scripts alongside the .app for local testing.
install -m 755 "$znetd_src" "$out/znetd"
install -m 755 "$cli_src" "$out/znet-cli"
install -m 755 "$maintainer_src" "$out/znet-maintainer"
install -m 755 "$repo_root/scripts/install-macos-helper.sh" "$out/install-macos-helper.sh"
install -m 755 "$repo_root/scripts/uninstall-macos-helper.sh" "$out/uninstall-macos-helper.sh"

install -m 755 "$repo_root/scripts/repair-macos-helper.command" "$out/repair-macos-helper.command"
if [[ $make_dmg -eq 1 ]]; then
  dmg_stage="$package_temp/dmg"
  mkdir -- "$dmg_stage"
  cp -R "$out/z-net.app" "$dmg_stage/z-net.app"
  cp "$out/repair-macos-helper.command" "$dmg_stage/"
  ln -s /Applications "$dmg_stage/Applications"
  hdiutil create -volname "z-net" -srcfolder "$dmg_stage" -format UDZO "$package_temp/bundle.dmg" >/dev/null
fi

if [[ $make_tar -eq 1 ]]; then
  COPYFILE_DISABLE=1 tar -C "$out" -czf "$package_temp/bundle.tar.gz" z-net.app
fi
package_publish
echo ""
echo "Output: $out"
echo "  App:  $out/z-net.app"
if [[ $make_dmg -eq 1 ]]; then
  dmg_path="${out}.dmg"
  mv -f -- "$package_temp/bundle.dmg" "$dmg_path"
  echo "  DMG:  $dmg_path"
fi

if [[ $make_tar -eq 1 ]]; then
  [[ ! -d "${out}.tar.gz" && ! -L "${out}.tar.gz" ]] || { echo "Unsafe tar output" >&2; exit 1; }
  mv -f -- "$package_temp/bundle.tar.gz" "${out}.tar.gz"
  echo "  TAR: ${out}.tar.gz"
fi

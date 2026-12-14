#!/bin/bash
# Build a portable headless z-net bundle for Linux (znetd + znet-cli + EasyTier + systemd scripts).
#
# Usage:
#   ./scripts/package-linux.sh [--out-dir <dir>] [--tar] [--skip-build]
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd -P)"
source "$repo_root/scripts/package-output.sh"
arch="$(uname -m)"
out_dir="dist/z-net-linux-${arch}"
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
if [[ $make_tar -eq 1 && ( -d "${package_target}.tar.gz" || -L "${package_target}.tar.gz" ) ]]; then
  echo "Unsafe archive path: ${package_target}.tar.gz" >&2
  exit 1
fi

znetd_src="$repo_root/target/release/znetd"
cli_src="$repo_root/target/release/znet-cli"

if [[ $skip_build -eq 0 ]]; then
  echo "==> cargo build --release (znetd, znet-cli)"
  (cd "$repo_root" && cargo build --release -p znet-daemon -p znet-cli)
fi

for f in "$znetd_src" "$cli_src"; do
  [[ -f "$f" ]] || { echo "Missing binary: $f" >&2; exit 1; }
done

echo "==> staging bundle for $package_target"
package_stage

install -m 755 "$znetd_src" "$out/znetd"
install -m 755 "$cli_src" "$out/znet-cli"

# Bundle EasyTier Linux binaries if present in ./easytier/
for et_bin in easytier-core easytier-cli; do
  if [[ -f "$repo_root/easytier/$et_bin" ]]; then
    install -m 755 "$repo_root/easytier/$et_bin" "$out/$et_bin"
  fi
done

cp "$repo_root/examples/znet.linux-exit.example.toml" "$out/znet.linux-exit.example.toml"
install -m 755 "$repo_root/scripts/install-linux-service.sh" "$out/install-linux-service.sh"
install -m 755 "$repo_root/scripts/uninstall-linux-service.sh" "$out/uninstall-linux-service.sh"

if [[ $make_tar -eq 1 ]]; then
  if tar --version 2>/dev/null | grep -qi 'GNU tar'; then
    tar --format=ustar -C "$(dirname -- "$out")" -czf "$package_temp/bundle.tar.gz" "$(basename -- "$out")"
  else
    COPYFILE_DISABLE=1 tar -C "$(dirname -- "$out")" -czf "$package_temp/bundle.tar.gz" "$(basename -- "$out")"
  fi
fi

package_publish
ls -lh "$out"
if [[ $make_tar -eq 1 ]]; then
  tar_path="${out}.tar.gz"
  mv -f -- "$package_temp/bundle.tar.gz" "$tar_path"
  echo "==> created $tar_path"
  ls -lh "$tar_path"
fi

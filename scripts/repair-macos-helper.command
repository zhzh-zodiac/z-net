#!/bin/bash
# Use the installer embedded in this image even when the installed GUI is older.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
dir=$(cd "$(dirname "$0")" && pwd -P)
daemon="$dir/z-net.app/Contents/MacOS/znetd"
installer=$("$daemon" --print-service-installer)
[[ -n "$installer" ]] || { echo 'Missing packaged installer' >&2; exit 1; }
exec /usr/bin/sudo /bin/bash -c "$installer" znet-install "$daemon" "" "$(id -u)" preserve

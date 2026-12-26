#!/bin/bash
# Run against an Xcode-built Runner.app, or two explicitly linked Mach-O files.
set -euo pipefail
case $# in
  1) runner="$1/Runner"; extension="$1/PlugIns/PacketTunnel.appex/PacketTunnel" ;;
  2) runner="$1"; extension="$2" ;;
  *) echo "Usage: $0 Runner.app | Runner PacketTunnel" >&2; exit 2 ;;
esac
deps=$(xcrun otool -L "$extension")
symbols=$(xcrun nm -gU "$extension")
imports=$(xcrun nm -u "$extension")
if grep -Ei 'Flutter\.framework|sqlite3|ZNetHostFFI' <<<"$deps" ||
   grep -E 'sqlite3_|znet_host_|FlutterEngine|znet_sub' <<<"$symbols $imports"; then
  echo "Forbidden PacketTunnel dependency" >&2
  exit 1
fi
grep -q ' T _znet_mobile_engine_create$' <<<"$symbols"
exports=$(xcrun nm -gU "$runner")
for symbol in znet_host_parse_subscription znet_host_string_free; do
  grep " T _${symbol}$" <<<"$exports"
done
echo "Passed: $runner and $extension"

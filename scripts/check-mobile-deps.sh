#!/bin/sh
# Check each product separately to avoid workspace feature unification.
set -eu
cd "$(dirname "$0")/.."

check_tree() {
    forbidden=$1
    shift
    tree=$(cargo tree --locked --prefix none --format '{p}|{f}' "$@")
    printf '%s\n' "$tree" | awk -v forbidden="$forbidden" '
      $1 ~ forbidden || ($1 == "boringtun" && $0 ~ /[|,]device(,|$)/) {
        print "Forbidden mobile dependency or feature:", $0
        failed=1
      }
      END {exit failed+0}
    '
}

common='rusqlite|znet-metrics|znet-sub|znet-updater|znet-platform|znet-cli|quinn|quinn-proto|h3|h3-quinn|tun|clap'
check_tree "^($common)$" -p znet-engine --no-default-features --features gateway,proxy-lite
check_tree "^($common|boringtun)$" -p znet-profile
extension="^($common|libsqlite3-sys|znet-host-ffi|znet-profile|rustls-native-certs)$"
host='^(boringtun|quinn|quinn-proto|h3|h3-quinn|znet-updater|znet-mobile-ffi)$'
for target in aarch64-apple-ios aarch64-apple-ios-sim; do
    check_tree "$extension" -p znet-mobile-ffi --target "$target" --no-default-features --features gateway,proxy-lite
    check_tree "$host" -p znet-host-ffi --target "$target"
done

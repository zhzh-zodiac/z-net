#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Match the app baseline for rustc and native dependencies built through cc-rs.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
profile=mobile-release
if [[ $# == 2 && $1 == --profile ]]; then
    profile=$2
elif [[ $# != 0 ]]; then
    echo "Usage: $0 [--profile dev|mobile-release]" >&2
    exit 2
fi
case "$profile" in
    dev) dir=debug ;;
    mobile-release) dir=mobile-release ;;
    *) echo "Invalid profile: $profile" >&2; exit 2 ;;
esac
bash scripts/check-mobile-deps.sh
out="$PWD/dist/ios"
mkdir -p "$out"
stage=$(mktemp -d "$out/.build.XXXXXX")
trap 'rm -rf "$stage"' EXIT
# Some native build scripts cache objects across deployment target changes.
target_dir="${CARGO_TARGET_DIR:-$PWD/target}/ios-$IPHONEOS_DEPLOYMENT_TARGET"
build() {
    local crate=$1 name=$2 target lib
    shift 2
    local args=()
    cargo build --locked --profile "$profile" --target-dir "$target_dir" -p "$crate" \
        --target aarch64-apple-ios --target aarch64-apple-ios-sim "$@"
    local hdr="$stage/headers-$name"
    mkdir -p "$hdr/$name"
    cp -R "$PWD/crates/$crate/include/." "$hdr/$name/"
    for target in aarch64-apple-ios aarch64-apple-ios-sim; do
        lib="$target_dir/$target/$dir/lib${crate//-/_}.a"
        if [[ $crate == znet-mobile-ffi ]]; then
            # Inspect native Mach-O symbols. Xcode may predate rustc embedded LLVM IR.
            xcrun nm --no-llvm-bc "$lib" > "$stage/symbols"
            grep -q '_znet_mobile_engine_create$' "$stage/symbols"
            if grep -E 'sqlite3_|_znet_host_|Flutter.framework|_OBJC_CLASS_\$_Flutter' "$stage/symbols"; then
                echo "Forbidden Extension symbols in $lib" >&2
                exit 1
            fi
            echo "$target Extension nm passed"
        fi
        args+=(-library "$lib" -headers "$hdr")
    done
    xcodebuild -create-xcframework "${args[@]}" -output "$stage/$name.xcframework"
}
build znet-mobile-ffi ZNetMobileEngine --no-default-features --features gateway,proxy-lite
build znet-host-ffi ZNetHostFFI
for name in ZNetMobileEngine ZNetHostFFI; do
    rm -rf "$out/$name.xcframework"
    mv "$stage/$name.xcframework" "$out/"
done
frameworks="$PWD/apps/flutter/ios/Frameworks"
mkdir -p "$frameworks"
for name in ZNetMobileEngine ZNetHostFFI; do
    rsync -a --delete "$out/$name.xcframework/" "$frameworks/$name.xcframework/"
done

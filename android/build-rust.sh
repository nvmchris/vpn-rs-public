#!/usr/bin/env bash
# Build the Rust core for Android into app/src/main/jniLibs/<abi>/libvpn_rs.so.
# Needs rustup targets aarch64-linux-android and x86_64-linux-android, and the NDK.
set -euo pipefail
cd "$(dirname "$0")/.."

SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
NDK="${ANDROID_NDK_HOME:-$(ls -d "$SDK"/ndk/* | sort -V | tail -1)}"
BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=26
PROFILE="${1:-release}"
export PATH="$HOME/.cargo/bin:$PATH" # rustup's cargo, which has the Android targets

for pair in aarch64-linux-android:arm64-v8a x86_64-linux-android:x86_64; do
  target="${pair%%:*}"; abi="${pair##*:}"
  env_target="$(echo "$target" | tr a-z- A-Z_)"
  export "CARGO_TARGET_${env_target}_LINKER=$BIN/$target$API-clang"
  export "CC_${target//-/_}=$BIN/$target$API-clang"
  export "AR_${target//-/_}=$BIN/llvm-ar"
  cargo build --lib --target "$target" $([ "$PROFILE" = release ] && echo --release)
  mkdir -p "android/app/src/main/jniLibs/$abi"
  cp "target/$target/$PROFILE/libvpn_rs.so" "android/app/src/main/jniLibs/$abi/"
done

#!/usr/bin/env bash
# Run on a Linux CI host with the Android SDK. Only the disposable AVD receives the test.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ANDROID_HOME:?Android SDK required}"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/30.0.16248370"
export CMAKE="$ANDROID_HOME/cmake/3.22.1/bin/cmake"
export BORING_BSSL_RUST_CPPLIB=c++_static
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$ANDROID_HOME/cmdline-tools/latest/bin:$PATH"
ndk="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
for target in aarch64-linux-android x86_64-linux-android; do
    key="${target//-/_}"
    export "CC_${key}=$ndk/${target}27-clang" "CXX_${key}=$ndk/${target}27-clang++"
    export "AR_${key}=$ndk/llvm-ar" "CARGO_TARGET_${key^^}_LINKER=$ndk/${target}27-clang"
done
features="$(python3 -c 'import tomllib; print(",".join(tomllib.load(open("Cargo.toml","rb"))["workspace"]["metadata"]["ripdpi"]["protocol-profiles"]["relay-features"]["android"]))')"
cargo build --locked --target aarch64-linux-android -p ripdpi-relay-session --features "$features" \
    -p ripdpi-dns-resolver -p ripdpi-tunnel-session -p ripdpi-proxy-runtime
binary="$(cargo test --locked -p ripdpi-dns-resolver --target x86_64-linux-android --lib --no-run \
    --message-format=json-render-diagnostics | jq -ser '
    [.[] | select(.target.name=="ripdpi_dns_resolver" and .executable!=null) | .executable]
    | if length == 1 then .[0] else error("missing DNS test binary") end')"
image='system-images;android-34;default;x86_64'
export ANDROID_AVD_HOME
ANDROID_AVD_HOME="$(mktemp -d)"
echo no | avdmanager create avd -n network-tests -k "$image"
emulator -avd network-tests -no-snapshot -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -port 5580 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true; rm -rf -- "$ANDROID_AVD_HOME"' EXIT
export ANDROID_SERIAL=emulator-5580
timeout 180 adb wait-for-device
adb push "$binary" /data/local/tmp/dns-tests
adb shell chmod 700 /data/local/tmp/dns-tests
test_name=tests::doq::transport::doq_pads_every_client_datagram_to_the_mtu
adb shell getprop ro.build.version.sdk
adb shell getprop ro.product.cpu.abi
git rev-parse HEAD
timeout 60 adb shell /data/local/tmp/dns-tests --exact "$test_name" | tee target/android-doq.log
grep -F "test $test_name ... ok" target/android-doq.log

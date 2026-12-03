#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    echo 'Usage: build-probe.sh OUTPUT.apk' >&2
    exit 2
fi

sdk_root="${ANDROID_SDK_ROOT:-${ANDROID_HOME:?Set ANDROID_HOME or ANDROID_SDK_ROOT}}"
sdk_tools="$sdk_root/build-tools/36.0.0"
platform="$sdk_root/platforms/android-36/android.jar"
source_dir="$(cd -- "$(dirname -- "$0")/probe" && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT

mkdir "$scratch/classes" "$scratch/dex"
javac --release 8 -classpath "$platform" -d "$scratch/classes" "$source_dir/ProbeActivity.java"
jar --create --file "$scratch/probe.jar" -C "$scratch/classes" .
"$sdk_tools/d8" --release --min-api 29 --lib "$platform" --output "$scratch/dex" "$scratch/probe.jar"
"$sdk_tools/aapt2" link -I "$platform" --manifest "$source_dir/AndroidManifest.xml" -o "$scratch/unsigned.apk"
zip -qj "$scratch/unsigned.apk" "$scratch/dex/classes.dex"
"$sdk_tools/zipalign" -f 4 "$scratch/unsigned.apk" "$scratch/aligned.apk"

keytool -genkeypair -keystore "$scratch/lab.p12" -storepass android -keypass android \
    -alias probe -dname 'CN=FlClash Lab Probe' -keyalg RSA -keysize 2048 -validity 30
"$sdk_tools/apksigner" sign --ks "$scratch/lab.p12" --ks-pass pass:android --ks-key-alias probe \
    --v4-signing-enabled false --out "$scratch/probe.apk" "$scratch/aligned.apk"
"$sdk_tools/apksigner" verify --min-sdk-version 29 "$scratch/probe.apk"
install -m 0644 -- "$scratch/probe.apk" "$1"

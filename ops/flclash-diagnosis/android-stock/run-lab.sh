#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -ne 3 || ( $3 != smoke && $3 != throughput ) ]]; then
    echo 'Usage: run-lab.sh STOCK_APK PROBE_APK {smoke|throughput}' >&2
    exit 2
fi
if [[ ${FLCLASH_STOCK_DISPOSABLE_CI:-} != 1 || $EUID -ne 0 ||
      $(readlink /proc/self/ns/net) == "$(readlink /proc/1/ns/net)" ]]; then
    echo 'The FlClash lab requires a disposable runner and a fresh network namespace.' >&2
    exit 2
fi
if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    echo 'Hardware-accelerated Android emulation requires access to /dev/kvm.' >&2
    exit 2
fi

lab_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
stock_apk=$(realpath -- "$1")
probe_apk=$(realpath -- "$2")
sdk=${ANDROID_HOME:?Android SDK is required}
adb="$sdk/platform-tools/adb"
emulator="$sdk/emulator/emulator"
serial=emulator-5574
stock_sha=c114791c3e8319d23fca353c57c8664d113c666341476c980d19005838d42f0b
printf '%s  %s\n' "$stock_sha" "$stock_apk" | sha256sum -c --status

work=$(mktemp -d)
fixture_pid=
emulator_pid=
export ANDROID_USER_HOME="$work/android"
export ANDROID_EMULATOR_HOME="$ANDROID_USER_HOME"
export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"

cleanup() {
    trap - EXIT
    timeout 6 "$adb" -s "$serial" emu kill >/dev/null 2>&1 || true
    if [[ -n $emulator_pid ]]; then
        kill -TERM "$emulator_pid" 2>/dev/null || true
        if ! timeout 7 tail --pid="$emulator_pid" -f /dev/null; then
            kill -KILL "$emulator_pid" 2>/dev/null || true
        fi
        wait "$emulator_pid" 2>/dev/null || true
    fi
    timeout 6 "$adb" kill-server >/dev/null 2>&1 || true
    if [[ -n $fixture_pid ]]; then
        kill -TERM "$fixture_pid" 2>/dev/null || true
        wait "$fixture_pid" 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ip link set lo up
mkdir -p "$ANDROID_AVD_HOME/stock-lab.avd"
cat > "$ANDROID_AVD_HOME/stock-lab.ini" << EOF
avd.ini.encoding=UTF-8
path=$ANDROID_AVD_HOME/stock-lab.avd
target=android-29
EOF
cat > "$ANDROID_AVD_HOME/stock-lab.avd/config.ini" << 'EOF'
AvdId=stock-lab
PlayStore.enabled=false
abi.type=x86_64
disk.dataPartition.size=6442450944
hw.cpu.arch=x86_64
hw.cpu.ncore=2
hw.gpu.enabled=yes
hw.lcd.density=320
hw.lcd.height=1280
hw.lcd.width=720
hw.ramSize=3072
image.sysdir.1=system-images/android-29/default/x86_64/
showDeviceFrame=no
tag.display=Default Android System Image
tag.id=default
EOF

alias_file="$work/subscription-alias"
python3 -c 'import secrets; print(secrets.token_hex(16))' > "$alias_file"
python3 -u "$lab_root/fixture/serve.py" --alias-file "$alias_file" > "$work/fixture.log" 2>&1 &
fixture_pid=$!
fixture_ready=false
for _ in {1..20}; do
    if curl --noproxy '*' -fsS --max-time 1 http://127.0.0.1:18081/health >/dev/null 2>&1; then
        fixture_ready=true
        break
    fi
    if ! kill -0 "$fixture_pid" 2>/dev/null; then
        break
    fi
    sleep 1
done
if [[ $fixture_ready != true ]]; then
    echo 'The isolated fixture failed before profile import.' >&2
    exit 1
fi

"$adb" start-server > "$work/adb.log" 2>&1
"$emulator" -avd stock-lab -port 5574 -no-window -no-audio -no-boot-anim -no-snapshot \
    -no-metrics -accel on -gpu swiftshader_indirect > "$work/emulator.log" 2>&1 &
emulator_pid=$!
if ! timeout 150 "$adb" -s "$serial" wait-for-device; then
    echo 'The KVM emulator did not attach to ADB.' >&2
    exit 1
fi
booted=false
for _ in {1..90}; do
    if [[ $(timeout 6 "$adb" -s "$serial" shell getprop sys.boot_completed | tr -d '\r') == 1 ]]; then
        booted=true
        break
    fi
    sleep 2
done
if [[ $booted != true ]]; then
    echo 'The API 29 emulator did not complete boot.' >&2
    exit 1
fi

"$adb" -s "$serial" shell input keyevent KEYCODE_WAKEUP
"$adb" -s "$serial" shell wm dismiss-keyguard
"$adb" -s "$serial" shell settings put system screen_off_timeout 2147483647
"$adb" -s "$serial" shell wm size 720x1280
"$adb" -s "$serial" shell wm density 320
"$adb" -s "$serial" shell settings put global window_animation_scale 0
"$adb" -s "$serial" shell settings put global transition_animation_scale 0
"$adb" -s "$serial" shell settings put global animator_duration_scale 0
"$adb" -s "$serial" install "$stock_apk"
"$adb" -s "$serial" install "$probe_apk"
# Bridge only the loopback subscription. Measurement and WireGuard use the emulator network.
"$adb" -s "$serial" reverse tcp:18081 tcp:18081 >/dev/null
printf 'STOCK_FLCLASH_ANDROID_ENV=version:0.8.96,api:29,abi:x86_64,kvm:true\n'

if [[ $3 == smoke ]]; then
    sizing=(--rounds 1 --streams 1 --bytes 1048576)
else
    sizing=(--rounds 3 --streams 3 --bytes 16777216)
fi
python3 -B "$lab_root/stock_ui.py" --adb "$adb" --serial "$serial" --alias-file "$alias_file" "${sizing[@]}"

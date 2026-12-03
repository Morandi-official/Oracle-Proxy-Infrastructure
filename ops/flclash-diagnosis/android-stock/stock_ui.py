#!/usr/bin/env python3
"""Drive the released FlClash UI and verify traffic from a separate Android UID."""

import argparse
import json
import math
import re
import shlex
import statistics
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlencode
from urllib.request import ProxyHandler, build_opener
from xml.etree import ElementTree


FLCLASH = "com.follow.clash"
MAIN_ACTIVITY = FLCLASH + "/.MainActivity"
PROBE = "org.morandi.flclashlab"
PROFILE = "FlClashLab.yaml"
TAG = "FlClashLabProbe"
LAYOUT_FILE = "/data/local/tmp/flclash-lab-layout.xml"
NO_PROFILE = "No profile, Please add a profile"
UI_MARKERS = ("Disclaimer", "Agree", "Data Collection Notice", "Confirm", "Dashboard", "Profiles", "Add Profile",
              "Crash detected", NO_PROFILE, PROFILE)
SYSTEM_PACKAGES = {"android", "com.android.systemui", "com.android.launcher3", "com.google.android.apps.nexuslauncher",
                   "com.android.vpndialogs", "com.android.permissioncontroller", "com.google.android.permissioncontroller"}
SYSTEM_IDS = {"aerr_wait", "aerr_close", "alertTitle", "message", "button1", "button2", "notification_panel",
              "lockscreen_clock_view", "keyguard_status_view", "workspace"}
SYSTEM_LABELS = ("Wait", "Close app", "OK", "Cancel", "Connection request", "App info")
COMPONENT = re.compile(r"\b([A-Za-z0-9_.]+)/(\.?[A-Za-z0-9_.$]+)")


class LabFailure(RuntimeError):
    pass


def label(node):
    return node.get("text") or node.get("content-desc") or ""


def labels(node):
    return [" ".join(node.get(key, "").split()) for key in ("text", "content-desc")]


def find_label(nodes, text):
    return next((node for node in nodes if text in labels(node)), None)


def find_tab(nodes, title):
    return next((node for node in nodes if any(text.startswith(title + " Tab")
                 or (text == title and node.get("clickable") == "true") for text in labels(node))), None)


def find_title(nodes, title):
    return next((node for node in nodes if any(text == title or text.startswith(title + " ")
                 for text in labels(node))), None)


def dashboard_vpn_button(nodes):
    # Stock v0.8.96 uses an unlabeled floating play button at the bottom right.
    # The runner fixes the screen to 720x1280 at 320 DPI. The running button
    # expands left and shows the elapsed time in the same spot.
    for node in nodes:
        if node.get("package") != FLCLASH or node.get("clickable") != "true":
            continue
        name = label(node).strip()
        if name and not re.fullmatch(r"(?:\d+:)?\d{1,2}:\d{2}", name):
            continue
        bounds = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
        if bounds:
            left, top, right, bottom = map(int, bounds.groups())
            if left <= 628 < right and top <= 1030 < bottom and 80 <= bottom - top <= 128:
                return node
    return None


def activity(line):
    match = COMPONENT.search(line)
    if match:
        package, name = match.groups()
        if package in SYSTEM_PACKAGES | {FLCLASH, PROBE}:
            return package, package == FLCLASH and name in {".MainActivity", FLCLASH + ".MainActivity"}
        return "other", False
    for package in sorted(SYSTEM_PACKAGES - {"android"}):
        if re.search(r"(?<![\w.])" + re.escape(package) + r"(?![\w.])", line):
            return package, False
    return "unavailable", False


class Android:
    def __init__(self, adb, serial):
        self.adb = [adb, "-s", serial]

    def command(self, *args, timeout=25):
        try:
            result = subprocess.run([*self.adb, *args], capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise LabFailure(f"ADB {args[0]} failed ({type(error).__name__})") from None
        if result.returncode:
            raise LabFailure(f"ADB {args[0]} exited with {result.returncode}")
        return result.stdout

    def shell(self, *args, timeout=25):
        return self.command("shell", shlex.join(args), timeout=timeout)

    def open(self, component, *args):
        result = self.shell("am", "start", "-W", "-n", component, *args, timeout=40)
        if re.search(r"(?m)^Error", result):
            raise LabFailure("Android could not launch the requested activity")

    def layout(self):
        command = f"rm -f {LAYOUT_FILE} && uiautomator dump {LAYOUT_FILE} >/dev/null && cat {LAYOUT_FILE}"
        try:
            output = self.shell("sh", "-c", command, timeout=15)
            return [node.attrib for node in ElementTree.fromstring(output).iter("node")]
        except (LabFailure, ElementTree.ParseError):
            return []

    def tap(self, node):
        values = re.findall(r"\d+", node.get("bounds", ""))
        if len(values) != 4:
            raise LabFailure("Android UI element has no usable bounds")
        x1, y1, x2, y2 = map(int, values)
        self.tap_at((x1 + x2) // 2, (y1 + y2) // 2)

    def tap_at(self, x, y):
        self.shell("input", "tap", str(x), str(y))

    def foreground(self):
        window = self.shell("dumpsys", "window", timeout=6)
        activities = self.shell("dumpsys", "activity", "activities", timeout=6)
        focus = re.search(r"(?m)^\s*mCurrentFocus\s*[:=](.*)$", window)
        resumed = re.search(r"(?m)^\s*(?:mResumedActivity|topResumedActivity|mTopResumedActivity)\s*[:=](.*)$", activities)
        focused_package, focused_main = activity(focus[1] if focus else "")
        resumed_package, resumed_main = activity(resumed[1] if resumed else "")
        locked = bool(re.search(r"\b(?:mShowingLockscreen|mKeyguardShowing|isStatusBarKeyguard)=true\b", window))
        return {"focused_package": focused_package, "resumed_package": resumed_package, "focused_stock_main": focused_main,
                "resumed_stock_main": resumed_main, "keyguard": locked}

    def wake(self):
        self.shell("input", "keyevent", "KEYCODE_WAKEUP")
        self.shell("wm", "dismiss-keyguard")

    def report_ui(self, stage, nodes):
        diagnostic = {"stage": stage, "nodes": len(nodes),
                      "markers": [name for name in UI_MARKERS if find_title(nodes, name)]}
        try:
            diagnostic.update(self.foreground())
        except LabFailure:
            diagnostic["foreground"] = "unavailable"
        system = [node for node in nodes if node.get("package") in SYSTEM_PACKAGES]
        diagnostic["system_packages"] = sorted({node["package"] for node in system})
        diagnostic["system_labels"] = [name for name in SYSTEM_LABELS if find_label(system, name)]
        diagnostic["system_ids"] = sorted({node.get("resource-id", "").split("/")[-1] for node in system} & SYSTEM_IDS)
        diagnostic["anr"] = any(re.search(r"isn't responding|is not responding", label(node), re.IGNORECASE) for node in system)
        print("STOCK_FLCLASH_UI_TIMEOUT=" + json.dumps(diagnostic), flush=True)

    def wait_ui(self, condition, description, seconds=65):
        deadline = time.monotonic() + seconds
        latest = []
        waited = False
        while time.monotonic() < deadline:
            nodes = self.layout()
            if nodes:
                latest = nodes
            result = condition(nodes)
            if result:
                return result
            system = [node for node in nodes if node.get("package") in {"android", "com.android.systemui"}]
            wait = find_label(system, "Wait")
            if wait and not waited and any(re.search(r"isn't responding|is not responding", label(node), re.IGNORECASE)
                                          for node in system):
                self.tap(wait)
                waited = True
                print("STOCK_FLCLASH_ANDROID_ANR=WAIT", flush=True)
            time.sleep(0.5)
        self.report_ui(description, latest)
        raise LabFailure(f"Stock FlClash did not show {description}")

    def start_dashboard(self):
        version = self.shell("dumpsys", "package", FLCLASH)
        if not re.search(r"(?m)^\s*versionName=0\.8\.96\s*$", version):
            raise LabFailure("Installed FlClash is not version 0.8.96")

        def dismiss_first_launch_dialogs(nodes):
            stale_consent = find_label([node for node in nodes if node.get("package") == "com.android.vpndialogs"], "Cancel")
            if stale_consent:
                self.tap(stale_consent)
                return None
            if find_title(nodes, "Disclaimer"):
                agree = find_label(nodes, "Agree")
                if agree:
                    self.tap(agree)
                    print("STOCK_FLCLASH_DISCLAIMER=ACCEPTED", flush=True)
                return None
            if find_title(nodes, "Crash detected") or find_title(nodes, "Data Collection Notice"):
                confirm = find_label(nodes, "Confirm")
                if confirm:
                    self.tap(confirm)
                    notice = "CRASH_NOTICE" if find_title(nodes, "Crash detected") else "DATA_NOTICE"
                    print(f"STOCK_FLCLASH_{notice}=DISMISSED", flush=True)
                return None
            return find_tab(nodes, "Dashboard")

        for attempt in (1, 2):
            self.wake()
            if attempt == 2:
                self.shell("am", "force-stop", FLCLASH)
                print("STOCK_FLCLASH_STARTUP=RELAUNCH", flush=True)
            try:
                self.open(MAIN_ACTIVITY, "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER")
                self.wait_ui(dismiss_first_launch_dialogs, "the first-launch Dashboard tab", seconds=35)
                foreground = self.foreground()
                if not foreground["resumed_stock_main"] or foreground["keyguard"]:
                    self.report_ui("the resumed stock MainActivity", self.layout())
                    raise LabFailure("Android did not resume the stock FlClash MainActivity")
                print("STOCK_FLCLASH_DASHBOARD=OPEN", flush=True)
                return
            except LabFailure:
                if attempt == 2:
                    raise

    def confirm_subscription(self, asset):
        self.start_dashboard()
        uri = "flclash://install-config?url=" + quote(asset, safe="")
        self.open(MAIN_ACTIVITY, "-a", "android.intent.action.VIEW", "-d", uri)
        confirm = self.wait_ui(
            lambda nodes: find_label(nodes, "Confirm") if any(PROFILE in label(node) for node in nodes) else None,
            "the subscription confirmation",
        )
        self.tap(confirm)
        print("STOCK_FLCLASH_SUBSCRIPTION=CONFIRMED", flush=True)

    def wait_for_import(self):
        # The fresh guest has one import. Stock putProfile selects the first
        # profile after validation, and Dashboard only renders this button
        # when the profile list is non-empty.
        self.tap(self.wait_ui(lambda nodes: find_tab(nodes, "Dashboard"), "the Dashboard tab after import"))
        try:
            self.wait_ui(dashboard_vpn_button, "the Dashboard VPN button after profile validation")
        except LabFailure:
            self.report_import_errors()
            raise

    def report_import_errors(self):
        try:
            output = self.command("logcat", "-d", "-v", "raw", "-s", "flutter:V", "*:S")
        except LabFailure:
            return
        classes = {
            "download": r"getFileResponseForUrl error",
            "connection_refused": r"connection refused",
            "network_unreachable": r"network is unreachable|no route to host",
            "timeout": r"timed out|connection timeout",
            "http_status": r"badResponse|status code of [45]\d\d",
            "validation": r"Add Profile ===> .*?(?:yaml|parse|proxy|unmarshal|invalid)",
        }
        detected = [name for name, pattern in classes.items() if re.search(pattern, output, re.IGNORECASE)]
        print("STOCK_FLCLASH_IMPORT_ERRORS=" + json.dumps(detected), flush=True)

    def vpn_connected(self):
        dump = self.shell("dumpsys", "connectivity")
        return any(
            "NetworkAgentInfo" in line
            and ("Transports: VPN" in line or re.search(r"\bVPN[\s\[(]", line))
            and "DISCONNECTED" not in line
            for line in dump.splitlines()
        )

    def set_vpn(self, enabled):
        if self.vpn_connected() == enabled:
            return
        self.open(MAIN_ACTIVITY)
        self.tap(self.wait_ui(lambda nodes: find_tab(nodes, "Dashboard"), "the Dashboard tab"))
        self.tap(self.wait_ui(dashboard_vpn_button, "the Dashboard VPN button"))

        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            if self.vpn_connected() == enabled:
                return
            if enabled:
                consent = find_label([node for node in self.layout() if node.get("package") == "com.android.vpndialogs"], "OK")
                if consent:
                    self.tap(consent)
            time.sleep(0.5)
        self.report_ui("the requested Android VPN state", self.layout())
        raise LabFailure("Stock FlClash did not change the Android VPN state")

    def transfer(self, target, run, enabled, streams, length):
        self.open(PROBE + "/.ProbeActivity", "--es", "target", target, "--es", "run", run,
                  "--ez", "expect_vpn", str(enabled).lower(), "--ei", "streams", str(streams), "--ei", "bytes", str(length))
        deadline = time.monotonic() + 245
        while time.monotonic() < deadline:
            output = self.command("logcat", "-d", "-v", "raw", "-s", f"{TAG}:I", "*:S")
            for line in output.splitlines():
                if not line.startswith("{"):
                    continue
                row = json.loads(line)
                if row.get("run") == run:
                    return row
            time.sleep(0.6)
        raise LabFailure(f"The Android probe did not report a result for {run}")


class Fixture:
    def __init__(self, origin):
        self.client = build_opener(ProxyHandler({}))
        self.origin = origin.rstrip("/")

    def status(self, run):
        with self.client.open(self.origin + "/status?" + urlencode({"run": run}), timeout=5) as response:
            return json.load(response)

    def await_profile(self):
        deadline = time.monotonic() + 30
        while True:
            status = self.status("profile-import")
            if status["profile_served"] or time.monotonic() >= deadline:
                return {key: status[key] for key in ("profile_requests", "profile_served", "profile_official_ua")}
            time.sleep(0.3)

    def await_receiver(self, run, source, expected_bytes):
        deadline = time.monotonic() + 6
        while True:
            status = self.status(run)
            tally = status["sources"].get(source, {})
            if tally.get("download_bytes", 0) >= expected_bytes or time.monotonic() >= deadline:
                return status
            time.sleep(0.2)


def verify(row, before, after, run, enabled, streams, length, direct_source, vpn_source):
    if row.get("status") != "ok":
        error = row.get("error", "UnknownError")
        safe_error = error if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,80}", error) else "UnknownError"
        raise LabFailure(f"Android probe failed for {run} ({safe_error})")
    expected_source = vpn_source if enabled else direct_source
    source = after["sources"].get(expected_source, {})
    total = streams * length
    if not (row.get("vpn") is enabled and row.get("source") == expected_source
            and row.get("streams") == streams and row.get("bytes_per_stream") == length
            and len(after["sources"]) == 1 and source.get("identity", 0) >= 1):
        raise LabFailure(f"Android network ownership and fixture source did not agree for {run}")
    for direction in ("download", "upload"):
        rate = row[f"{direction}_mbps"]
        if (source.get(f"{direction}_requests") != streams or source.get(f"{direction}_bytes") != total
                or row[f"{direction}_bytes"] != total or not math.isfinite(rate) or rate <= 0):
            raise LabFailure(f"{direction} receiver proof failed for {run}")
    rx = after["peer_rx"] - before["peer_rx"]
    tx = after["peer_tx"] - before["peer_tx"]
    if enabled and (after["handshake"] <= 0 or min(rx, tx) < total):
        raise LabFailure(f"WireGuard peer transfer counters did not corroborate {run}")
    return {"route": "vpn" if enabled else "direct", "streams": streams, "bytes_per_direction": total,
            "download_mbps": row["download_mbps"], "upload_mbps": row["upload_mbps"],
            "download_ms": row["download_ms_from_first_data"], "upload_ms": row["upload_ms_from_first_data"],
            "wireguard_rx_bytes": rx, "wireguard_tx_bytes": tx}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", required=True)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--alias-file", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=2, choices=range(1, 6))
    parser.add_argument("--streams", type=int, default=1, choices=range(1, 5))
    parser.add_argument("--bytes", type=int, default=1048576)
    parser.add_argument("--target", default="http://198.51.100.42:18082")
    parser.add_argument("--fixture-origin", default="http://127.0.0.1:18081")
    parser.add_argument("--direct-source", default="198.51.100.42")
    parser.add_argument("--vpn-source", default="10.77.0.2")
    args = parser.parse_args()
    if not 0 < args.bytes <= 32 * 1024 * 1024:
        parser.error("--bytes must be between 1 and 33554432 per stream")

    alias = args.alias_file.read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{32}", alias):
        raise LabFailure("Invalid one-use subscription alias")
    android = Android(args.adb, args.serial)
    fixture = Fixture(args.fixture_origin)
    android.confirm_subscription(f"http://127.0.0.1:18081/{alias}/{PROFILE}")
    receipt = fixture.await_profile()
    print("STOCK_FLCLASH_SUBSCRIPTION_HTTP=" + json.dumps(receipt), flush=True)
    if not (receipt["profile_served"] and receipt["profile_official_ua"]):
        android.report_import_errors()
        raise LabFailure("The fixture did not serve the subscription to the official FlClash user agent")
    android.wait_for_import()
    print("STOCK_FLCLASH_PROFILE_IMPORT=PASS", flush=True)
    rows = []
    try:
        for round_id in range(1, args.rounds + 1):
            for enabled in (False, True) if round_id % 2 else (True, False):
                run = f"round-{round_id}-{'vpn' if enabled else 'direct'}"
                android.set_vpn(enabled)
                before = fixture.status(run)
                observed = android.transfer(args.target, run, enabled, args.streams, args.bytes)
                source = args.vpn_source if enabled else args.direct_source
                after = fixture.await_receiver(run, source, args.streams * args.bytes) if observed.get("status") == "ok" else before
                row = verify(observed, before, after, run, enabled, args.streams, args.bytes,
                             args.direct_source, args.vpn_source)
                rows.append(row)
                print("STOCK_FLCLASH_ANDROID_SAMPLE=" + json.dumps({"round": round_id, **row}), flush=True)
    finally:
        if android.vpn_connected():
            android.set_vpn(False)

    summary = {}
    for direction in ("download", "upload"):
        direct, vpn = [statistics.median(row[f"{direction}_mbps"] for row in rows if row["route"] == route)
                       for route in ("direct", "vpn")]
        summary[direction] = {"direct_mbps": round(direct, 2), "vpn_mbps": round(vpn, 2),
                              "vpn_percent_of_direct": round(100 * vpn / direct, 1)}
    print("STOCK_FLCLASH_ANDROID_SUMMARY=" + json.dumps(summary), flush=True)


if __name__ == "__main__":
    try:
        main()
    except LabFailure as exc:
        sys.exit(str(exc))

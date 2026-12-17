"""Check the issued and FlClash v0.9.5 desktop TUN settings on a disposable Windows runner."""
from copy import deepcopy
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import time

DEVICE = "FlClashCloudTest"
APP_DEVICE = "FlClashCloudMips"
# FlClash v0.9.5 (deba70d8), lib/models/clash_config.dart: privateRouteAddress.
PRIVATE_ROUTES = (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
    "fc00::/7", "fe80::/10", "ff00::/8",
)


def desktop_profile(profile):
    """Model the relevant fresh app settings after enabling TUN, using an isolated device."""
    # lib/common/task.dart: inboundConfigOf and _makeRealProfileTask. No picked
    # overrides: keep issued DNS, hosts, strict-route, IPv6, TCP and outbound settings.
    app = deepcopy(profile)
    app.update({
        "mode": "rule", "mixed-port": 7890, "port": 0, "socks-port": 0,
        "redir-port": 0, "tproxy-port": 0, "allow-lan": False,
        "authentication": [], "skip-auth-prefixes": [], "interface-name": "",
        "find-process-mode": "strict", "log-level": "error", "routing-mark": 0,
        "keep-alive-interval": 30, "keep-alive-idle": 15, "disable-keep-alive": False,
    })
    app.setdefault("profile", {})["store-selected"] = False
    # TunExt.coreJson does not apply Android's MTU or congestion controller.
    # NetworkSetting.bypassPrivateRoute defaults to true on desktop.
    tun = app["tun"]
    tun.update({
        "enable": True, "device": APP_DEVICE, "stack": "mips", "dns-hijack": ["any:53"],
        "auto-route": True, "auto-detect-interface": True,
        "route-exclude-address": [*tun.get("route-exclude-address", []), *PRIVATE_ROUTES],
    })
    return app


def selected_route():
    # Find-NetRoute returns both an address and a route. Only the latter
    # identifies the selected route before, during and after each run.
    command = """
    $route = @(Find-NetRoute -RemoteIPAddress 1.1.1.1 -ErrorAction Stop | Where-Object DestinationPrefix)
    if ($route.Count -eq 0) { exit 2 }
    if ($route.Count -ne 1) { exit 3 }
    $r = $route[0]
    Write-Output "$($r.InterfaceAlias)|$($r.InterfaceIndex)|$($r.DestinationPrefix)|$($r.NextHop)"
    """
    try:
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                                capture_output=True, text=True, timeout=8)
    except subprocess.TimeoutExpired:
        return None, "ROUTE_TIMEOUT"
    except (OSError, UnicodeError):
        return None, "ROUTE_COMMAND"
    if result.returncode:
        return None, {2: "NO_ROUTE", 3: "AMBIGUOUS_ROUTE"}.get(result.returncode, "ROUTE_COMMAND")
    route = result.stdout.strip().split("|")
    try:
        alias, index, prefix, hop = route
        IPv4Address(hop)  # Includes on-link routes with the next hop 0.0.0.0.
        if (alias.strip() and len(result.stdout.strip().splitlines()) == 1 and int(index) > 0
                and IPv4Address("1.1.1.1") in IPv4Network(prefix)):
            return route, None
    except ValueError:
        pass
    return None, "INVALID_ROUTE"


def mixed_open():
    try:
        with socket.create_connection(("127.0.0.1", 7890), timeout=0.5):
            return True
    except OSError:
        return False


def wait_for_baseline(label):
    # The first NetTCPIP query can be slow and the preceding proxy-only
    # probe just released 7890. Recheck both before starting any TUN.
    for attempt in range(3):
        baseline, failure = selected_route()
        if baseline:
            if baseline[0].casefold() in (DEVICE.casefold(), APP_DEVICE.casefold()):
                raise RuntimeError(f"WINDOWS_TUN_{label}BASELINE_STALE_DEVICE")
            if not mixed_open():
                return baseline
            failure = "MIXED_PORT_BUSY"
        if attempt < 2:
            print(f"WINDOWS_TUN_{label}BASELINE_RETRY={failure}", flush=True)
            time.sleep(0.5)
    raise RuntimeError(f"WINDOWS_TUN_{label}BASELINE_{failure}")


def wait_for_route(process, device):
    deadline = time.monotonic() + 16
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        route, _ = selected_route()
        if route and route[0] == device and mixed_open():
            return True
        time.sleep(0.4)
    return False


def stop_tun(process, baseline):
    # A targeted Ctrl+Break lets the Go core close its Wintun adapter and
    # flush the DNS cache. A noninteractive runner may lack a console.
    if process.poll() is None:
        if os.name == "nt":
            try:
                process.send_signal(signal.CTRL_BREAK_EVENT)
                process.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    deadline = time.monotonic() + 16
    while time.monotonic() < deadline:
        route, _ = selected_route()
        if route == baseline and not mixed_open():
            return
        time.sleep(0.4)
    raise RuntimeError("WINDOWS_TUN_NOT_RESTORED")


def check_https(name, url, proxy_args, exits):
    try:
        result = subprocess.run(["curl.exe", "--disable", "--silent", "--fail",
                                 "--connect-timeout", "7", "--max-time", "10",
                                 *proxy_args, url], capture_output=True, text=True, timeout=13)
    except subprocess.TimeoutExpired:
        print(f"WINDOWS_TUN_{name}=TIMEOUT", flush=True)
        return False
    addresses = re.findall(r"(?m)^ip=(\S+)$", result.stdout)
    passed = result.returncode == 0 and len(addresses) == 1 and addresses[0] in exits
    detail = "PASS" if passed else f"CURL_{result.returncode}" if result.returncode else "UNEXPECTED_EXIT"
    print(f"WINDOWS_TUN_{name}={detail}", flush=True)
    return passed


def run_scenario(binary, profile, expected_exit, label):
    device = profile["tun"]["device"]
    baseline = wait_for_baseline(label)
    with tempfile.TemporaryDirectory(prefix="flclash-windows-tun-") as directory:
        config = Path(directory) / "profile.yaml"
        config.write_text(json.dumps(profile), encoding="utf-8")
        process = subprocess.Popen([binary, "-d", directory, "-f", str(config)],
                                   creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            if not wait_for_route(process, device):
                print(f"WINDOWS_TUN_{label}ROUTE_SELECTED=FAIL", flush=True)
                return False
            print(f"WINDOWS_TUN_{label}ROUTE_SELECTED=PASS", flush=True)
            numeric = "https://1.1.1.1/cdn-cgi/trace"
            hostname = "https://www.cloudflare.com/cdn-cgi/trace"
            proxy = ["--proxy", "http://127.0.0.1:7890", "--noproxy", ""]
            transparent = ["--noproxy", "*"]
            exits = {expected_exit}
            dual_stack = exits | {"2603:c020:c015:8100::10"} if profile.get("ipv6") else exits
            passed = all([
                check_https(label + "MIXED_NUMERIC", numeric, proxy, exits),
                check_https(label + "MIXED_DNS", hostname, proxy, dual_stack),
                check_https(label + "TRANSPARENT_NUMERIC", numeric, transparent, exits),
                check_https(label + "TRANSPARENT_DNS", hostname, transparent, dual_stack),
            ])
            return passed and process.poll() is None
        finally:
            stop_tun(process, baseline)
            print(f"WINDOWS_TUN_{label}RESTORED=PASS", flush=True)


def probe_tun(binary, profile, expected_backup):
    raw = deepcopy(profile)
    raw["tun"].update({"enable": True, "device": DEVICE})
    # Run both even if one fails its exit checks. A cleanup failure aborts
    # before another process can use the same port or WireGuard identity.
    issued = run_scenario(binary, raw, expected_backup, "")
    app = run_scenario(binary, desktop_profile(profile), expected_backup, "APP_MIPS_")
    return issued and app

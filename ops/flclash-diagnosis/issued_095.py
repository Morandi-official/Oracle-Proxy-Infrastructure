"""Bounded HTTPS goodput through real fixed test FlClash v0.9.5 subscriptions."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
from urllib.parse import urlsplit

from giant import public_address
from issued_profile import BASE, download_profile, probe, probe_tun
from test_account import issued_profile, main
from throughput import DIRECT, HOST, PROXY, running_core, transfer, verify_exit
from wg_continuity import check_continuity


MOBILE_SELECTION = {"type": "url-test", "interval": 8, "timeout": 4500, "tolerance": 650}
MOBILE_GROUP = {
    "name": "Mobile Auto", "type": "fallback", "proxies": ["Proxy UDP", "WireGuard", "Hysteria2"],
    "url": "https://www.gstatic.com/generate_204", "interval": 5, "timeout": 3600,
    "hidden": True, "lazy": True, "max-failed-times": 2, "empty-fallback": "REJECT",
}


def wave(address, route, upload):
    # One wall clock includes setup, TLS and the slowest stream. Never sum
    # unrelated curl rates or count partial files towards the result.
    count, size = 6, 4
    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=count) as pool:
        tasks = [pool.submit(transfer, address, route, upload=upload,
                             limit_rate="4M", amount_mib=size) for _ in range(count)]
        rows = [task.result() for task in tasks]
    elapsed = time.monotonic() - start
    if any(row["status"] != "complete" for row in rows):
        return "INCOMPLETE"
    return f"{count * size * 2**20 * 8 / elapsed / 1e6:.2f}"


def validate_automatic(profile, expected, port, *, android=False):
    admin_host = urlsplit(BASE).hostname
    route = "Mobile Auto" if android else "Proxy UDP"
    if (profile["rules"] != [f"DOMAIN,{admin_host},DIRECT", f"MATCH,{route}"]
            or profile["hosts"].get(admin_host) != expected or profile["mode"] != "rule"
            or profile["allow-lan"] is not False or profile["bind-address"] != "127.0.0.1"
            or profile["mixed-port"] != 7890 or profile["tun"]["enable"] is not True):
        raise RuntimeError("UNEXPECTED_AUTOMATIC_ROUTING")
    # The dedicated test account is not rate-limited and uses the single public ingress.
    # A WireGuard-only response is safe for users but cannot verify this relay.
    if len(profile["proxies"]) != 2:
        raise RuntimeError("AUTOMATIC_TRANSPORTS_UNAVAILABLE")
    hy, wg = profile["proxies"]
    if ((hy["type"], hy["name"], hy["server"], hy["port"]) != ("hysteria2", "Hysteria2", expected, 8443)
            or (wg["type"], wg["name"], wg["server"], wg["port"]) != ("wireguard", "WireGuard", expected, port)):
        raise RuntimeError("UNEXPECTED_ENDPOINT")
    if (hy["skip-cert-verify"] is not False or hy["sni"] != "oracle-flclash-relay.invalid"
            or not re.fullmatch("[0-9a-f]{64}", hy["fingerprint"])):
        raise RuntimeError("UNEXPECTED_TLS_SETTINGS")
    if ({"up", "down"} & hy.keys() or profile.get("tcp-concurrent") is not True
            or wg.get("ip-stack") != {"mode": "mips", "congestion-controller": "bbr"}):
        raise RuntimeError("UNEXPECTED_AUTOMATIC_PACING")
    if not android and ("handshake-timeout" in hy or wg.get("mtu") != 1280):
        raise RuntimeError("UNEXPECTED_WINDOWS_TRANSPORT")
    if wg.get("ip-version") != ("ipv4-prefer" if wg.get("ipv6") else None):
        raise RuntimeError("UNEXPECTED_WG_ADDRESS_PREFERENCE")
    if wg.get("dialer-proxy") != "DIRECT" or "dialer-proxy" in hy:
        raise RuntimeError("UNEXPECTED_CARRIER_DIALER")
    # Only the subscription origin and the DoH bootstrap may be pinned.
    # This also excludes wildcard hosts that would bypass either DNS probe.
    if profile["hosts"].keys() - {admin_host, "dns.google"} or wg.get("remote-dns-resolve") is not True:
        raise RuntimeError("UNEXPECTED_PROBE_DNS_BYPASS")
    groups = [{
        "name": "Proxy UDP", "type": "fallback", "proxies": ["Hysteria2", "WireGuard"],
        "url": "https://www.cloudflare.com/cdn-cgi/trace", "interval": 10, "timeout": 5000,
        "lazy": False, "max-failed-times": 2, "empty-fallback": "REJECT",
    }]
    if android:
        groups[0].update(MOBILE_SELECTION)
        groups.append(MOBILE_GROUP)
    if profile["proxy-groups"] != groups:
        raise RuntimeError("UNEXPECTED_AUTOMATIC_FALLBACK")


def _isolated(profile, index):
    # Keep the original credentials and the admin-origin rule. Neither a
    # second group nor its other transport may rescue a failed single path.
    trial = deepcopy(profile)
    node = trial["proxies"][index]
    trial["proxies"] = [node]
    trial["proxy-groups"] = trial["proxy-groups"][:1]
    trial["proxy-groups"][0]["proxies"] = [node["name"]]
    trial["rules"][-1] = "MATCH,Proxy UDP"
    return trial


def profiles(url, identity, expected, port):
    parts = urlsplit(url)
    if parts.query != "transport=auto":
        raise RuntimeError("UNEXPECTED_LINK")
    base = parts._replace(query="").geturl()

    def get(platform):
        profile = download_profile(base, identity, options={"transport": "auto"},
                                   user_agent=f"FlClash/v0.9.5 clash-verge Platform/{platform}")
        validate_automatic(profile, expected, port, android=platform == "android")
        return profile

    automatic = get("windows")
    android = get("android")
    # Derive the only acceptable mobile changes from the Windows response.
    # Compare JSON types too (Python otherwise equates true with 1).
    reference = deepcopy(automatic)
    hy, wg = reference["proxies"]
    hy["handshake-timeout"] = 5
    if not wg.get("ipv6") and wg.get("allowed-ips") == ["0.0.0.0/0"]:
        wg["mtu"] = 1200
    reference["proxy-groups"][0].update(MOBILE_SELECTION)
    reference["proxy-groups"].append(MOBILE_GROUP)
    reference["rules"][-1] = "MATCH,Mobile Auto"
    if json.dumps(reference, sort_keys=True) != json.dumps(android, sort_keys=True):
        raise RuntimeError("DISTINCT_AUTOMATIC_PROFILES")
    automatic["tun"]["enable"] = android["tun"]["enable"] = False
    yield "AUTO_BOTH", automatic
    mode = os.environ.get("TRIAL")
    if mode in ("compare", "verify"):
        yield "HY2_ONLY", _isolated(automatic, 0)
        yield "WG_ONLY", _isolated(automatic, 1)
        yield "ANDROID_AUTO", android
    if mode == "verify":
        yield "ANDROID_HY2_ONLY", _isolated(android, 0)
        yield "ANDROID_WG_ONLY", _isolated(android, 1)


def verify_profile(admin, profile_id, expected_exit, listen_port):
    """Exercise the current automatic link and both of its transports on the fixed test peer."""
    binary = str(Path(sys.argv[1]).resolve())
    with issued_profile(admin, profile_id, automatic=True) as (url, identity):
        trials = dict(profiles(url, identity, expected_exit, listen_port))
        args = {expected_exit}, "2603:c020:c015:8100::10"
        failures = []
        started = int(time.time())
        # One core at a time: each platform uses the same fixed peer and bearer.
        for label, profile in trials.items():
            if not probe(binary, profile, *args, scenario=label):
                failures.append(label)
                print(f"ISSUED_095_{label}=FAIL", flush=True)
        # Only this runner sees the outage. A loopback UDP sink cannot
        # complete QUIC, and .invalid cannot satisfy the first HTTPS test.
        # A working second check must select the real fixed WireGuard peer.
        mobile = deepcopy(trials["ANDROID_AUTO"])
        print(f"ANDROID_WG_MTU={mobile['proxies'][1]['mtu']}", flush=True)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink:
            sink.bind(("127.0.0.1", 0))
            mobile["proxies"][0].update(server="127.0.0.1", port=sink.getsockname()[1])
            mobile["proxy-groups"][0]["url"] = "https://unavailable.invalid/"
            if not probe(binary, mobile, *args, scenario="ANDROID_FAILOVER"):
                failures.append("ANDROID_FAILOVER")
            # Reproduce an inner selector stuck on a failed WireGuard path.
            # Only a separate reference to the existing relay can recover.
            reverse = deepcopy(trials["ANDROID_AUTO"])
            reverse["proxies"][1].update(server="127.0.0.1", port=sink.getsockname()[1])
            reverse["proxy-groups"][0]["proxies"] = ["WireGuard"]
            if not probe(binary, reverse, *args, scenario="ANDROID_WG_FAILOVER"):
                failures.append("ANDROID_WG_FAILOVER")
        # A previous run leaves a timestamp on this fixed peer. Require a
        # handshake from this run before reporting WireGuard as working.
        for _ in range(8):
            rows = admin.api("/api/flclash")["profiles"]
            if any(row["id"] == identity and type(row.get("last_used_at")) is int
                   and started - 5 <= row["last_used_at"] <= time.time() + 5 for row in rows):
                print("ISSUED_095_RECENT_WG_HANDSHAKE=PASS", flush=True)
                break
            time.sleep(2)
        else:
            failures.append("STALE_HANDSHAKE")
        backup = deepcopy(trials["WG_ONLY"])
        resolvers = ["https://127.0.0.1:1/dns-query", "https://dns.google/dns-query"]
        backup["dns"].update({"nameserver": resolvers, "proxy-server-nameserver": resolvers})
        backup["proxies"][0]["dns"] = resolvers
        if not probe(binary, backup, *args, scenario="DOH_SECONDARY"):
            failures.append("DOH_SECONDARY")
        windows = os.environ.get("TEST_FLCLASH_WINDOWS_TUN") == "1"
        if windows:
            if not probe_tun(binary, deepcopy(trials["AUTO_BOTH"]), expected_exit):
                failures.append("WINDOWS_TUN")
        if failures:
            raise RuntimeError("ISSUED_095_FAILED_" + "_".join(failures))
        if os.environ.get("WG_CONTINUITY") == "1":
            if windows:
                print("WINDOWS_TUN_WG_ONLY=START", flush=True)
                if not probe_tun(binary, deepcopy(trials["WG_ONLY"]), expected_exit):
                    raise RuntimeError("ISSUED_095_FAILED_WINDOWS_WG_TUN")
                print("WINDOWS_TUN_WG_ONLY=PASS", flush=True)
            else:
                check_continuity(binary, trials["ANDROID_WG_ONLY"], expected_exit, admin, identity)
        print("PRODUCTION_AUTOMATIC_095_AND_FALLBACK=PASS", flush=True)


def measure(admin, profile_id, expected_exit, listen_port):
    address = public_address(HOST, 443)
    if str(verify_exit(address, DIRECT)) == expected_exit:
        raise RuntimeError("ORIGIN_CONTROL_INVALID")
    failed = False

    def report(label, route):
        nonlocal failed
        down, up = wave(address, route, False), wave(address, route, True)
        print(f"GOODPUT_095={label} DOWN_MBPS={down} UP_MBPS={up}", flush=True)
        failed |= "INCOMPLETE" in (down, up)

    report("DIRECT", DIRECT)
    with issued_profile(admin, profile_id, automatic=True) as (url, identity):
        for label, profile in profiles(url, identity, expected_exit, listen_port):
            with running_core(str(Path(sys.argv[1]).resolve()), profile):
                time.sleep(.5)
                verify_exit(address, PROXY, expected_exit)
                print(f"ORACLE_EXIT_095={label} PASS", flush=True)
                report(label, PROXY)
    if failed:
        raise RuntimeError("PARTIAL_TRANSFERS")


if __name__ == "__main__":
    try:
        if os.environ.get("TRIAL") == "verify":
            main(verify_profile)
        else:
            main(measure)
    except Exception as error:
        code = str(error)
        if not isinstance(error, RuntimeError) or not re.fullmatch("[A-Z0-9_]{1,80}", code):
            code = type(error).__name__
        sys.exit("MEASURE_095_ERROR=" + code)

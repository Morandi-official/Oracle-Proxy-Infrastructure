"""Bounded HTTPS goodput through real fixed test FlClash v0.9.5 subscriptions."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit

from giant import public_address
from issued_profile import BASE, download_profile, probe, probe_tun
from test_account import issued_profile, main
from throughput import DIRECT, HOST, PROXY, running_core, transfer, verify_exit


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


def validate_automatic(profile, expected, port):
    admin_host = urlsplit(BASE).hostname
    if (profile["rules"] != [f"DOMAIN,{admin_host},DIRECT", "MATCH,Proxy UDP"]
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
    if "www.cloudflare.com" in profile["hosts"] or wg.get("remote-dns-resolve") is not True:
        raise RuntimeError("UNEXPECTED_PROBE_DNS_BYPASS")
    if profile["proxy-groups"] != [{
        "name": "Proxy UDP", "type": "fallback", "proxies": ["Hysteria2", "WireGuard"],
        "url": "https://www.cloudflare.com/cdn-cgi/trace", "interval": 10, "timeout": 5000,
        "lazy": False, "max-failed-times": 2, "empty-fallback": "REJECT",
    }]:
        raise RuntimeError("UNEXPECTED_AUTOMATIC_FALLBACK")


def profiles(url, identity, expected, port):
    parts = urlsplit(url)
    if parts.query != "transport=auto":
        raise RuntimeError("UNEXPECTED_LINK")
    base = parts._replace(query="").geturl()

    def get(platform):
        profile = download_profile(base, identity, options={"transport": "auto"},
                                   user_agent=f"FlClash/v0.9.5 clash-verge Platform/{platform}")
        validate_automatic(profile, expected, port)
        return profile

    automatic = get("windows")
    if automatic != get("android"):
        raise RuntimeError("DISTINCT_AUTOMATIC_PROFILES")
    automatic["tun"]["enable"] = False
    yield "AUTO_BOTH", automatic
    if os.environ.get("TRIAL") in ("compare", "verify"):
        # Isolate each issued transport locally, without a second subscription.
        for index, label in enumerate(("HY2_ONLY", "WG_ONLY")):
            trial = deepcopy(automatic)
            node = trial["proxies"][index]
            trial["proxies"] = [node]
            trial["proxy-groups"][0]["proxies"] = [node["name"]]
            yield label, trial


def verify_profile(admin, profile_id, expected_exit, listen_port):
    """Exercise the current automatic link and both of its transports on the fixed test peer."""
    binary = str(Path(sys.argv[1]).resolve())
    with issued_profile(admin, profile_id, automatic=True) as (url, identity):
        trials = dict(profiles(url, identity, expected_exit, listen_port))
        args = {expected_exit}, "2603:c020:c015:8100::10"
        failures = []
        started = int(time.time())
        for label in ("AUTO_BOTH", "HY2_ONLY", "WG_ONLY"):
            if not probe(binary, trials[label], *args, scenario=label):
                failures.append(label)
                print(f"ISSUED_095_{label}=FAIL", flush=True)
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
        if os.environ.get("TEST_FLCLASH_WINDOWS_TUN") == "1":
            if not probe_tun(binary, deepcopy(trials["AUTO_BOTH"]), expected_exit):
                failures.append("WINDOWS_TUN")
        if failures:
            raise RuntimeError("ISSUED_095_FAILED_" + "_".join(failures))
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

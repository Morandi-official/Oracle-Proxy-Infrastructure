"""Bounded HTTPS goodput through real temporary FlClash v0.9.5 subscriptions."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit

from giant import public_address
from issued_profile import download_profile, issued_profile, main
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


def profiles(admin, url, identity, expected, port):
    link = admin.api("/api/flclash/" + identity, {"action": "hysteria2-link"})["url"]
    parts = urlsplit(link)
    if parts.query != "transport=hysteria2":
        raise RuntimeError("UNEXPECTED_LINK")
    relay = parts._replace(query="").geturl()

    def get(platform, hy=False, **options):
        if hy:
            options["transport"] = "hysteria2"
        profile = download_profile(relay if hy else url, identity, options=options,
                                   user_agent=f"FlClash/v0.9.5 clash-verge Platform/{platform}")
        node, = profile["proxies"]
        if (node["server"] != expected or node["port"] != (8443 if hy else port)
                or node["type"] != ("hysteria2" if hy else "wireguard")
                or profile["rules"][-1] != "MATCH,Proxy UDP"):
            raise RuntimeError("UNEXPECTED_ENDPOINT")
        if hy and (node["skip-cert-verify"] is not False
                   or not re.fullmatch("[0-9a-f]{64}", node["fingerprint"])):
            raise RuntimeError("UNEXPECTED_TLS_SETTINGS")
        profile["tun"]["enable"] = False
        return profile

    fixed = get("windows", True)
    if os.environ.get("TRIAL") == "compare":
        for rate in (56, 60):
            trial = deepcopy(fixed)
            trial["proxies"][0].update(up=f"{rate} Mbps", down=f"{rate} Mbps")
            yield f"HY2_TRIAL_{rate}", trial
        yield "HY2_WINDOWS", fixed
        yield "HY2_ADAPTIVE", get("android", True, tuning="adaptive")
    else:
        wg = get("android")
        if get("windows") != wg:
            raise RuntimeError("DISTINCT_WIREGUARD_PROFILES")
        yield "WG_BOTH", wg
        if (fixed != get("android", True)
                or any(fixed["proxies"][0].get(key) != "59 Mbps" for key in ("up", "down"))):
            raise RuntimeError("UNEXPECTED_BALANCED_PROFILE")
        yield "HY2_BALANCED_BOTH", fixed
        yield "HY2_MOBILE", get("android", True, tuning="mobile")
        fast = get("android", True, tuning="throughput")
        if (fast != get("windows", True, tuning="throughput")
                or any(fast["proxies"][0].get(key) != "72 Mbps" for key in ("up", "down"))):
            raise RuntimeError("UNEXPECTED_THROUGHPUT_PROFILE")
        yield "HY2_THROUGHPUT_BOTH", fast


def measure(admin, account_id, expected_exit, listen_port):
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
    with issued_profile(admin, account_id) as (url, identity):
        for label, profile in profiles(admin, url, identity, expected_exit, listen_port):
            with running_core(str(Path(sys.argv[1]).resolve()), profile):
                time.sleep(.5)
                verify_exit(address, PROXY, expected_exit)
                print(f"ORACLE_EXIT_095={label} PASS", flush=True)
                report(label, PROXY)
    if failed:
        raise RuntimeError("PARTIAL_TRANSFERS")


if __name__ == "__main__":
    try:
        main(measure, quota_bytes=320 * 2**20, primary_only=True)
    except Exception as error:
        code = str(error)
        if not isinstance(error, RuntimeError) or not re.fullmatch("[A-Z0-9_]{1,80}", code):
            code = type(error).__name__
        sys.exit("MEASURE_095_ERROR=" + code)

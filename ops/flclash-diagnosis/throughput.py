"""Interleave production FlClash throughput controls on a disposable runner."""
from contextlib import contextmanager
from copy import deepcopy
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import statistics
import subprocess
import sys
import tempfile
import time

from issued_profile import ANDROID_USER_AGENT, download_profile, issued_profile, main

HOST = "lon.speedtest.clouvider.net"
ORIGIN = "https://" + HOST + "/backend/"
DOWNLOAD_MIB = 8
DOWNLOAD = DOWNLOAD_MIB * 1024 * 1024
UPLOAD = 4 * 1024 * 1024
PROXY = ["--socks5", "127.0.0.1:7890", "--noproxy", ""]
DIRECT = ["--noproxy", "*"]


def curl_args(address, route):
    return [
        "curl", "-q", "--proto", "=https", "--http1.1",
        "--silent", "--show-error", "--fail", "--connect-timeout", "6",
        "--resolve", f"{HOST}:443:{address}", "-H", "Accept-Encoding: identity", *route,
    ]


def verify_exit(address, route, expected=None):
    response = subprocess.run(
        [*curl_args(address, route), "--max-time", "10", "--max-filesize", "1024", ORIGIN + "getIP.php"],
        capture_output=True, timeout=12,
    )
    if response.returncode or len(response.stdout) > 1024:
        raise RuntimeError("FIXED_ORIGIN_EXIT_PROOF_FAILED")
    observed = ipaddress.IPv4Address(json.loads(response.stdout)["processedString"].strip())
    if not observed.is_global or (expected is not None and str(observed) != expected):
        raise RuntimeError("FIXED_ORIGIN_WRONG_EGRESS")
    return observed


def transfer(address, route, *, upload, limit_rate="8M", amount_mib=None):
    expected = UPLOAD if upload else DOWNLOAD
    if amount_mib is not None:
        expected = amount_mib * 1024 * 1024
    tail = [
        "--limit-rate", limit_rate, "--max-time", "20", "--write-out", "%{json}", "--output", os.devnull,
    ]
    if upload:
        tail += [
            "--max-filesize", "8192", "-H", "Expect:", "-H", "Content-Type: application/octet-stream",
            "--data-binary", "@-", ORIGIN + "empty.php",
        ]
    else:
        tail += ["--max-filesize", str(expected), ORIGIN + f"garbage.php?ckSize={expected // (1024 * 1024)}"]
    result = subprocess.run(
        [*curl_args(address, route), *tail], input=bytes(expected) if upload else None,
        capture_output=True, timeout=23,
    )
    report = json.loads(result.stdout) if result.stdout else {}
    actual = report.get("size_upload" if upload else "size_download", 0)
    elapsed = report.get("time_total", 0)
    first_byte = report.get("time_starttransfer", 0)
    data_window = elapsed - report.get("time_pretransfer", 0) if upload else elapsed - first_byte
    complete = result.returncode == 0 and report.get("http_code") == 200 and actual == expected and data_window > 0
    return {
        "status": "complete" if complete else "incomplete",
        "curl_exit": result.returncode, "http": report.get("http_code"), "bytes": actual,
        "ttfb_ms": round(first_byte * 1000, 1), "total_ms": round(elapsed * 1000, 1),
        "data_mbps": round(expected * 8 / data_window / 1e6, 2) if complete else None,
        "end_to_end_mbps": round(expected * 8 / elapsed / 1e6, 2) if complete else None,
    }


@contextmanager
def running_core(binary, profile):
    with tempfile.TemporaryDirectory(prefix="flclash-throughput-") as folder:
        path = Path(folder) / "profile.yaml"
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as config:
            json.dump(profile, config)
        process = subprocess.Popen(
            [binary, "-d", folder, "-f", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("BENCHMARK_CORE_EXITED")
                try:
                    with socket.create_connection(("127.0.0.1", 7890), timeout=.2):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError("BENCHMARK_PROXY_UNAVAILABLE")
            yield
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def sample(address, route):
    return {direction: transfer(address, route, upload=direction == "up") for direction in ("down", "up")}


def ipv4_trial(profile, mtu):
    variant = deepcopy(profile)
    node, = variant["proxies"]
    node.pop("ipv6", None)
    node["allowed-ips"] = ["0.0.0.0/0"]
    node["mtu"] = mtu
    variant["ipv6"] = variant["dns"]["ipv6"] = False
    return variant


def measure(admin, account_id, expected_exit, listen_port):
    binary = str(Path(sys.argv[1]).resolve())
    addresses = socket.getaddrinfo(HOST, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
    address = next(ipaddress.IPv4Address(row[4][0]) for row in addresses if ipaddress.IPv4Address(row[4][0]).is_global)
    if str(verify_exit(address, DIRECT)) == expected_exit:
        raise RuntimeError("BENCHMARK_DIRECT_EXIT_EQUALS_ORACLE")
    print(f"FLCLASH_FIXED_ORIGIN={HOST};ADDRESS={address};RATE_CEILING_MBPS=67.1", flush=True)
    active = [user for user in admin.api("/api/control")["users"] if user.get("status") == "active"]
    print("FLCLASH_THROUGHPUT_ACCOUNT_RATE_COUNTS=" + json.dumps({
        key: sum(bool((user.get("rate") or {}).get(key)) for user in active)
        for key in ("download_bps", "upload_bps")
    }), flush=True)
    rows = {}
    with issued_profile(admin, account_id) as (url, profile_id):
        baseline = download_profile(url, profile_id, user_agent=ANDROID_USER_AGENT)
        node, = baseline["proxies"]
        guard = (
            f'AND,((IN-TYPE,TUN),(NETWORK,UDP),(IP-CIDR,{expected_exit}/32,no-resolve),'
            f'(DST-PORT,{listen_port}),(PROCESS-NAME,com.follow.clash)),DIRECT'
        )
        if baseline["rules"] != [guard, "MATCH,Proxy UDP"]:
            raise RuntimeError("BENCHMARK_ANDROID_FULL_TUNNEL_REQUIRED")
        if (node["server"], node["port"], node["mtu"]) != (expected_exit, listen_port, 1280):
            raise RuntimeError("BENCHMARK_ENDPOINT_OR_MTU_MISMATCH")
        baseline["tun"]["enable"] = False
        large = deepcopy(baseline)
        large["proxies"][0]["mtu"] = 1380
        trials = [
            ("direct", None), ("51820_current", baseline), ("51820_trial_1380", large),
            ("51820_ipv4_1280", ipv4_trial(baseline, 1280)),
            ("51820_ipv4_1200", ipv4_trial(baseline, 1200)),
        ]
        for round_index in range(3):
            for label, profile in trials[round_index:] + trials[:round_index]:
                try:
                    if profile is None:
                        results = sample(address, DIRECT)
                    else:
                        with running_core(binary, profile):
                            verify_exit(address, PROXY, expected_exit)
                            results = sample(address, PROXY)
                except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
                    category = str(error) if isinstance(error, RuntimeError) else type(error).__name__
                    results = {direction: {"data_mbps": None, "status": category} for direction in ("down", "up")}
                rows.setdefault(label, []).append(results)
                print("FLCLASH_THROUGHPUT_SAMPLE=" + json.dumps(
                    {"round": round_index + 1, "arm": label, **results}, sort_keys=True
                ), flush=True)
    validated = set()
    for label, samples in rows.items():
        summary = {}
        for direction in ("down", "up"):
            values = [row[direction]["data_mbps"] for row in samples if row[direction]["data_mbps"] is not None]
            summary[direction] = {"valid": len(values), "median": statistics.median(values) if values else None}
        print("FLCLASH_THROUGHPUT_SUMMARY=" + json.dumps({"arm": label, **summary}, sort_keys=True), flush=True)
        if all(direction["valid"] >= 2 for direction in summary.values()):
            validated.add(label)
    if not {"direct", "51820_current"} <= validated:
        raise RuntimeError("BENCHMARK_REFERENCE_SAMPLES_INCOMPLETE")


if __name__ == "__main__":
    try:
        # Twelve serial tunneled transfers per direction, 144 MiB of payload.
        main(measure, quota_bytes=192 * 1024 * 1024)
    except Exception as error:
        code = str(error)
        if not isinstance(error, RuntimeError) or not re.fullmatch(r"[A-Z0-9_]{1,80}", code):
            code = type(error).__name__
        print("FLCLASH_THROUGHPUT_ERROR=" + code, flush=True)
        sys.exit(1)

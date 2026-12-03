"""Compare the issued profile with a temporary WireGuard-only Hysteria2 relay."""

import base64
from contextlib import contextmanager
from copy import deepcopy
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import subprocess
import sys

from giant import HOST, PORT, public_address, sample
from issued_profile import ANDROID_USER_AGENT, download_profile, issued_profile, main
from throughput import HOST as EXIT_CHECK_HOST, PROXY, running_core, verify_exit


def verify_capacity(command):
    result = subprocess.run(command, input='{"inspect_capacity":true}\n', capture_output=True, text=True, timeout=45)
    try:
        receipt = json.loads(result.stdout)
        if (result.returncode or receipt["status"] != "CAPACITY" or type(receipt["free_ipv4"]) is not int
                or type(receipt["reserved_device_rows"]) is not int
                or not all(type(prefix) is int and 16 <= prefix <= 30 for prefix in receipt["ipv4_prefix_lengths"])):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        for line in result.stdout[:4096].splitlines():
            if re.fullmatch(r"PRIVATE_RELAY_ERROR=[A-Z0-9_]{1,90}", line):
                print(line, flush=True)
        raise RuntimeError("PRIVATE_RELAY_CAPACITY_UNVERIFIED") from None
    print("PRIVATE_RELAY_CAPACITY=" + json.dumps({key: receipt[key] for key in (
        "free_ipv4", "ipv4_prefix_lengths", "reserved_device_rows", "retired_device_rows")
        if key in receipt}), flush=True)
    if receipt["free_ipv4"] < 1:
        raise RuntimeError("PRIVATE_RELAY_TUNNEL_IPV4_CAPACITY_EXHAUSTED")


@contextmanager
def relay(command, request, *, port=41829):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True) as child:
        ready = False
        try:
            print(json.dumps(request), file=child.stdin, flush=True)
            if not select.select([child.stdout], [], [], 100)[0]:
                raise RuntimeError("PRIVATE_RELAY_START_TIMEOUT")
            row = child.stdout.readline(2048)
            try:
                receipt = json.loads(row)
                ip = ipaddress.IPv4Address(receipt["gateway"])
                scope_verified = (ip.is_private and not ip.is_loopback and not ip.is_unspecified
                                  if port == 41829 else ip.is_global)
                if (receipt["status"] != "READY" or not scope_verified or receipt["port"] != port
                        or not re.fullmatch(r"[a-f0-9]{64}", receipt["fingerprint"])):
                    raise ValueError
            except (KeyError, TypeError, ValueError):
                if re.fullmatch(r"PRIVATE_RELAY_ERROR=[A-Z0-9_]{1,90}\n", row):
                    print(row, end="", flush=True)
                raise RuntimeError("PRIVATE_RELAY_READINESS_UNVERIFIED") from None
            ready = True
            yield receipt, child
        finally:
            child.stdin.close()
            try:
                rc = child.wait(timeout=20)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
                raise RuntimeError("PRIVATE_RELAY_RETIREMENT_UNCONFIRMED") from None
            if ready:
                if rc != 0 or child.stdout.readline(2048).strip() != "PRIVATE_RELAY_CLEANUP=PASS":
                    raise RuntimeError("PRIVATE_RELAY_RETIREMENT_UNCONFIRMED")
                print("PRIVATE_RELAY_CLEANUP=PASS", flush=True)
            else:
                for line in child.stdout.read(4096).splitlines():
                    if re.fullmatch(r"PRIVATE_RELAY_ERROR=[A-Z0-9_]{1,90}", line):
                        print(line, flush=True)
                for line in child.stderr.read(4096).splitlines():
                    if re.fullmatch(r"(?:RELAY_[A-Z0-9_]{1,90}|PROJECT_OPERATION_REJECTED_OR_UNAVAILABLE)", line):
                        print("PRIVATE_RELAY_REMOTE_ERROR=" + line, flush=True)


def profile_through_relay(baseline, password, receipt):
    profile = deepcopy(baseline)
    carrier, = profile["proxies"]
    carrier["name"] = "WireGuard carrier"
    profile["proxies"].append({
        "name": "Proxy UDP", "type": "hysteria2", "server": receipt["gateway"],
        "port": receipt["port"], "password": password, "sni": "oracle-flclash-relay.invalid",
        "fingerprint": receipt["fingerprint"], "skip-cert-verify": False, "dialer-proxy": carrier["name"],
    })
    profile["experimental"] = {"quic-go-disable-gso": True}
    return profile


def measure(admin, account_id, expected_exit, listen_port):
    binary = str(Path(sys.argv[1]).resolve())
    gateway_command = sys.argv[2:]
    address = public_address(HOST, PORT)
    exit_check = public_address(EXIT_CHECK_HOST, 443)
    if (str(address), str(exit_check)) != ("213.134.9.76", "5.180.211.133"):
        raise RuntimeError("PRIVATE_RELAY_REVIEWED_ORIGIN_CHANGED")
    with issued_profile(admin, account_id) as (url, profile_id):
        baseline = download_profile(url, profile_id, user_agent=ANDROID_USER_AGENT)
        node, = baseline["proxies"]
        if ((node["server"], node["port"], node["mtu"], node["type"]) != (expected_exit, listen_port, 1280, "wireguard")
                or baseline["rules"][-1:] != ["MATCH,Proxy UDP"]):
            raise RuntimeError("PRIVATE_RELAY_ISSUED_PROFILE_MISMATCH")
        baseline["tun"]["enable"] = False
        private_key = node["private-key"]
        if len(base64.b64decode(private_key, validate=True)) != 32:
            raise RuntimeError("PRIVATE_RELAY_PROBE_KEY_INVALID")
        public_key = subprocess.check_output(["wg", "pubkey"], input=private_key + "\n", text=True,
                                             stderr=subprocess.DEVNULL, timeout=5).strip()
        password = secrets.token_urlsafe(32)
        variants = {}
        request = {"account_id": account_id, "peer_public_key": public_key, "password": password}
        with relay(gateway_command, request) as (receipt, _):
            nested = profile_through_relay(baseline, password, receipt)
            for index, arms in enumerate(((baseline, nested), (nested, baseline)), 1):
                for profile in arms:
                    arm = "hysteria2_over_wireguard" if profile is nested else "wireguard"
                    with running_core(binary, profile):
                        verify_exit(exit_check, PROXY, expected_exit)
                        results = sample(address, proxy=True)
                    variants.setdefault(arm, []).append(results)
                    print("PRIVATE_RELAY_GIANT_SAMPLE=" + json.dumps({"arm": arm, "round": index, **results}), flush=True)
        if set(variants) != {"wireguard", "hysteria2_over_wireguard"} or any(
                metric["status"] != "complete" for rows in variants.values() for row in rows for metric in row.values()):
            raise RuntimeError("PRIVATE_RELAY_AB_INCOMPLETE")


if __name__ == "__main__":
    try:
        if len(sys.argv) < 4 or not re.fullmatch(r"preflight [a-f0-9]{40}", sys.argv[-1]):
            raise RuntimeError("PRIVATE_RELAY_FORCED_PREFLIGHT_REQUIRED")
        verify_capacity(sys.argv[2:])
        # Two serial 5 MiB pairs, through the same temporary registered peer.
        main(measure, quota_bytes=48 * 1024 * 1024)
    except Exception as error:
        code = str(error)
        if not isinstance(error, RuntimeError) or not re.fullmatch(r"[A-Z0-9_]{1,90}", code):
            code = type(error).__name__
        print("PRIVATE_RELAY_ERROR=" + code, flush=True)
        sys.exit(1)

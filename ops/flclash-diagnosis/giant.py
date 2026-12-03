"""Compare bounded Ookla TCP transfers on the public Giant London server."""

from copy import deepcopy
from contextlib import closing
import ipaddress
import json
from pathlib import Path
import re
import socket
import statistics
import sys
import time

from issued_profile import ANDROID_USER_AGENT, download_profile, issued_profile, main
from throughput import HOST as EXIT_CHECK_HOST, PROXY, ipv4_trial, running_core, verify_exit


HOST = "speedtest-ookla-alpha.giant.net.uk"
PORT = 8080
SERVER_ID = 68284
DOWNLOAD = 4 * 1024 * 1024
UPLOAD = 1024 * 1024
RATE_LIMIT = 8 * 1024 * 1024
CHUNK_SIZE = 64 * 1024


def public_address(host, port):
    for family, _, _, _, connection in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM):
        address = ipaddress.ip_address(connection[0])
        if family == socket.AF_INET and address.is_global:
            return address
    raise RuntimeError("BENCHMARK_PUBLIC_IPV4_UNAVAILABLE")


def read_exact(connection, length):
    data = bytearray()
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        if not chunk:
            raise RuntimeError("GIANT_CONNECTION_CLOSED")
        data.extend(chunk)
    return bytes(data)


def via_socks(connection, address):
    connection.sendall(b"\x05\x01\x00")
    if read_exact(connection, 2) != b"\x05\x00":
        raise RuntimeError("GIANT_SOCKS_AUTH_FAILED")
    connection.sendall(b"\x05\x01\x00\x01" + address.packed + PORT.to_bytes(2, "big"))
    version, reply, reserved, kind = read_exact(connection, 4)
    if (version, reply, reserved) != (5, 0, 0) or kind not in (1, 3, 4):
        raise RuntimeError("GIANT_SOCKS_CONNECT_FAILED")
    length = read_exact(connection, 1)[0] if kind == 3 else {1: 4, 4: 16}[kind]
    read_exact(connection, length + 2)


def line(stream):
    answer = stream.readline(256)
    if not answer.endswith(b"\n"):
        raise RuntimeError("GIANT_INVALID_PROTOCOL_REPLY")
    return answer.strip()


def pace(start, count):
    wait = start + count / RATE_LIMIT - time.monotonic()
    if wait > 0:
        time.sleep(wait)


def remaining(connection, deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    connection.settimeout(left)


def transfer(address, *, proxy, upload):
    count = 0
    elapsed = None
    try:
        target = ("127.0.0.1", 7890) if proxy else (str(address), PORT)
        with closing(socket.create_connection(target, timeout=6)) as connection:
            if proxy:
                via_socks(connection, address)
            with connection.makefile("rb") as stream:
                connection.sendall(b"HI\n")
                if line(stream).split()[:1] != [b"HELLO"]:
                    raise RuntimeError("GIANT_OOKLA_GREETING_MISSING")
                started = time.monotonic()
                deadline = started + 40
                if upload:
                    command = f"UPLOAD {UPLOAD} 0\n".encode()
                    connection.sendall(command)
                    count = len(command)
                    payload = b"0" * CHUNK_SIZE
                    while count < UPLOAD:
                        remaining(connection, deadline)
                        chunk = payload[:min(UPLOAD - count, CHUNK_SIZE)]
                        connection.sendall(chunk)
                        count += len(chunk)
                        pace(started, count)
                    remaining(connection, deadline)
                    if line(stream).split()[:2] != [b"OK", str(UPLOAD).encode()]:
                        raise RuntimeError("GIANT_UPLOAD_NOT_ACKNOWLEDGED")
                else:
                    connection.sendall(f"DOWNLOAD {DOWNLOAD}\n".encode())
                    if stream.read(9) != b"DOWNLOAD ":
                        raise RuntimeError("GIANT_DOWNLOAD_MARKER_MISSING")
                    count = 9
                    while count < DOWNLOAD:
                        remaining(connection, deadline)
                        chunk = stream.read1(min(DOWNLOAD - count, CHUNK_SIZE))
                        if not chunk:
                            raise RuntimeError("GIANT_DOWNLOAD_INCOMPLETE")
                        count += len(chunk)
                        pace(started, count)
                elapsed = time.monotonic() - started
    except (OSError, RuntimeError) as error:
        return {"bytes": count, "mbps": None, "status": str(error) if isinstance(error, RuntimeError) else type(error).__name__}
    return {"bytes": count, "mbps": round(count * 8 / elapsed / 1e6, 2), "status": "complete"}


def sample(address, *, proxy):
    return {direction: transfer(address, proxy=proxy, upload=direction == "up") for direction in ("down", "up")}


def measure(admin, account_id, expected_exit, listen_port):
    binary = str(Path(sys.argv[1]).resolve())
    address = public_address(HOST, PORT)
    exit_check = public_address(EXIT_CHECK_HOST, 443)
    if str(verify_exit(exit_check, ["--noproxy", "*"])) == expected_exit:
        raise RuntimeError("BENCHMARK_DIRECT_EXIT_EQUALS_ORACLE")
    print(f"FLCLASH_GIANT_SERVER_ID={SERVER_ID};HOST={HOST};PORT={PORT};IPV4={address}", flush=True)
    results = {}
    with issued_profile(admin, account_id) as (url, profile_id):
        standard = download_profile(url, profile_id, user_agent=ANDROID_USER_AGENT)
        alternate = download_profile(url, profile_id, user_agent=ANDROID_USER_AGENT, options={"udp": "8443"})
        for profile, port in ((standard, listen_port), (alternate, 8443)):
            node, = profile["proxies"]
            if ((node["server"], node["port"], node["mtu"]) != (expected_exit, port, 1280)
                    or profile["rules"][-1:] != ["MATCH,Proxy UDP"]):
                raise RuntimeError("GIANT_UNEXPECTED_ISSUED_CONFIG")
            profile["tun"]["enable"] = False
        large = deepcopy(standard)
        large["proxies"][0]["mtu"] = 1380
        profiles = {
            "direct": None, "51820_current": standard, "8443_current": alternate, "51820_trial_1380": large,
            "51820_ipv4_1280": ipv4_trial(standard, 1280), "51820_ipv4_1200": ipv4_trial(standard, 1200),
        }
        for round_number, labels in enumerate((profiles, reversed(profiles)), 1):
            for label in labels:
                profile = profiles[label]
                try:
                    if profile is None:
                        row = sample(address, proxy=False)
                    else:
                        with running_core(binary, profile):
                            verify_exit(exit_check, PROXY, expected_exit)
                            row = sample(address, proxy=True)
                except (RuntimeError, OSError) as error:
                    code = str(error) if isinstance(error, RuntimeError) else type(error).__name__
                    row = {direction: {"mbps": None, "status": code} for direction in ("down", "up")}
                results.setdefault(label, []).append(row)
                print("FLCLASH_GIANT_SAMPLE=" + json.dumps({"arm": label, "round": round_number, **row}), flush=True)
    verified = set()
    for label, rows in results.items():
        summary = {}
        for direction in ("down", "up"):
            values = [row[direction]["mbps"] for row in rows if row[direction]["mbps"] is not None]
            summary[direction] = {"median_mbps": statistics.median(values) if values else None, "valid": len(values)}
        print("FLCLASH_GIANT_SUMMARY=" + json.dumps({"arm": label, **summary}), flush=True)
        if all(result["valid"] for result in summary.values()):
            verified.add(label)
    if not {"direct", "51820_current"} <= verified:
        raise RuntimeError("GIANT_REFERENCE_SAMPLES_INCOMPLETE")


if __name__ == "__main__":
    try:
        main(measure, quota_bytes=72 * 1024 * 1024)
    except Exception as error:
        code = str(error)
        if not isinstance(error, RuntimeError) or not re.fullmatch(r"[A-Z0-9_]{1,80}", code):
            code = type(error).__name__
        print("FLCLASH_GIANT_ERROR=" + code, flush=True)
        sys.exit(1)

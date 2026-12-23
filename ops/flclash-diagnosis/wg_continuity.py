"""Verify the fixed WireGuard peer across a rekey without restarting its core."""
import re
import subprocess
import time
from urllib.parse import urlsplit

from issued_profile import BASE
from throughput import running_core


_SAMPLES = (0, 25, 55, 85, 115, 140)
_ORACLE_V6 = "2603:c020:c015:8100::10"


def _request(host, exits, label):
    command = [
        "curl", "--disable", "--silent", "--fail", "--proto", "=https",
        "--proxy", "http://127.0.0.1:7890", "--noproxy", "",
        "--connect-timeout", "6", "--max-time", "10", "--max-filesize", "4096",
        "--write-out", "\\n%{http_code}", f"https://{host}/cdn-cgi/trace",
    ]
    for attempt in range(2):
        if attempt:
            print(f"WG_CONTINUITY_RETRY={label}", flush=True)
            time.sleep(0.5)
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=12)
        except subprocess.TimeoutExpired:
            continue
        if result.returncode:
            continue
        body, _, status = result.stdout.rpartition("\n")
        matches = re.findall(r"(?m)^ip=(\S+)$", body)
        # Never mask a wrong exit, ambiguous trace, or redirect with a retry.
        if status != "200" or len(matches) != 1 or matches[0] not in exits:
            raise RuntimeError("WG_CONTINUITY_WRONG_EXIT_" + label)
        return attempt
    raise RuntimeError("WG_CONTINUITY_UNREACHABLE_" + label)


def _handshake(admin, identity):
    rows = admin.api("/api/flclash")["profiles"]
    matches = [row.get("last_used_at") for row in rows if row["id"] == identity]
    if len(matches) != 1:
        raise RuntimeError("WG_CONTINUITY_PEER_MISSING")
    stamp = matches[0]
    if stamp is None:
        return 0
    if type(stamp) is not int or not 0 <= stamp <= time.time() + 5:
        raise RuntimeError("WG_CONTINUITY_INVALID_HANDSHAKE")
    return stamp


def _check(binary, profile, expected_exit, admin, identity):
    node, = profile["proxies"]
    group, = profile["proxy-groups"]
    if (node["type"] != "wireguard" or node["server"] != expected_exit or
            group["proxies"] != [node["name"]] or group["name"] != "Proxy UDP" or
            group["empty-fallback"] != "REJECT" or profile["tun"]["enable"] is not False or
            profile["mixed-port"] != 7890 or profile["mode"] != "rule" or
            profile["rules"] != [f"DOMAIN,{urlsplit(BASE).hostname},DIRECT", "MATCH,Proxy UDP"]):
        raise RuntimeError("WG_CONTINUITY_INVALID_PROFILE")
    exits = {expected_exit}
    if node.get("ipv6") and "::/0" in node["allowed-ips"]:
        exits.add(_ORACLE_V6)
    # A just-completed trial can leave a valid-looking handshake timestamp.
    previous = _handshake(admin, identity)
    if previous >= int(time.time()):
        time.sleep(1.1)
    started = int(time.time())
    retries = 0
    with running_core(binary, profile):
        origin = time.monotonic()
        for offset in _SAMPLES:
            time.sleep(max(0, origin + offset - time.monotonic()))
            retries += _request("1.1.1.1", {expected_exit}, "NUMERIC")
            retries += _request("www.cloudflare.com", exits, "DNS")
            print(f"WG_CONTINUITY_SAMPLE_SECONDS={offset} PASS", flush=True)
            if offset == 25:
                first = _handshake(admin, identity)
                if first <= previous or first < started - 5:
                    raise RuntimeError("WG_CONTINUITY_NO_FRESH_HANDSHAKE")
        # The server reports integer seconds, and its control snapshot can lag.
        # Ignore an early second handshake caused by a start-up retransmission.
        deadline = origin + _SAMPLES[-1] + 30
        for _ in range(7):
            latest = _handshake(admin, identity)
            if latest > first and latest >= started + 110:
                print(f"WG_CONTINUITY_REKEY=PASS RETRIES={retries}", flush=True)
                return
            if time.monotonic() + 5 > deadline:
                break
            time.sleep(5)
        raise RuntimeError("WG_CONTINUITY_REKEY_MISSING")


def check_continuity(binary, profile, expected_exit, admin, identity):
    """Run only on a validated ANDROID_WG_ONLY trial; never log peer data."""
    try:
        _check(binary, profile, expected_exit, admin, identity)
    except Exception as exc:
        if isinstance(exc, RuntimeError) and re.fullmatch(r"WG_CONTINUITY_[A-Z_]+", str(exc)):
            raise
        raise RuntimeError("WG_CONTINUITY_CHECK_FAILED") from None

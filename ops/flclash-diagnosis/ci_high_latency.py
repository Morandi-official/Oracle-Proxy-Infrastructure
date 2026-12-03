"""WireGuard versus Hysteria2 on disposable Linux namespaces without production credentials."""

from contextlib import contextmanager, ExitStack
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

import ci_mtu as fixture


SCRIPT = Path(__file__).resolve()
CLIENT_DEV = "flab-wan-c"
SERVER_DEV = "flab-wan-s"
CLIENT_OUTER = "192.0.2.1"
SERVER_OUTER = "192.0.2.2"
HYSTERIA_PORT = 52443
HYSTERIA_IN_WIREGUARD = "hysteria2_over_wireguard"
CERT_NAME = "hysteria.fixture.invalid"
DELAY_MS = 120
NETEM_SEEDS = (612401, 839521)
fixture.PAYLOAD = b"\xa5" * (4 * 1024 * 1024)


@contextmanager
def child(argv):
    with subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def server_namespace(keeper):
    our_namespace = os.stat("/proc/self/ns/net").st_ino
    namespace = f"/proc/{keeper.pid}/ns/net"
    deadline = time.monotonic() + 3
    while keeper.poll() is None and time.monotonic() < deadline:
        if os.stat(namespace).st_ino != our_namespace:
            return ["nsenter", "--net=" + namespace, "--"]
        time.sleep(0.02)
    raise RuntimeError("FRESH_SERVER_NAMESPACE_REQUIRED")


def serve_origin(protocol):
    links = json.loads(fixture.run("ip", "-j", "link", "show"))
    if (os.geteuid() != 0 or os.environ.get("ORACLE_FLCLASH_DISPOSABLE_CI") != "1" or
            {link["ifname"] for link in links} != {"lo", SERVER_DEV, fixture.INTERFACE} or
            fixture.run("ip", "-4", "route", "show", "default")):
        raise RuntimeError("ISOLATED_ORIGIN_NAMESPACE_REQUIRED")
    # The TCP origin independently identifies the final leg. The server's
    # local Hysteria2 relay reaches the same URL from its own tunnel address.
    if protocol in ("hysteria2", HYSTERIA_IN_WIREGUARD):
        fixture.CLIENT_IP = fixture.SERVER_IP
    with http.server.ThreadingHTTPServer((fixture.SERVER_IP, fixture.SERVER_PORT), fixture.BulkOrigin) as server:
        server.serve_forever()


def write_json(path, config):
    path.write_text(json.dumps(config))
    path.chmod(0o600)


def configure_lab(base, keeper, server):
    run = fixture.run
    if {link["ifname"] for link in json.loads(run(*server, "ip", "-j", "link", "show"))} != {"lo"}:
        raise RuntimeError("SERVER_NAMESPACE_NOT_EMPTY")
    run(*server, "ip", "link", "set", "lo", "up")
    run("ip", "link", "add", CLIENT_DEV, "type", "veth", "peer", "name", SERVER_DEV, "netns", str(keeper.pid))
    for prefix, dev, address in (([], CLIENT_DEV, CLIENT_OUTER), (server, SERVER_DEV, SERVER_OUTER)):
        run(*prefix, "ip", "addr", "add", address + "/30", "dev", dev)
        run(*prefix, "ip", "link", "set", dev, "up")
        # Avoid handing batches to netem as one deliberately impaired packet.
        run(*prefix, "ethtool", "-K", dev, "gro", "off", "gso", "off", "tso", "off")
        for family in ("-4", "-6"):
            if run(*prefix, "ip", family, "route", "show", "default"):
                raise RuntimeError("DEFAULT_ROUTE_REFUSED")
    run(*server, "ip", "link", "add", fixture.INTERFACE, "type", "wireguard")
    server_key = run("wg", "genkey")
    server_public = run("wg", "pubkey", stdin=server_key + "\n")
    client_key = run("wg", "genkey")
    client_public = run("wg", "pubkey", stdin=client_key + "\n")
    keyfile = base / "wg.key"
    keyfile.write_text(server_key + "\n")
    keyfile.chmod(0o600)
    run(*server, "wg", "set", fixture.INTERFACE, "private-key", str(keyfile), "listen-port", str(fixture.PEER_PORT),
        "peer", client_public, "allowed-ips", fixture.CLIENT_IP + "/32")
    keyfile.unlink()
    run(*server, "ip", "addr", "add", fixture.SERVER_IP + "/24", "dev", fixture.INTERFACE)
    run(*server, "ip", "link", "set", fixture.INTERFACE, "mtu", "1420", "up")
    wg = fixture.render_config(server_public, client_key)
    outer_node, = wg["proxies"]
    outer_node["server"] = SERVER_OUTER
    # The client can contact the physical listener, but cannot route directly
    # to the inner Hysteria2 listener or the origin on that same address.
    physical = subprocess.run(["ip", "-4", "route", "get", fixture.SERVER_IP],
                              capture_output=True, timeout=5)
    if physical.returncode == 0:
        raise RuntimeError("DIRECT_ROUTE_TO_TUNNEL_ORIGIN_REFUSED")

    cert = base / "hysteria.crt"
    key = base / "hysteria.key"
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-days", "1", "-keyout", str(key), "-out", str(cert), "-subj", "/CN=" + CERT_NAME,
        "-addext", "subjectAltName=DNS:" + CERT_NAME)
    key.chmod(0o600)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    password = secrets.token_urlsafe(32)
    server_config = base / "hysteria-server.json"
    standalone_server = {
        "mode": "rule", "log-level": "warning", "ipv6": False, "tun": {"enable": False},
        "experimental": {"quic-go-disable-gso": True},
        "listeners": [{"name": "lab-in", "type": "hysteria2", "listen": SERVER_OUTER, "port": HYSTERIA_PORT,
                       "users": {"lab": password}, "certificate": str(cert), "private-key": str(key)}],
        "rules": [f"IP-CIDR,{fixture.SERVER_IP}/32,DIRECT,no-resolve", "MATCH,REJECT"],
    }
    write_json(server_config, standalone_server)
    # Both stock Hysteria2 sides leave bandwidth unspecified (stock BBR).
    hysteria = {
        "mixed-port": 7890, "allow-lan": False, "bind-address": "127.0.0.1", "ipv6": False,
        "tun": {"enable": False}, "mode": "rule", "log-level": "warning",
        "experimental": {"quic-go-disable-gso": True},
        "proxies": [{"name": "Lab Hysteria2", "type": "hysteria2", "server": SERVER_OUTER, "port": HYSTERIA_PORT,
                     "password": password, "sni": CERT_NAME, "fingerprint": pin, "skip-cert-verify": False}],
        "rules": ["MATCH,Lab Hysteria2"],
    }
    listener, = standalone_server["listeners"]
    nested_server_file = base / "hysteria-inside-wireguard-server.json"
    write_json(nested_server_file, {
        **standalone_server, "listeners": [dict(listener, listen=fixture.SERVER_IP)],
        "rules": [f"AND,((IP-CIDR,{fixture.SERVER_IP}/32,no-resolve),"
                  f"(DST-PORT,{fixture.SERVER_PORT}),(NETWORK,TCP)),DIRECT", "MATCH,REJECT"],
    })
    h2_node, = hysteria["proxies"]
    inner_name = "Lab Hysteria2 via WireGuard"
    inner_node = dict(h2_node, name=inner_name, server=fixture.SERVER_IP)
    inner_node["dialer-proxy"] = outer_node["name"]
    nested = {**hysteria, "proxies": [outer_node, inner_node], "rules": ["MATCH," + inner_name]}
    return (("wireguard", wg, None), ("hysteria2", hysteria, server_config),
            (HYSTERIA_IN_WIREGUARD, nested, nested_server_file)), client_public


def supports_netem_seed():
    result = subprocess.run(["tc", "qdisc", "add", "dev", "flab-probe", "root", "netem", "help"],
                            capture_output=True, text=True, timeout=5)
    return "seed SEED" in result.stderr


def netem(server, loss, round_number, seeded, *, rate_mbps=None):
    seeds = {}
    for name, prefix, dev, seed in (("client_egress", [], CLIENT_DEV, NETEM_SEEDS[0]),
                                    ("server_egress", server, SERVER_DEV, NETEM_SEEDS[1])):
        seed = seed + round_number if seeded else None
        options = ["seed", str(seed)] if seed is not None else []
        if rate_mbps is not None:
            options += ["rate", f"{rate_mbps}mbit"]
        fixture.run(*prefix, "tc", "qdisc", "replace", "dev", dev, "root", "handle", "1:", "netem",
                    "limit", "20000", "delay", f"{DELAY_MS}ms", "loss", f"{loss}%", *options)
        if seed is not None:
            rows = json.loads(fixture.run(*prefix, "tc", "-d", "-j", "qdisc", "show", "dev", dev))
            queue, = (item for item in rows if item["kind"] == "netem")
            if queue["options"].get("seed") != seed:
                raise RuntimeError("NETEM_CONFIGURED_SEED_NOT_VERIFIED")
        seeds[name] = seed
    return seeds


def link_evidence(server):
    evidence = {}
    for name, prefix, dev in (("client_egress", [], CLIENT_DEV), ("server_egress", server, SERVER_DEV)):
        qdiscs = json.loads(fixture.run(*prefix, "tc", "-s", "-j", "qdisc", "show", "dev", dev))
        queue, = (item for item in qdiscs if item["kind"] == "netem")
        evidence[name] = {field: queue[field] for field in ("bytes", "packets", "drops")}
    return evidence


def wait_ready(process, service):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None or (service is not None and service.poll() is not None):
            raise RuntimeError("STOCK_CORE_EXITED_BEFORE_HTTP_ORIGIN")
        rc, stats = fixture.transfer("ready", 3)
        if rc == 0 and stats["response_code"] == 200 and stats["size_download"] == 2:
            return
        time.sleep(0.25)
    try:
        with socket.create_connection(("127.0.0.1", 7890), timeout=0.5):
            pass
    except OSError:
        raise RuntimeError("HEADLESS_PROXY_LISTENER_NOT_OPEN") from None
    raise RuntimeError("ISOLATED_PROTOCOL_HTTP_ORIGIN_NOT_READY")


def sample(direction, payload):
    upload = direction == "upload"
    result, stats = fixture.transfer(direction, 24, payload if upload else None)
    count = int(stats["size_upload" if upload else "size_download"])
    http_code = stats["response_code"]
    complete = result == 0 and count == len(fixture.PAYLOAD) and http_code == (204 if upload else 200)
    elapsed = stats["time_total"]
    start = stats["time_pretransfer" if upload else "time_starttransfer"]
    duration = elapsed - start
    return dict(direction=direction, complete=complete, bytes=count, status=http_code, curl_status=result,
                seconds=elapsed, first_byte_seconds=stats["time_starttransfer"],
                mbps=round(count * 8 / duration / 1_000_000, 3) if complete and duration > 0 else None)


def peer_transfer(server, peer):
    key, received, sent = fixture.run(*server, "wg", "show", fixture.INTERFACE, "transfer").split()
    if key != peer:
        raise RuntimeError("UNEXPECTED_WIREGUARD_TRANSFER_IDENTITY")
    return int(received), int(sent)


def trial(binary, server, base, config, hysteria_server, peer, protocol, loss, round_number, seeded):
    folder = base / f"{protocol}-{loss}-{round_number}"
    folder.mkdir()
    client_config = folder / "profile.json"
    write_json(client_config, config)
    fixture.run(str(binary), "-t", "-d", str(folder), "-f", str(client_config))
    seeds = netem(server, loss, round_number, seeded)
    before = link_evidence(server)
    uses_wireguard = protocol in ("wireguard", HYSTERIA_IN_WIREGUARD)
    peer_before = peer_transfer(server, peer) if uses_wireguard else None
    peer_bytes = None
    with ExitStack() as context:
        context.enter_context(child([*server, sys.executable, "-B", SCRIPT, "--origin", protocol]))
        h2 = None
        if hysteria_server is not None:
            h2 = context.enter_context(child([*server, binary, "-d", base, "-f", hysteria_server]))
        process = context.enter_context(child([binary, "-d", folder, "-f", client_config]))
        wait_ready(process, h2)
        samples = []
        for repetition in (1, 2):
            for direction in ("download", "upload"):
                samples.append(dict(repetition=repetition, **sample(direction, base / "bulk")))
        if uses_wireguard:
            key, stamp = fixture.run(*server, "wg", "show", fixture.INTERFACE, "latest-handshakes").split()
            if key != peer or int(stamp) <= 0:
                raise RuntimeError("AUTHENTICATED_WIREGUARD_PEER_REQUIRED")
            after = peer_transfer(server, peer)
            peer_bytes = {name: value - start for name, value, start in zip(("rx", "tx"), after, peer_before)}
            if min(peer_bytes.values()) <= 0:
                raise RuntimeError("WIREGUARD_PEER_TRANSFER_NOT_OBSERVED")
        evidence = {name: {field: value - before[name][field] for field, value in current.items()}
                    for name, current in link_evidence(server).items()}
        if min(link["packets"] for link in evidence.values()) <= 0:
            raise RuntimeError("IMPAIRED_OUTER_PATH_NOT_TRAVERSED")
        for name, link in evidence.items():
            link["observed_drop_percent"] = round(100 * link["drops"] / (link["packets"] + link["drops"]), 4)
            link["seed"] = seeds[name]
    print("FLCLASH_HIGH_LATENCY_AB=" + json.dumps(dict(protocol=protocol, round=round_number,
          rtt_added_ms=2 * DELAY_MS, quic_gso_disabled=hysteria_server is not None,
          authenticated_wireguard_peer_bytes=peer_bytes, seeded=seeded,
          netem_loss_percent_each_direction=loss, netem=evidence, samples=samples), separators=(",", ":")), flush=True)
    if loss == 0 and not all(row["complete"] for row in samples):
        raise RuntimeError("ZERO_LOSS_REFERENCE_TRANSFER_INCOMPLETE")


def main(binary):
    fixture.require_disposable_namespace()
    with tempfile.TemporaryDirectory(prefix="flclash-high-latency-") as working, child(["unshare", "-n", "sleep", "900"]) as keeper:
        folder = Path(working)
        server = server_namespace(keeper)
        profiles, peer = configure_lab(folder, keeper, server)
        for _, _, server_config in profiles:
            if server_config is not None:
                fixture.run(*server, str(binary), "-t", "-d", str(folder), "-f", str(server_config))
        (folder / "bulk").write_bytes(fixture.PAYLOAD)
        seeded = supports_netem_seed()
        # Pair each supported seed across protocols. Older iproute2 leaves
        # netem randomized, so repeat the lossy comparison in opposite order.
        standalone, nested = profiles[:2], profiles[2:]
        for round_number, (loss, order) in enumerate(((0, profiles), (0.17, standalone[::-1] + nested), (0.17, standalone))):
            for protocol, config, server_config in order:
                trial(binary, server, folder, config, server_config, peer, protocol, loss, round_number, seeded)
    print("FLCLASH_HIGH_LATENCY_ISOLATED_AB_COMPLETE=PASS", flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--origin" and sys.argv[2] in ("wireguard", "hysteria2", HYSTERIA_IN_WIREGUARD):
        serve_origin(sys.argv[2])
    elif len(sys.argv) == 2:
        main(Path(sys.argv[1]).resolve(strict=True))
    else:
        raise SystemExit("Expected the locally built stock-core CLI harness")

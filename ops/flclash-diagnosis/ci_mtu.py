"""Measure a FlClash IPv4 MTU tradeoff in an empty Linux network namespace."""

import ast
import http.server
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[2]
INTERFACE = "wg-mtu-lab"
PEER_PORT = 51820
SERVER_IP = "10.77.0.1"
CLIENT_IP = "10.77.0.2"
SERVER_PORT = 18080
OUTER_LIMIT = 1280
PAYLOAD = b"\xa5" * (2 * 1024 * 1024)
REPETITIONS = 2


def run(*argv, stdin=None):
    return subprocess.run(argv, input=stdin, text=True, capture_output=True, check=True,
                          timeout=20).stdout.strip()


def require_disposable_namespace():
    if os.geteuid() != 0 or os.environ.get("ORACLE_FLCLASH_DISPOSABLE_CI") != "1":
        raise RuntimeError("DISPOSABLE_ROOT_NAMESPACE_REQUIRED")
    links = json.loads(run("ip", "-j", "link", "show"))
    if len(links) != 1 or links[0]["ifname"] != "lo" or "UP" in links[0]["flags"]:
        raise RuntimeError("FRESH_LOOPBACK_ONLY_NAMESPACE_REQUIRED")
    for family in ("-4", "-6"):
        if json.loads(run("ip", family, "-j", "route", "show", "default")):
            raise RuntimeError("DEFAULT_ROUTE_REFUSED")
    run("ip", "link", "set", "lo", "up")


def render_config(public, private):
    tree = ast.parse((ROOT / "server/admin-oracle/console/flclash.py").read_text())
    renderer = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == "configuration")
    context = dict(ipaddress=ipaddress, transport_address=lambda: "127.0.0.1",
                   ipv6_info=lambda: None,
                   endpoint_config=type("FixtureCatalog", (), {"read": staticmethod(lambda: None)}))
    exec(compile(ast.Module(body=[renderer], type_ignores=[]), "actual-profile-renderer", "exec"), context)
    state = {"server_public_key": public, "listen_port": PEER_PORT}
    profile = context["configuration"](None, state, {"allowed_ips": [CLIENT_IP + "/32"]}, private)
    node, = profile["proxies"]
    if (node["server"], node["port"], node["mtu"], node["allowed-ips"]) != (
            "127.0.0.1", PEER_PORT, 1280, ["0.0.0.0/0"]):
        raise RuntimeError("UNEXPECTED_PROFILE_BASELINE")
    if profile["rules"] != ["MATCH,Proxy UDP"] or profile["proxy-groups"]:
        raise RuntimeError("UNEXPECTED_PROFILE_ROUTE")
    profile["tun"]["enable"] = False
    return profile


class BulkOrigin(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(12)

    def send_body(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "application/octet-stream")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.client_address[0] != CLIENT_IP:
            self.send_body(403)
        elif self.path == "/ready":
            self.send_body(200, b"wg")
        elif self.path == "/download":
            try:
                self.send_body(200, PAYLOAD)
            except OSError:
                pass  # Size loss can leave a deliberately incomplete transfer.
        else:
            self.send_body(404)

    def do_POST(self):
        if self.client_address[0] != CLIENT_IP:
            self.send_body(403)
            return
        if self.path != "/upload" or self.headers.get("Content-Length") != str(len(PAYLOAD)):
            self.send_body(400)
            return
        try:
            received = self.rfile.read(len(PAYLOAD))
            self.send_body(204 if received == PAYLOAD else 400)
        except OSError:
            pass

    def log_message(self, *args):
        pass


def transfer(path, timeout, upload_file=None):
    command = ["curl", "--silent", "--show-error", "--noproxy", "", "--proxy", "http://127.0.0.1:7890",
               "--max-time", str(timeout), "--output", "/dev/null", "--write-out", "%{json}"]
    if upload_file is not None:
        command += ["--header", "Expect:", "--data-binary", "@" + str(upload_file)]
    command.append(f"http://{SERVER_IP}:{SERVER_PORT}/{path}")
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout + 3)
    return result.returncode, json.loads(result.stdout)


def wireguard_transfer(public):
    rows = run("wg", "show", INTERFACE, "transfer").splitlines()
    key, rx, tx = rows[0].split()
    if len(rows) != 1 or key != public:
        raise RuntimeError("UNEXPECTED_PEER_IDENTITY")
    return int(rx), int(tx)


def wait_for_tunnel(process, peer):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("MIHOMO_EXITED_BEFORE_TUNNEL_READY")
        result, stats = transfer("ready", 2)
        if result == 0 and stats["response_code"] == 200 and stats["size_download"] == 2:
            key, stamp = run("wg", "show", INTERFACE, "latest-handshakes").split()
            if key != peer or int(stamp) <= 0 or min(wireguard_transfer(peer)) <= 0:
                raise RuntimeError("AUTHENTICATED_WIREGUARD_TRAFFIC_REQUIRED")
            return
        time.sleep(0.2)
    raise RuntimeError("WIREGUARD_READINESS_DEADLINE")


def install_size_fault():
    # The threshold includes IPv4 and UDP headers, not just WireGuard payload.
    # Both directions use the same numeric endpoint in this route-less netns.
    table = f"""table ip flclash_mtu_lab {{
      chain output {{
        type filter hook output priority filter; policy accept;
        ip daddr 127.0.0.1 udp dport {PEER_PORT} ip length > {OUTER_LIMIT} counter drop comment "client_to_peer"
        ip daddr 127.0.0.1 udp sport {PEER_PORT} ip length > {OUTER_LIMIT} counter drop comment "peer_to_client"
      }}
    }}"""
    run("nft", "-f", "-", stdin=table)


def fault_counts():
    state = json.loads(run("nft", "-j", "list", "chain", "ip", "flclash_mtu_lab", "output"))
    result = {}
    for item in state["nftables"]:
        rule = item.get("rule")
        if rule and rule.get("comment") in ("client_to_peer", "peer_to_client"):
            result[rule["comment"]] = next(expr["counter"]["packets"] for expr in rule["expr"] if "counter" in expr)
    if set(result) != {"client_to_peer", "peer_to_client"}:
        raise RuntimeError("OUTER_FAULT_COUNTERS_NOT_FOUND")
    return result


def measure(direction, upload_file):
    upload = direction == "upload"
    result, stats = transfer(direction, 9, upload_file if upload else None)
    transferred = int(stats["size_upload" if upload else "size_download"])
    status = stats["response_code"]
    complete = result == 0 and status == (204 if upload else 200) and transferred == len(PAYLOAD)
    elapsed = stats["time_total"]
    # Download has a first-byte marker. Upload includes the request/response
    # round trip. Cloud curl versions do not all expose an upload-end marker.
    start = stats["time_pretransfer" if upload else "time_starttransfer"]
    body_time = elapsed - start
    return dict(direction=direction, complete=complete, bytes=transferred, http_status=status,
                curl_status=result, elapsed_seconds=elapsed, first_byte_seconds=stats["time_starttransfer"],
                mbps=round(transferred * 8 / body_time / 1_000_000, 3) if complete and body_time > 0 else None)


def trial(binary, folder, profile, upload_file, peer, mtu, fault):
    before_drops = fault_counts() if fault else {}
    before_rx, before_tx = wireguard_transfer(peer)
    profile["proxies"][0]["mtu"] = mtu
    config = folder / "fixture.yaml"
    config.write_text(json.dumps(profile))
    config.chmod(0o600)
    run(str(binary), "-t", "-d", str(folder), "-f", str(config))
    with subprocess.Popen([binary, "-d", folder, "-f", config], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as process:
        try:
            wait_for_tunnel(process, peer)
            samples = []
            for index in range(1, REPETITIONS + 1):
                for direction in ("download", "upload"):
                    samples.append(dict(sample=index, **measure(direction, upload_file)))
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    rx, tx = wireguard_transfer(peer)
    if min(rx - before_rx, tx - before_tx) <= 0:
        raise RuntimeError("PEER_DATA_DID_NOT_ADVANCE")
    drops = {name: count - before_drops[name] for name, count in fault_counts().items()} if fault else {}
    summary = dict(path="drop_outer_gt_1280" if fault else "clean", mtu=mtu,
                   added_delay_ms=0, authenticated_peer_rx_bytes=rx - before_rx,
                   authenticated_peer_tx_bytes=tx - before_tx, dropped_outer_packets=drops, samples=samples)
    print("FLCLASH_MTU_LAB=" + json.dumps(summary, separators=(",", ":")), flush=True)
    if (not fault or mtu == 1200) and (not all(sample["complete"] for sample in samples) or any(drops.values())):
        raise RuntimeError("EXPECTED_SUCCESSFUL_TRANSFER_OR_SMALL_MTU_FAILED")
    if fault and mtu == 1280 and not all(count > 0 for count in drops.values()):
        raise RuntimeError("LARGE_OUTER_SIZE_FAULT_NOT_EXERCISED_IN_BOTH_DIRECTIONS")


def main(binary):
    require_disposable_namespace()
    version = run(str(binary), "-v")
    if "Mihomo Meta v1.19.33 " not in version:
        raise RuntimeError("PINNED_MIHOMO_VERSION_REQUIRED")
    run("ip", "link", "add", INTERFACE, "type", "wireguard")
    private = run("wg", "genkey")
    public = run("wg", "pubkey", stdin=private + "\n")
    client_private = run("wg", "genkey")
    client_public = run("wg", "pubkey", stdin=client_private + "\n")
    profile = render_config(public, client_private)
    with tempfile.TemporaryDirectory(prefix="flclash-mtu-") as directory:
        base = Path(directory)
        key = base / "server.key"
        key.write_text(private + "\n")
        key.chmod(0o600)
        run("wg", "set", INTERFACE, "private-key", str(key), "listen-port", str(PEER_PORT),
            "peer", client_public, "allowed-ips", CLIENT_IP + "/32")
        key.unlink()
        run("ip", "addr", "add", SERVER_IP + "/24", "dev", INTERFACE)
        run("ip", "link", "set", INTERFACE, "mtu", "1420", "up")
        payload = base / "payload"
        payload.write_bytes(PAYLOAD)
        with http.server.ThreadingHTTPServer((SERVER_IP, SERVER_PORT), BulkOrigin) as origin:
            thread = threading.Thread(target=origin.serve_forever, daemon=True)
            thread.start()
            try:
                for fault, mtus in ((False, (1280, 1200)), (True, (1200, 1280))):
                    if fault:
                        install_size_fault()
                    for mtu in mtus:
                        folder = base / f"{int(fault)}-{mtu}"
                        folder.mkdir()
                        trial(binary, folder, profile, payload, client_public, mtu, fault)
            finally:
                origin.shutdown()
                thread.join()
    print("FLCLASH_MTU_ISOLATED_AB_COMPLETE=PASS", flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))

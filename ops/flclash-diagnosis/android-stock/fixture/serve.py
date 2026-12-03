"""Serve a disposable profile and a shared Android direct/WireGuard HTTP origin."""

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
from urllib.parse import parse_qs, urlsplit


INTERFACE = "wg-flclash-lab"
CARRIER_HOST = "10.0.2.2"
CARRIER_PORT = 51820
PEER = "10.77.0.2"
GATEWAY = "10.77.0.1"
ORIGIN = "198.51.100.42"
ORIGIN_PORT = 18082
CONTROL_PORT = 18081
PROFILE_NAME = "FlClashLab.yaml"
STOCK_UA = "FlClash/v0.8.96 clash-verge Platform/android"
PAYLOAD_CHUNK = bytes(range(256)) * 256
MAX_BODY_BYTES = 128 * 1024 * 1024
MAX_RUNS = 256


def command(*args, input_text=None):
    return subprocess.run(args, input=input_text, text=True, capture_output=True,
                          check=True, timeout=8).stdout.strip()


@contextmanager
def wireguard_peer():
    server_private = command("wg", "genkey")
    server_public = command("wg", "pubkey", input_text=server_private + "\n")
    client_private = command("wg", "genkey")
    client_public = command("wg", "pubkey", input_text=client_private + "\n")
    command("ip", "link", "add", INTERFACE, "type", "wireguard")
    try:
        command("wg", "set", INTERFACE, "private-key", "/dev/stdin", "listen-port", str(CARRIER_PORT),
                "peer", client_public, "allowed-ips", PEER + "/32", input_text=server_private + "\n")
        command("ip", "addr", "add", GATEWAY + "/30", "dev", INTERFACE)
        # QEMU's userspace networking opens a host TCP connection for the direct trial.
        # The same destination is locally assigned for traffic arriving over WireGuard.
        command("ip", "addr", "add", ORIGIN + "/32", "dev", INTERFACE)
        command("ip", "link", "set", INTERFACE, "mtu", "1280", "up")
        route, = json.loads(command("ip", "-j", "-4", "route", "get", ORIGIN))
        if route.get("type") != "local" or route.get("prefsrc") != ORIGIN:
            raise RuntimeError("LAB_ORIGIN_LOCAL_ROUTE_MISMATCH")
        yield server_public, client_private, client_public
    finally:
        subprocess.run(("ip", "link", "del", INTERFACE), capture_output=True, timeout=8, check=True)


def profile(public_key, private_key):
    return {
        "mixed-port": 7890, "allow-lan": False, "bind-address": "127.0.0.1",
        "mode": "rule", "log-level": "warning", "ipv6": False,
        "tun": {"enable": True, "stack": "mixed", "auto-route": True, "strict-route": True,
                "auto-detect-interface": True, "dns-hijack": ["any:53", "tcp://any:53"]},
        "proxies": [{"name": "Lab WireGuard", "type": "wireguard", "server": CARRIER_HOST,
                     "port": CARRIER_PORT, "ip": PEER, "private-key": private_key, "public-key": public_key,
                     "udp": True, "mtu": 1280, "persistent-keepalive": 25, "allowed-ips": [ORIGIN + "/32"]}],
        "rules": [f"AND,((IN-TYPE,TUN),(NETWORK,UDP),(IP-CIDR,{CARRIER_HOST}/32,no-resolve),"
                  f"(DST-PORT,{CARRIER_PORT}),(PROCESS-NAME,com.follow.clash)),DIRECT",
                  f"AND,((NETWORK,TCP),(IP-CIDR,{ORIGIN}/32,no-resolve),(DST-PORT,{ORIGIN_PORT})),Lab WireGuard",
                  "MATCH,REJECT"],
    }


def peer_stats(public_key):
    key, rx, tx = command("wg", "show", INTERFACE, "transfer").split()
    key_at_handshake, stamp = command("wg", "show", INTERFACE, "latest-handshakes").split()
    if key != public_key or key_at_handshake != public_key:
        raise RuntimeError("LAB_WIREGUARD_PEER_MISMATCH")
    return {"peer_rx": int(rx), "peer_tx": int(tx), "handshake": int(stamp)}


class State:
    def __init__(self, alias, subscription, peer_public):
        self.profile_path = f"/{alias}/{PROFILE_NAME}"
        self.subscription = json.dumps(subscription).encode("utf-8") + b"\n"
        self.profile_requests = 0
        self.profile_served = False
        self.profile_official_ua = False
        self.peer_public = peer_public
        self.runs = {}
        self.lock = threading.Lock()

    def record(self, run, source, count, byte_count=0):
        with self.lock:
            if run not in self.runs and len(self.runs) >= MAX_RUNS:
                self.runs.pop(next(iter(self.runs)))
            tally = self.runs.setdefault(run, {}).setdefault(source, {
                "identity": 0, "download_requests": 0, "download_bytes": 0,
                "upload_requests": 0, "upload_bytes": 0,
            })
            if count == "identity":
                tally[count] += 1
            else:
                tally[count + "_requests"] += 1
                tally[count + "_bytes"] += byte_count

    def status(self, run):
        with self.lock:
            status = {"profile_requests": self.profile_requests, "profile_served": self.profile_served,
                      "profile_official_ua": self.profile_official_ua,
                      "direct_source": ORIGIN, "vpn_source": PEER,
                      "sources": {source: data.copy() for source, data in self.runs.get(run, {}).items()}}
        return {**status, **peer_stats(self.peer_public)}


def run_id(query):
    runs = query.get("run", [])
    if len(runs) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", runs[0]):
        return None
    return runs[0]


def body_size(value):
    if value is None or not re.fullmatch(r"[0-9]{1,9}", value):
        return None
    size = int(value)
    return size if 0 < size <= MAX_BODY_BYTES else None


class HTTPServer(ThreadingHTTPServer):
    def handle_error(self, *_):
        # HTTP paths can contain the one-use URL. Requests are captured only as totals.
        error = sys.exception()
        if not isinstance(error, (ConnectionError, TimeoutError)):
            print(f"FLCLASH_ANDROID_FIXTURE_REQUEST_ERROR={type(error).__name__}", flush=True)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    @property
    def state(self):
        return self.server.state

    def log_message(self, *_):
        pass

    def respond_headers(self, status, length, content_type, extra=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Encoding", "identity")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        for key, value in extra:
            self.send_header(key, value)
        self.close_connection = True
        self.end_headers()

    def reply(self, status, body=b"", content_type="text/plain", extra=()):
        self.respond_headers(status, len(body), content_type, extra)
        self.wfile.write(body)


class Control(Handler):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/health" and not url.query:
            self.reply(200, b"ready\n")
        elif url.path == "/status":
            run = run_id(parse_qs(url.query))
            if run is None:
                self.reply(400)
                return
            self.reply(200, json.dumps(self.state.status(run)).encode("utf-8"), "application/json")
        elif url.path == self.state.profile_path and not url.query:
            with self.state.lock:
                self.state.profile_requests += 1
                if self.state.profile_served:
                    self.reply(410)
                    return
                self.state.profile_official_ua = self.headers.get("User-Agent") == STOCK_UA
                self.reply(200, self.state.subscription, "application/yaml; charset=utf-8", (
                    ("Content-Disposition", f'attachment; filename="{PROFILE_NAME}"'),
                    ("Subscription-Userinfo", "upload=0; download=0; total=1073741824; expire=0"),
                ))
                self.state.profile_served = True
                self.state.subscription = b""
        else:
            self.reply(404)


class Origin(Handler):
    def parse_trial(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        source = self.client_address[0]
        return url.path, query, run_id(query), source

    def do_GET(self):
        path, query, run, source = self.parse_trial()
        if source not in (ORIGIN, PEER) or run is None:
            self.reply(400)
            return
        if path == "/identity":
            self.state.record(run, source, "identity")
            self.reply(200, f"WHO {source}\n".encode("ascii"))
        elif path == "/download":
            sizes = query.get("bytes", [])
            size = body_size(sizes[0]) if len(sizes) == 1 else None
            if size is None:
                self.reply(400)
                return
            self.respond_headers(200, size, "application/octet-stream")
            remaining = size
            while remaining:
                chunk = PAYLOAD_CHUNK[:remaining]
                self.wfile.write(chunk)
                remaining -= len(chunk)
            self.state.record(run, source, "download", size)
        else:
            self.reply(404)

    def do_POST(self):
        path, _, run, source = self.parse_trial()
        size = body_size(self.headers.get("Content-Length"))
        if (path != "/upload" or source not in (ORIGIN, PEER) or run is None or size is None
                or self.headers.get("Transfer-Encoding") is not None):
            self.reply(400)
            return
        remaining = size
        while remaining:
            expected = PAYLOAD_CHUNK[:remaining]
            if self.rfile.read(len(expected)) != expected:
                self.reply(422)
                return
            remaining -= len(expected)
        self.state.record(run, source, "upload", size)
        self.reply(200, f"OK {size}\n".encode("ascii"))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alias-file", type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or os.environ.get("FLCLASH_STOCK_DISPOSABLE_CI") != "1":
        raise SystemExit("Disposable Linux fixture runner required.")
    alias = args.alias_file.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{32}", alias):
        raise SystemExit("Invalid fixture alias.")

    def stop(*_):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with wireguard_peer() as (server_public, client_private, client_public):
        state = State(alias, profile(server_public, client_private), client_public)
        with HTTPServer((ORIGIN, ORIGIN_PORT), Origin) as origin, HTTPServer(("127.0.0.1", CONTROL_PORT), Control) as control:
            origin.state = control.state = state
            origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
            origin_thread.start()
            print("FLCLASH_ANDROID_BENCHMARK_FIXTURE_READY", flush=True)
            try:
                control.serve_forever()
            finally:
                origin.shutdown()
                origin_thread.join(timeout=2)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        raise SystemExit(f"Fixture failed ({type(error).__name__}).") from None

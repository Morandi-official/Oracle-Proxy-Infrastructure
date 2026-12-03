"""Qualify sustained transport throughput in disposable FlClash namespaces."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

import ci_high_latency as lab
import ci_mtu as fixture


SCRIPT = Path(__file__).resolve()
STREAMS = 4
STREAM_BYTES = 32 * 1024 * 1024
MIN_SECONDS = 8
TIMEOUT_SECONDS = 75
RATE_MBPS = 120
LOSS_PERCENT = 0.17
TARGET_MBPS = {"download": 51.64, "upload": 63.27}
NESTED = lab.HYSTERIA_IN_WIREGUARD


def payload():
    return hashlib.shake_256(b"flclash isolated sustained throughput fixture").digest(STREAM_BYTES)


class SustainedOrigin(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(TIMEOUT_SECONDS)

    def reply(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "application/octet-stream")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.client_address[0] != self.server.source:
            self.reply(403)
            return
        try:
            if self.path == "/ready":
                self.reply(200, b"wg")
            elif self.path == "/download":
                self.reply(200, self.server.body)
            else:
                self.reply(404)
        except OSError:
            pass  # A timed-out control can close its socket mid-transfer.

    def do_POST(self):
        if self.client_address[0] != self.server.source:
            self.reply(403)
            return
        if self.path != "/upload" or self.headers.get("Content-Length") != str(STREAM_BYTES):
            self.reply(400)
            return
        digest = hashlib.sha256()
        remaining = STREAM_BYTES
        try:
            while remaining:
                chunk = self.rfile.read(min(remaining, 256 * 1024))
                if not chunk:
                    self.reply(400)
                    return
                digest.update(chunk)
                remaining -= len(chunk)
            self.reply(204 if digest.digest() == self.server.digest else 400)
        except OSError:
            pass

    def log_message(self, *args):
        pass


def serve_origin(protocol):
    links = json.loads(fixture.run("ip", "-j", "link", "show"))
    if (os.geteuid() != 0 or os.environ.get("ORACLE_FLCLASH_DISPOSABLE_CI") != "1" or
            {link["ifname"] for link in links} != {"lo", lab.SERVER_DEV, fixture.INTERFACE} or
            any(fixture.run("ip", family, "route", "show", "default") for family in ("-4", "-6"))):
        raise RuntimeError("SUSTAINED_ISOLATED_ORIGIN_REQUIRED")
    address = lab.SERVER_OUTER if protocol == "direct" else fixture.SERVER_IP
    with http.server.ThreadingHTTPServer((address, fixture.SERVER_PORT), SustainedOrigin) as server:
        server.source = {"direct": lab.CLIENT_OUTER, "wireguard": fixture.CLIENT_IP, NESTED: fixture.SERVER_IP}[protocol]
        server.body = payload()
        server.digest = hashlib.sha256(server.body).digest()
        server.serve_forever()


def wait_direct(origin):
    deadline = time.monotonic() + 10
    while origin.poll() is None and time.monotonic() < deadline:
        connection = http.client.HTTPConnection(lab.SERVER_OUTER, fixture.SERVER_PORT, timeout=2,
                                                source_address=(lab.CLIENT_OUTER, 0))
        try:
            connection.request("GET", "/ready")
            reply = connection.getresponse()
            if reply.status == 200 and reply.read(3) == b"wg":
                return
        except OSError:
            pass
        finally:
            connection.close()
        time.sleep(0.2)
    raise RuntimeError("SUSTAINED_DIRECT_ORIGIN_NOT_READY")


def stream_transfer(directory, direction, index, direct, digest, barrier):
    upload = direction == "upload"
    address = lab.SERVER_OUTER if direct else fixture.SERVER_IP
    output = directory / f"received-{index}"
    expected_remote = lab.SERVER_OUTER if direct else "127.0.0.1"
    command = ["curl", "-q", "--silent", "--show-error", "--fail", "--http1.1", "--connect-timeout", "6",
               "--max-time", str(TIMEOUT_SECONDS), "--write-out", "%{json}",
               f"http://{address}:{fixture.SERVER_PORT}/{direction}"]
    if direct:
        command.extend(["--noproxy", "*", "--interface", lab.CLIENT_OUTER])
    else:
        command.extend(["--noproxy", "", "--proxy", "http://127.0.0.1:7890"])
    if upload:
        command.extend(["--header", "Expect:", "--header", "Content-Type: application/octet-stream",
                        "--data-binary", "@" + str(directory.parent / "payload"), "--max-filesize", "16",
                        "--output", os.devnull])
    else:
        command.extend(["--max-filesize", str(STREAM_BYTES), "--output", str(output)])
    barrier.wait(timeout=10)
    start = time.monotonic()
    transfer = subprocess.run(command, capture_output=True, timeout=TIMEOUT_SECONDS + 5)
    end = time.monotonic()
    stats = json.loads(transfer.stdout)
    status = stats["response_code"]
    count = int(stats["size_upload" if upload else "size_download"])
    complete = (transfer.returncode == 0 and count == STREAM_BYTES and stats["remote_ip"] == expected_remote and
                status == (204 if upload else 200))
    if complete and not upload:
        with output.open("rb") as received:
            complete = hashlib.file_digest(received, "sha256").digest() == digest
    output.unlink(missing_ok=True)
    return start, end, dict(bytes=count, complete=complete, status=status, curl_status=transfer.returncode)


def wave(directory, direction, *, direct, digest):
    barrier = threading.Barrier(STREAMS)
    with ThreadPoolExecutor(STREAMS) as pool:
        futures = [pool.submit(stream_transfer, directory, direction, index, direct, digest, barrier)
                   for index in range(STREAMS)]
        samples = [future.result() for future in futures]
    elapsed = max(end for _, end, _ in samples) - min(start for start, _, _ in samples)
    streams = [report for _, _, report in samples]
    complete = all(report["complete"] for report in streams)
    total = sum(report["bytes"] for report in streams)
    return dict(direction=direction, complete=complete, bytes=total, seconds=round(elapsed, 3),
                sustained=complete and elapsed >= MIN_SECONDS, streams=streams,
                mbps=round(total * 8 / elapsed / 1_000_000, 3) if complete else None)


def run_arm(binary, server, directory, profile, peer, loss, round_number, seeded, digest):
    protocol, config, server_config = profile
    direct = protocol == "direct"
    arm_dir = directory / f"sustained-{protocol}-{round_number}"
    arm_dir.mkdir()
    seeds = lab.netem(server, loss, round_number, seeded, rate_mbps=RATE_MBPS)
    with ExitStack() as context:
        origin = context.enter_context(lab.child([*server, sys.executable, "-B", SCRIPT, "--origin", protocol]))
        if direct:
            wait_direct(origin)
        else:
            client_config = arm_dir / "profile.json"
            lab.write_json(client_config, config)
            fixture.run(str(binary), "-t", "-d", str(arm_dir), "-f", str(client_config))
            h2 = None
            if server_config is not None:
                h2 = context.enter_context(lab.child([*server, binary, "-d", directory, "-f", server_config]))
            core = context.enter_context(lab.child([binary, "-d", arm_dir, "-f", client_config]))
            lab.wait_ready(core, h2)
        results = []
        for direction, expected_outer, peer_field in (("download", "server_egress", 1), ("upload", "client_egress", 0)):
            link_before = lab.link_evidence(server)
            peer_before = lab.peer_transfer(server, peer)
            report = wave(arm_dir, direction, direct=direct, digest=digest)
            peer_after = lab.peer_transfer(server, peer)
            peer_delta = [end - start for start, end in zip(peer_before, peer_after)]
            link_delta = {name: {field: end - link_before[name][field] for field, end in stats.items()}
                          for name, stats in lab.link_evidence(server).items()}
            if report["complete"] and (link_delta[expected_outer]["bytes"] < report["bytes"] or
                                       (not direct and peer_delta[peer_field] < report["bytes"])):
                raise RuntimeError("SUSTAINED_TRANSPORT_PAYLOAD_PATH_UNVERIFIED")
            if direct and any(peer_delta):
                raise RuntimeError("SUSTAINED_DIRECT_TRAFFIC_USED_WIREGUARD")
            for name, stats in link_delta.items():
                attempts = stats["packets"] + stats["drops"]
                stats["observed_drop_percent"] = round(100 * stats["drops"] / attempts, 4) if attempts else None
                stats["seed"] = seeds[name]
            report.update(wireguard_peer_bytes=dict(zip(("rx", "tx"), peer_delta)), netem=link_delta)
            results.append(report)
            print("FLCLASH_SUSTAINED_WAVE=" + json.dumps(dict(protocol=protocol, round=round_number,
                  configured_loss_percent_each_direction=loss, configured_rate_mbps_each_direction=RATE_MBPS,
                  rtt_added_ms=2 * lab.DELAY_MS, **report), separators=(",", ":")), flush=True)
        if not direct:
            key, stamp = fixture.run(*server, "wg", "show", fixture.INTERFACE, "latest-handshakes").split()
            if key != peer or int(stamp) <= 0:
                raise RuntimeError("SUSTAINED_AUTHENTICATED_WIREGUARD_PEER_REQUIRED")
    return results


def reaches_targets(rows):
    return all(row["sustained"] and row["mbps"] >= TARGET_MBPS[row["direction"]] for row in rows)


def main(binary):
    fixture.require_disposable_namespace()
    with tempfile.TemporaryDirectory(prefix="flclash-sustained-") as working, lab.child(["unshare", "-n", "sleep", "950"]) as keeper:
        directory = Path(working)
        server = lab.server_namespace(keeper)
        profiles, peer = lab.configure_lab(directory, keeper, server)
        wireguard, _, nested = profiles
        nested_server = nested[2]
        fixture.run(*server, str(binary), "-t", "-d", str(directory), "-f", str(nested_server))
        body = payload()
        digest = hashlib.sha256(body).digest()
        (directory / "payload").write_bytes(body)
        del body
        seeded = lab.supports_netem_seed()
        reference = run_arm(binary, server, directory, ("direct", None, None), peer, 0, 0, seeded, digest)
        reports = {profile[0]: [] for profile in (wireguard, nested)}
        for round_number, order in enumerate(((wireguard, nested), (nested, wireguard)), 1):
            for profile in order:
                reports[profile[0]].extend(run_arm(binary, server, directory, profile, peer, LOSS_PERCENT,
                                                   round_number, seeded, digest))
        qualification = dict(target_mbps=TARGET_MBPS, min_duration_seconds=MIN_SECONDS,
                             streams=STREAMS, bytes_per_stream=STREAM_BYTES,
                             direct_meets_target=reaches_targets(reference),
                             wireguard_meets_target=reaches_targets(reports["wireguard"]),
                             candidate_meets_target=reaches_targets(reports[NESTED]),
                             candidate_mbps={direction: [row["mbps"] for row in reports[NESTED]
                                                         if row["direction"] == direction]
                                             for direction in TARGET_MBPS})
        print("FLCLASH_SUSTAINED_QUALIFICATION=" + json.dumps(qualification, separators=(",", ":")), flush=True)
        if not qualification["direct_meets_target"]:
            raise RuntimeError("SUSTAINED_DIRECT_REFERENCE_BELOW_TARGET")
        if not qualification["candidate_meets_target"]:
            raise RuntimeError("SUSTAINED_CANDIDATE_BELOW_TARGET")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--origin" and sys.argv[2] in ("direct", "wireguard", NESTED):
        serve_origin(sys.argv[2])
    elif len(sys.argv) == 2:
        main(Path(sys.argv[1]).resolve(strict=True))
    else:
        raise SystemExit("Expected the locally built stock FlClash core")

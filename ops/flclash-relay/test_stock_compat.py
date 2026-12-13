#!/usr/bin/env python3
"""Smoke-test the source-built relay with the core from stock FlClash v0.9.5."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'server' / 'admin-oracle'))
from console.flclash_hysteria2 import render_hysteria2


WITNESS_HOST = 'lon.speedtest.clouvider.net'
WITNESS_IP = '5.180.211.133'
WITNESS = f'https://{WITNESS_HOST}/backend/'
DOWNLOAD_BYTES = 1024 * 1024
UPLOAD_BYTES = 192 * 1024
CERT_NAME = 'flclash-relay-smoke.invalid'


class SmokeFailure(RuntimeError):
    pass


class MockPolicy:
    def __init__(self, password):
        self.password = password
        self.lock = threading.Lock()
        self.accepted = 0
        self.rejected = 0
        self.usage = {}
        self.closed = set()
        self.invalid_usage = False

    def handle(self, request):
        with self.lock:
            if not isinstance(request, dict):
                return {'ok': False}
            op = request.get('op')
            if op == 'auth':
                trial = request.get('password')
                if not isinstance(trial, str) or not secrets.compare_digest(trial.encode(), self.password.encode()):
                    self.rejected += 1
                    return {'ok': False}
                session = secrets.token_hex(16)
                self.usage[session] = (0, 0)
                self.accepted += 1
                return {'ok': True, 'id': session}
            if op in {'check', 'close'}:
                session = request.get('id')
                if not isinstance(session, str) or session not in self.usage or session in self.closed:
                    self.invalid_usage = True
                    return {'ok': False}
                totals = (request.get('rx'), request.get('tx'))
                previous = self.usage[session]
                if any(type(value) is not int or value < before for value, before in zip(totals, previous)):
                    self.invalid_usage = True
                    return {'ok': False}
                self.usage[session] = totals
                if op == 'close':
                    self.closed.add(session)
                return {'ok': True}
            return {'ok': False}

    def snapshot(self):
        with self.lock:
            if self.invalid_usage:
                raise SmokeFailure('POLICY_USAGE_INVALID')
            return {'accepted': self.accepted, 'rejected': self.rejected, 'closed': len(self.closed),
                    'rx': sum(value[0] for value in self.usage.values()),
                    'tx': sum(value[1] for value in self.usage.values())}


class PolicyRequest(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(1)
        try:
            request = json.loads(self.rfile.readline(2048))
            result = self.server.policy.handle(request)
            self.wfile.write(json.dumps(result).encode() + b'\n')
        except (OSError, UnicodeError, ValueError):
            return


@contextmanager
def policy_server(path, policy):
    with socketserver.ThreadingUnixStreamServer(str(path), PolicyRequest) as server:
        os.chmod(path, 0o600)
        server.policy = policy
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield
        finally:
            server.shutdown()
            worker.join(timeout=2)


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


@contextmanager
def child(argv, *, env=None, log=None):
    with subprocess.Popen(argv, env=env, stdout=log or subprocess.DEVNULL, stderr=subprocess.STDOUT) as process:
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


def await_value(read, ready, error, *, timeout=12, process=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            break
        value = read()
        if ready(value):
            return value
        time.sleep(0.1)
    raise SmokeFailure(error)


def listener_ready(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=0.2):
            return True
    except OSError:
        return False


@contextmanager
def stock_client(binary, root, relay_port, secret, pin, *, upload_rate=None):
    root.mkdir(mode=0o700)
    port = free_port(socket.SOCK_STREAM)
    profile = render_hysteria2({
        'mixed-port': port, 'allow-lan': False, 'bind-address': '127.0.0.1', 'mode': 'rule',
        'log-level': 'warning', 'ipv6': False, 'tun': {'enable': False},
        'rules': ['MATCH,Proxy UDP'], 'proxies': [],
    }, server='127.0.0.1', port=relay_port, sni=CERT_NAME, password=secret, fingerprint=pin, pacing='throughput')
    if upload_rate == 0:
        profile['proxies'][0].pop('up', None)
    elif upload_rate is not None:
        profile['proxies'][0]['up'] = f'{upload_rate} Mbps'
    file = root / 'profile.yaml'
    file.write_text(json.dumps(profile), encoding='utf-8')
    checked = subprocess.run([binary, '-d', root, '-f', file, '-t'], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, timeout=10)
    if checked.returncode:
        raise SmokeFailure('STOCK_PROFILE_PARSE_FAILED')
    with child([binary, '-d', root, '-f', file]) as process:
        await_value(lambda: listener_ready(port), bool, 'STOCK_HEADLESS_LISTENER_UNAVAILABLE', process=process)
        time.sleep(.25)  # Listener bind precedes Mihomo tunnel readiness.
        yield port


def curl(route, path, *, payload=None, maximum=1024, file=None, max_time=12):
    args = ['curl', '-q', '--silent', '--show-error', '--fail', '--proto', '=https', '--http1.1',
            '--connect-timeout', '5', '--max-time', str(max_time), '--max-filesize', str(maximum),
            '--resolve', f'{WITNESS_HOST}:443:{WITNESS_IP}', '-H', 'Accept-Encoding: identity']
    if route is None:
        args += ['--noproxy', '*']
    else:
        args += ['--socks5', f'127.0.0.1:{route}', '--noproxy', '']
    if payload is not None:
        args += ['-H', 'Expect:', '-H', 'Content-Type: application/octet-stream', '--data-binary', '@-']
    if file is not None:
        args += ['--output', str(file), '--write-out', '%{json}']
    return subprocess.run([*args, WITNESS + path], input=payload, capture_output=True, timeout=max_time + 3)


def public_exit(route):
    result = curl(route, 'getIP.php')
    if result.returncode != 0:
        raise SmokeFailure('DIRECT_WITNESS_UNREACHABLE' if route is None else 'RELAY_EGRESS_WITNESS_FAILED')
    address = ipaddress.IPv4Address(json.loads(result.stdout)['processedString'].strip())
    if not address.is_global:
        raise SmokeFailure('WITNESS_EGRESS_NOT_PUBLIC')
    return address


def check_transfer(port, root, *, upload):
    file = root / ('upload-result' if upload else 'download-result')
    count = UPLOAD_BYTES if upload else DOWNLOAD_BYTES
    body = secrets.token_bytes(count) if upload else None
    path = 'empty.php' if upload else 'garbage.php?ckSize=1'
    result = curl(port, path, payload=body, maximum=8192 if upload else count, file=file)
    stats = json.loads(result.stdout) if result.stdout else {}
    transferred = stats.get('size_upload' if upload else 'size_download', 0)
    if (result.returncode or stats.get('http_code') != 200 or transferred != count
            or (not upload and file.stat().st_size != count)):
        raise SmokeFailure('RELAY_HTTPS_UPLOAD_INCOMPLETE' if upload else 'RELAY_HTTPS_DOWNLOAD_INCOMPLETE')


def compare_upload(core, root, port, password, pin, policy):
    # Only the two QUIC directions on the fresh hosted runner get impairment.
    def tc(*args):
        subprocess.run(['tc', *args], check=True, timeout=5)

    tc('qdisc', 'add', 'dev', 'lo', 'root', 'handle', '1:', 'prio')
    try:
        tc('qdisc', 'add', 'dev', 'lo', 'parent', '1:2', 'handle', '20:', 'netem',
           'delay', '90ms', '8ms', 'rate', '12mbit', 'loss', '1%', 'limit', '160')
        tc('qdisc', 'add', 'dev', 'lo', 'parent', '1:3', 'handle', '30:', 'netem',
           'delay', '90ms', '3ms', 'rate', '100mbit', 'limit', '1800')
        tc('filter', 'add', 'dev', 'lo', 'parent', '1:', 'protocol', 'ip', 'prio', '1', 'u32',
           'match', 'ip', 'protocol', '17', '0xff', 'match', 'ip', 'dport', str(port), '0xffff',
           'police', 'rate', '10mbit', 'burst', '12kb', 'conform-exceed', 'drop/continue')
        for direction, band in [('dport', '1:2'), ('sport', '1:3')]:
            tc('filter', 'add', 'dev', 'lo', 'parent', '1:', 'protocol', 'ip', 'prio', '2', 'u32',
               'match', 'ip', 'protocol', '17', '0xff', 'match', 'ip', direction, str(port), '0xffff',
               'flowid', band)
        # Unrelated loopback traffic, including SOCKS, goes to the unshaped band.
        tc('filter', 'add', 'dev', 'lo', 'parent', '1:', 'protocol', 'ip', 'prio', '3', 'u32',
           'match', 'u32', '0', '0', 'flowid', '1:1')

        payload = secrets.token_bytes(2 * 1024 * 1024)
        for index, rate in enumerate((72, 0, 8, 18, 18, 8, 0, 72)):
            folder = root / f'comparison-{index}'
            before = policy.snapshot()['rx']
            with stock_client(core, folder, port, password, pin, upload_rate=rate) as local:
                public_exit(local)

                def transfer(lane):
                    result = curl(local, 'empty.php', payload=payload, maximum=8192,
                                  file=folder / f'ack-{lane}', max_time=32)
                    record = json.loads(result.stdout) if result.stdout else {}
                    return {'complete': result.returncode == 0 and record.get('http_code') == 200
                            and record.get('size_upload') == len(payload), 'curl_exit': result.returncode}

                started = time.monotonic()
                with ThreadPoolExecutor(3) as workers:
                    rows = list(workers.map(transfer, range(3)))
                elapsed = time.monotonic() - started
                complete = all(row['complete'] for row in rows)
                if complete:
                    await_value(policy.snapshot, lambda row: row['rx'] - before >= 3 * len(payload),
                                'COMPARISON_UPLOAD_ACCOUNTING_MISSING')
                print('FLCLASH_UPLOAD_COMPARISON=' + json.dumps({
                    'mode': 'adaptive' if rate == 0 else f'fixed-{rate}',
                    'completed': complete, 'mbps': round(24 * len(payload) / elapsed / 1e6, 2) if complete else None,
                    'elapsed_seconds': round(elapsed, 2), 'streams': rows,
                }), flush=True)
        tc('-s', 'qdisc', 'show', 'dev', 'lo')
        tc('-s', 'filter', 'show', 'dev', 'lo', 'parent', '1:')
    finally:
        tc('qdisc', 'del', 'dev', 'lo', 'root', 'handle', '1:')


def run(core, relay, comparison=False):
    if os.geteuid() != 0:
        raise SmokeFailure('ROOT_UNIX_POLICY_PEER_REQUIRED')
    os.umask(0o077)
    egress = public_exit(None)
    if str(egress) == WITNESS_IP:
        raise SmokeFailure('WITNESS_MUST_BE_REMOTE')
    password = secrets.token_urlsafe(32)
    policy = MockPolicy(password)
    with tempfile.TemporaryDirectory(prefix='flclash-compat-') as work:
        root = Path(work)
        sock, cert, key = (root / name for name in ('policy.sock', 'server.crt', 'server.key'))
        generated = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                                    'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-keyout', key,
                                    '-out', cert, '-subj', f'/CN={CERT_NAME}', '-addext', f'subjectAltName=DNS:{CERT_NAME}'],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        if generated.returncode:
            raise SmokeFailure('RELAY_TEST_CERT_GENERATION_FAILED')
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text(encoding='ascii'))).hexdigest()
        port = free_port(socket.SOCK_DGRAM)
        env = os.environ | {'FLCLASH_RELAY_LISTEN': f'127.0.0.1:{port}', 'FLCLASH_RELAY_PUBLIC_IPV4': str(egress),
                            'FLCLASH_RELAY_CERT': str(cert), 'FLCLASH_RELAY_KEY': str(key),
                            'FLCLASH_RELAY_POLICY_SOCKET': str(sock), 'FLCLASH_RELAY_DENY_HOST': CERT_NAME}
        daemon_log = root / 'relay.log'
        with policy_server(sock, policy), daemon_log.open('wb') as log, child([relay], env=env, log=log) as daemon:
            await_value(lambda: daemon_log.read_bytes(), lambda data: b'FLCLASH_RELAY_READY' in data,
                        'RELAY_START_FAILED', process=daemon)
            if comparison:
                compare_upload(core, root, port, password, pin, policy)
                return
            with stock_client(core, root / 'denied', port, secrets.token_urlsafe(32), pin) as denied:
                failed = curl(denied, 'getIP.php', max_time=7)
                if failed.returncode == 0:
                    raise SmokeFailure('BAD_RELAY_CREDENTIAL_ALLOWED')
                snapshot = policy.snapshot()
                if snapshot['rejected'] < 1 or snapshot['accepted']:
                    raise SmokeFailure('BAD_RELAY_CREDENTIAL_NOT_VERIFIED')
            print('FLCLASH_RELAY_STOCK_UNAUTHORIZED=REJECTED', flush=True)
            with stock_client(core, root / 'allowed', port, password, pin) as allowed:
                if public_exit(allowed) != egress:
                    raise SmokeFailure('RELAY_EGRESS_MISMATCH')
                check_transfer(allowed, root, upload=False)
                download = await_value(policy.snapshot, lambda row: row['accepted'] and row['tx'] >= DOWNLOAD_BYTES,
                                       'POLICY_DOWNLOAD_ACCOUNTING_MISSING')
                if download['rx'] >= UPLOAD_BYTES:
                    raise SmokeFailure('POLICY_DOWNLOAD_ACCOUNTING_DIRECTION_WRONG')
                check_transfer(allowed, root, upload=True)
                usage = await_value(policy.snapshot, lambda row: row['rx'] - download['rx'] >= UPLOAD_BYTES,
                                    'POLICY_UPLOAD_ACCOUNTING_MISSING')
                print('FLCLASH_RELAY_STOCK_HTTPS=' + json.dumps({
                    'egress_verified': True, 'download_bytes': DOWNLOAD_BYTES, 'upload_bytes': UPLOAD_BYTES,
                    'policy_download_tx': download['tx'], 'policy_download_rx': download['rx'],
                    'policy_upload_rx_delta': usage['rx'] - download['rx'],
                }), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', required=True, type=Path)
    parser.add_argument('--relay', required=True, type=Path)
    parser.add_argument('--compare-upload', action='store_true')
    options = parser.parse_args()
    try:
        run(options.core.resolve(strict=True), options.relay.resolve(strict=True), options.compare_upload)
    except SmokeFailure as exc:
        sys.exit(f'FLCLASH_RELAY_STOCK_SMOKE_FAILED={exc}')
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f'FLCLASH_RELAY_STOCK_SMOKE_FAILED={type(exc).__name__}')

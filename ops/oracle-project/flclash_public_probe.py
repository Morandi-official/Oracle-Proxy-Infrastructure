"""Temporarily measure non-WireGuard QUIC on the existing permitted UDP 8443."""

from contextlib import ExitStack, contextmanager
import hashlib
import hmac
import http.server
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import shlex
import signal
import socket
import stat
import sys
import threading
import time


SCRIPT = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location('public_relay_lab', SCRIPT.with_name('flclash_private_relay_lab.py'))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
spec = importlib.util.spec_from_file_location('existing_public_firewall', SCRIPT.with_name('web_firewall.py'))
firewall = importlib.util.module_from_spec(spec)
spec.loader.exec_module(firewall)
PORT = 8443
RUNTIME_LIMIT = 95
LOCAL_BYTES = 16 * 1024 * 1024


class LocalReceiver(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(22)

    def reply(self, status, body=b''):
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Content-Type', 'application/octet-stream')
        self.end_headers()
        if body:
            self.wfile.write(body)

    def authenticated(self):
        header = self.headers.get('X-FlClash-Probe', '')
        if header.isascii() and hmac.compare_digest(header, self.server.token):
            return True
        self.reply(403)
        return False

    def claim(self, direction):
        if not re.fullmatch(f'/{direction}/[0-3]', self.path):
            self.reply(404)
            return False
        with self.server.lock:
            duplicate = self.path in self.server.claimed
            self.server.claimed.add(self.path)
        if duplicate:
            self.reply(409)
        return not duplicate

    def do_GET(self):
        try:
            if not self.authenticated():
                return
            if self.path == '/ready':
                self.reply(200, b'ok')
            elif self.claim('download'):
                self.reply(200, self.server.payload)
        except OSError:
            pass  # The bounded client may terminate an incomplete transfer.

    def do_POST(self):
        try:
            if not self.authenticated():
                return
            if self.headers.get('Content-Length') != str(LOCAL_BYTES):
                self.reply(400)
                return
            if not self.claim('upload'):
                return
            digest = hashlib.sha256()
            remaining = LOCAL_BYTES
            while remaining:
                part = self.rfile.read(min(remaining, 256 * 1024))
                if not part:
                    self.reply(400)
                    return
                digest.update(part)
                remaining -= len(part)
            self.reply(204 if digest.digest() == self.server.digest else 400)
        except OSError:
            pass

    def log_message(self, *args):
        pass


@contextmanager
def receiver():
    with http.server.ThreadingHTTPServer(('127.0.0.1', 0), LocalReceiver) as service:
        service.token = secrets.token_urlsafe(32)
        service.payload = hashlib.shake_256(service.token.encode('ascii')).digest(LOCAL_BYTES)
        service.digest = hashlib.sha256(service.payload).digest()
        service.claimed = set()
        service.lock = threading.Lock()
        server = threading.Thread(target=service.serve_forever, kwargs={'poll_interval': .1}, daemon=True)
        server.start()
        try:
            yield service
        finally:
            service.shutdown()
            server.join(timeout=2)


def observe_counters():
    path = SCRIPT.parents[2] / 'ops/tailscale/deploy/performance.py'
    spec = importlib.util.spec_from_file_location('public_probe_performance', path)
    performance = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(performance)
    return {'started': time.monotonic(), 'performance': performance,
            'udp': performance.udp_counters(), 'nic': performance.nic_counters('enp0s6'),
            'queues': [row for row in performance.queues('enp0s6') if row['root']]}


def counter_deltas(before):
    performance = before['performance']
    after = [row for row in performance.queues('enp0s6') if row['root']]
    old = before['queues']
    queue = {}
    if len(old) == len(after) == 1 and old[0]['kind'] == after[0]['kind']:
        queue = performance.delta(old[0], {key: value for key, value in after[0].items()
                                          if key in ('drops', 'overlimits', 'requeues')})
    return {'status': 'STATS', 'scope': 'host_aggregate', 'seconds': round(time.monotonic() - before['started'], 3),
            'udp': performance.delta(before['udp'], performance.udp_counters()),
            'nic': performance.delta(before['nic'], performance.nic_counters('enp0s6')),
            'qdisc': queue}


def scope():
    if os.geteuid() != 0 or lab.socket_rows(PORT) or not (lab.CGROUP / 'cgroup.controllers').is_file():
        raise RuntimeError('PUBLIC_RELAY_PORT_NOT_AVAILABLE')
    catalog = json.loads((SCRIPT.parents[2] / 'ops/network/endpoints.json').read_bytes())
    if catalog['active'] != 'primary' or catalog['backup']['public_ipv4'] is not None or catalog['interface'] != 'enp0s6':
        raise RuntimeError('PUBLIC_RELAY_SINGLE_PRIMARY_REQUIRED')
    state = lab.control_state()
    if state['error'] or state['budget']['guard_blocked'] or state['listen_port'] != 51820:
        raise RuntimeError('PUBLIC_RELAY_POLICY_NOT_READY')
    # This existing REDIRECT runs before INPUT. Native WireGuard on 8443
    # already reaches 51820 before the exact temporary QUIC rule can match it.
    lab.run(['iptables', '-w', '5', '-t', 'nat', '-C', 'PREROUTING', *firewall.UDP8443_RULE])
    lab.run(['iptables', '-w', '5', '-C', 'INPUT', *firewall.QUIC_RULE])
    private = str(ipaddress.IPv4Address(catalog['primary']['private_ipv4']))
    public = str(ipaddress.IPv4Address(catalog['primary']['public_ipv4']))
    local = json.loads(lab.run(['ip', '-j', '-4', 'address', 'show', 'dev', 'enp0s6']).stdout)
    if not any(item.get('local') == private for entry in local for item in entry['addr_info']):
        raise RuntimeError('PUBLIC_RELAY_PRIMARY_ADDRESS_NOT_LOCAL')
    return private, public


def cleanup(token):
    _, unit, _ = lab.temporary_names(token)
    executable = Path('/opt') / unit
    # The process is stopped before its exact temporary rules disappear.
    lab.clean(token)
    if executable.exists():
        info = executable.lstat()
        marker = executable / 'probe-owner'
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or not marker.is_file() or marker.is_symlink() or marker.read_text() != token):
            raise RuntimeError('PUBLIC_RELAY_EXECUTABLE_DIRECTORY_UNTRUSTED')
        try:
            shutil.rmtree(executable)
        except FileNotFoundError:
            if executable.exists():
                raise


def install_rules(unit, lease, private, source):
    lab.run(['ipset', 'create', lease, 'hash:ip', 'family', 'inet', 'maxelem', '1',
             'timeout', str(RUNTIME_LIMIT)])
    lab.run(['ipset', 'add', lease, source])
    match = (f'-i enp0s6 -d {private}/32 -p udp --dport {PORT} '
             f'-m comment --comment {unit}')
    # The source remains blocked after exhausting its quota or lease. These
    # rules see only packets which the existing kernel redirect did not take.
    allow = f'-s {source}/32 -m set --match-set {lease} src -m quota --quota {96 * 1024 * 1024}'
    allowed_source = f'-m set --match-set {lease} src'
    other_sources = f'-m set ! --match-set {lease} src'
    rules = (f'*filter\n-I INPUT 1 {match} {other_sources} -j DROP\n'
             f'-I INPUT 1 {match} {allowed_source} -j DROP\n-I INPUT 1 {match} {allow} -j ACCEPT\nCOMMIT\n')
    lab.run(['iptables-restore', '-w', '5', '--noflush'], input=rules)
    observed = lab.run(['iptables', '-w', '5', '-S', 'INPUT']).stdout.splitlines()
    head = [row for row in observed if row.startswith('-A INPUT ')][:3]
    if len(head) != 3 or any(unit not in shlex.split(row) for row in head):
        raise RuntimeError('PUBLIC_RELAY_FIREWALL_ORDER_UNVERIFIED')


def serve(value):
    local_origin = isinstance(value, dict) and value.get('local_receiver') is True
    fields = {'direct_source', 'password', 'local_receiver'} if local_origin else {'direct_source', 'password'}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError('PUBLIC_RELAY_REQUEST_INVALID')
    source = ipaddress.IPv4Address(value['direct_source'])
    if not source.is_global or not re.fullmatch(r'[A-Za-z0-9_-]{43}', value['password']):
        raise ValueError('PUBLIC_RELAY_CALLER_INVALID')
    private, public = scope()
    if str(source) == public:
        raise ValueError('PUBLIC_RELAY_EXTERNAL_CALLER_REQUIRED')
    token = secrets.token_hex(8)
    directory, unit, lease = lab.temporary_names(token)
    executable_directory = Path('/opt') / unit
    watchdog = unit + '-cleanup'
    deadline = time.monotonic() + RUNTIME_LIMIT - 5
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as lock, ExitStack() as local:
        lock.bind('\0' + lab.PREFIX + 'lock')
        lab.run(['systemd-run', '--quiet', '--collect', '--unit=' + watchdog, f'--on-active={RUNTIME_LIMIT}s',
                 '--timer-property=AccuracySec=1s', '--property=Type=oneshot', '--property=TimeoutStartSec=30s',
                 sys.executable, '-I', '-B', str(SCRIPT), '--cleanup', token])
        try:
            lab.run(['systemctl', 'is-active', '--quiet', watchdog + '.timer'])
            directory.mkdir()
            directory.chmod(0o711)
            executable_directory.mkdir()
            (executable_directory / 'probe-owner').write_text(token)
            executable_directory.chmod(0o711)
            sink = local.enter_context(receiver()) if local_origin else None
            origins = (('127.0.0.1', sink.server_port),) if sink is not None else lab.ORIGINS
            executable, config, pin, credentials = lab.stage(
                directory, unit, value['password'], executable_directory=executable_directory, origins=origins,
            )
            if scope() != (private, public):
                raise RuntimeError('PUBLIC_RELAY_SCOPE_CHANGED')
            install_rules(unit, lease, private, str(source))
            lab.start_service(directory, unit, executable, config, credentials, private, str(source),
                              port=PORT, origins=origins)
            ready = {'status': 'READY', 'gateway': public, 'port': PORT, 'fingerprint': pin}
            if sink is not None:
                ready.update(receiver_port=sink.server_port, receiver_token=sink.token, receiver_bytes=LOCAL_BYTES)
                before = observe_counters()
            print(json.dumps(ready), flush=True)
            action = lab.stdin_line(deadline, 5)
            if action == b'STATS' and sink is not None:
                print(json.dumps(counter_deltas(before)), flush=True)
                action = lab.stdin_line(deadline, 4)
            if action not in (None, b'', b'STOP'):
                raise ValueError('PUBLIC_RELAY_STOP_INVALID')
        finally:
            for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, signal.SIG_IGN)
            cleanup(token)
            lab.run(['systemctl', 'stop', watchdog + '.timer'], accepted=(0, 5))
            print('PRIVATE_RELAY_CLEANUP=PASS', flush=True)


if __name__ == '__main__':
    try:
        os.umask(0o077)
        if len(sys.argv) == 3 and sys.argv[1] == '--cleanup' and os.geteuid() == 0:
            cleanup(sys.argv[2])
        elif len(sys.argv) == 1:
            for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, lab.stop_now)
            line = lab.stdin_line(time.monotonic() + 10, 4096)
            if line in (b'', b'{"inspect":true}'):
                scope()
                print('PUBLIC_RELAY_PREFLIGHT=PASS', flush=True)
            else:
                serve(json.loads(line))
        else:
            raise ValueError('PUBLIC_RELAY_INVOCATION_INVALID')
    except Exception as error:
        code = str(error)
        if not re.fullmatch(r'(?:PUBLIC_RELAY|RELAY)_[A-Z0-9_]{1,70}', code):
            code = 'PUBLIC_RELAY_' + type(error).__name__.upper()
        print('PRIVATE_RELAY_ERROR=' + code, flush=True)
        sys.exit(1)

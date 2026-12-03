"""Authorize direct Hysteria2 and account for its application bytes in the existing ledger."""

import base64
from contextlib import contextmanager
from dataclasses import dataclass
import datetime as dt
import grp
import hmac
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import sqlite3
import stat
import struct
import subprocess
import time


DATABASE = Path('/var/lib/oracle-proxy-control/ledger.sqlite3')
ISSUER_KEY = Path('/etc/oracle-flclash/issuer.key')
SOCKET = Path('/run/oracle-flclash-policy/policy.sock')
RELAY_USER = 'oracle-flclash-relay'
ISSUER_GROUP = 'oracle-proxy-admin'
DOMAIN = b'flclash-hysteria2/v1\0'
TOKEN = re.compile(r'([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})', re.ASCII)
SESSION_ID = re.compile(r'[0-9a-f]{32}', re.ASCII)
CONTROL_LEASE = 20
SESSION_IDLE = 30
CLOSE_RETRY = 15
MAX_SESSIONS = 512
MAX_BYTES = 10**16
MAX_REQUEST = 512
REQUEST_TIMEOUT = 0.5
SOCKET_TIMEOUT = 1.5
NETLINK_TIMEOUT = 0.3
SQLITE_TIMEOUT = 0.15
PEERCRED = struct.Struct('iII')
DENIED = {'ok': False}
SETTLED = {'ok': True}


@dataclass(frozen=True)
class Binding:
    peer: str
    account: str
    addresses: frozenset
    ipv4: str


@dataclass
class Session:
    binding: Binding
    touched: float
    rx: int = 0
    tx: int = 0
    denied: bool = False
    closed: bool = False


def account_peer(password, signing_key):
    match = TOKEN.fullmatch(password) if isinstance(password, str) else None
    if not match:
        return None
    encoded, signature = (value.encode('ascii') for value in match.groups())
    raw = base64.urlsafe_b64decode(encoded + b'=')
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).rstrip(b'=') != encoded:
        return None
    expected = base64.urlsafe_b64encode(hmac.digest(signing_key, DOMAIN + encoded, 'sha256')).rstrip(b'=')
    if not hmac.compare_digest(expected, signature):
        return None
    return base64.b64encode(raw).decode('ascii')


def host_networks(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 2:
        raise ValueError('peer address count')
    networks = frozenset(ipaddress.ip_network(value, strict=True) for value in values if isinstance(value, str))
    if len(networks) != len(values) or any(
        network.prefixlen != network.max_prefixlen or not network.network_address.is_private
        or network.network_address.is_unspecified or network.network_address.is_loopback
        or network.network_address.is_link_local or network.network_address.is_multicast
        for network in networks
    ):
        raise ValueError('peer host addresses')
    return networks


class KernelPolicy:
    """Read the primary key/address binding and the currently enforced leases."""

    def __init__(self):
        self.peers = {}
        self.observed = float('-inf')

    def __call__(self, binding):
        try:
            now = time.monotonic()
            if now - self.observed >= 1:
                result = subprocess.run(
                    ['/usr/bin/wg', 'show', 'wg0', 'allowed-ips'],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    text=True, timeout=NETLINK_TIMEOUT, check=True,
                )
                lines = result.stdout.splitlines()
                if len(result.stdout) > 65536 or len(lines) > 512:
                    return False
                peers = {}
                for line in lines:
                    key, raw = line.split(maxsplit=1)
                    if key in peers:
                        return False
                    peers[key] = raw.replace(',', ' ').split()
                self.peers = peers
                self.observed = now
            if host_networks(self.peers.get(binding.peer, [])) != binding.addresses:
                return False
            return all(subprocess.run(
                ['/usr/sbin/ipset', 'test', name, binding.ipv4],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=NETLINK_TIMEOUT, check=False,
            ).returncode == 0 for name in ('OPXOK4', 'OPXALL4'))
        except (OSError, subprocess.SubprocessError, ValueError):
            return False


class Policy:
    def __init__(self, database, signing_key, ledger_type, kernel, now=time.time, monotonic=time.monotonic):
        self.db = database
        self.db.row_factory = sqlite3.Row
        self.key = signing_key
        self.kernel = kernel
        self.now = now
        self.monotonic = monotonic
        self.sample_time = int(now())
        self.sessions = {}
        # Ledger initializes in autocommit, never in a live accounting transaction.
        required = {'user_cycles', 'cycle_usage', 'cycle_daily'}
        tables = {row[0] for row in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if self.db.in_transaction or not required <= tables:
            raise ValueError('account ledger unavailable')
        self.ledger = ledger_type(self.db, lambda: self.sample_time)

    def kv(self, key):
        row = self.db.execute('SELECT value FROM kv WHERE key=?', (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def calendar_month(self):
        return dt.datetime.fromtimestamp(self.sample_time, dt.timezone.utc).strftime('%Y-%m')

    def global_allowed(self):
        last_sample = self.kv('last_sample')
        if type(last_sample) is not int or not 0 <= self.sample_time - last_sample < CONTROL_LEASE:
            return False
        budget = self.kv('budget')
        if not isinstance(budget, dict) or type(budget.get('guard_enabled')) is not bool:
            return False
        if not budget['guard_enabled']:
            return True
        if budget.get('period') != self.calendar_month() or budget.get('baseline_gaps', 0) != self.kv('accounting_gaps'):
            return False
        prior, anchor, limit, reserve, measured = (
            budget.get('prior_usage_bytes'), budget.get('anchor_total'), budget.get('limit_bytes'),
            budget.get('reserve_bytes'), self.kv('nic_total'),
        )
        if any(type(value) is not int or value < 0 for value in (prior, anchor, limit, reserve, measured)):
            return False
        return prior + max(0, measured - anchor) < limit - reserve

    def permitted(self, peer):
        if not self.global_allowed():
            return None
        row = self.db.execute('''
            SELECT d.user_id, d.addresses, u.enabled, u.expires, u.quota,
                   coalesce(i.access, 'primary') AS access,
                   r.download_bps, r.upload_bps
            FROM devices d JOIN users u ON u.id=d.user_id
            JOIN user_cycles c ON c.user_id=u.id
            LEFT JOIN ingress_policies i ON i.user_id=u.id
            LEFT JOIN user_rates r ON r.user_id=u.id
            WHERE d.key=?
              AND NOT EXISTS (SELECT 1 FROM revoked_devices WHERE key=d.key)
              AND NOT EXISTS (SELECT 1 FROM deleted_devices WHERE key=d.key)
              AND NOT EXISTS (SELECT 1 FROM deleted_users WHERE user_id=u.id)
        ''', (peer,)).fetchone()
        if row is None or row['enabled'] != 1 or (row['expires'] is not None and row['expires'] <= self.sample_time):
            return None
        if row['access'] not in ('primary', 'both') or row['download_bps'] or row['upload_bps']:
            return None
        if row['quota'] is not None:
            usage = self.ledger.used(row['user_id'])
            if usage['rx'] + usage['tx'] >= row['quota']:
                return None
        addresses = host_networks(json.loads(row['addresses']))
        ipv4 = [str(item.network_address) for item in addresses if item.version == 4]
        if len(ipv4) != 1:
            return None
        return Binding(peer, row['user_id'], addresses, ipv4[0])

    @contextmanager
    def transaction(self, *, write=False):
        self.db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
        try:
            self.sample_time = int(self.now())
            yield
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def charge(self, binding, rx, tx):
        # The physical NIC already accounts for the relay in server totals.
        if not self.db.execute('SELECT 1 FROM user_cycles WHERE user_id=?', (binding.account,)).fetchone():
            raise ValueError('account cycle unavailable')
        self.ledger.add(binding.account, rx, tx)
        month = self.calendar_month()
        for kind, key in (('peer', binding.peer), ('user', binding.account)):
            self.db.execute('''
                INSERT INTO usage(month,kind,key,rx,tx) VALUES (?,?,?,?,?)
                ON CONFLICT(month,kind,key) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx
            ''', (month, kind, key, rx, tx))
        self.db.execute('''
            INSERT INTO usage_hourly(hour,user_id,rx,tx) VALUES (?,?,?,?)
            ON CONFLICT(user_id,hour) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx
        ''', (self.sample_time // 3600 * 3600, binding.account, rx, tx))

    def prune(self):
        now = self.monotonic()
        for identifier, session in tuple(self.sessions.items()):
            if now - session.touched >= (CLOSE_RETRY if session.closed else SESSION_IDLE):
                del self.sessions[identifier]

    def auth(self, password):
        peer = account_peer(password, self.key)
        if peer is None or len(self.sessions) >= MAX_SESSIONS:
            return DENIED
        with self.transaction():
            binding = self.permitted(peer)
        if binding is None or not self.kernel(binding):
            return DENIED
        with self.transaction():
            if self.permitted(peer) != binding:
                return DENIED
        identifier = secrets.token_hex(16)
        if identifier in self.sessions:
            return DENIED
        self.sessions[identifier] = Session(binding, self.monotonic())
        return {'ok': True, 'id': identifier}

    def progress(self, identifier, rx, tx, *, close):
        session = self.sessions.get(identifier)
        if session is None or rx < session.rx or tx < session.tx:
            return DENIED
        if session.closed:
            return SETTLED if close and (rx, tx) == (session.rx, session.tx) else DENIED
        received = rx - session.rx
        sent = tx - session.tx
        binding = session.binding
        kernel_ok = not (close or session.denied) and self.kernel(binding)
        with self.transaction(write=bool(received or sent)):
            if received or sent:
                # Charge already forwarded traffic to the authenticated owner,
                # including the final sample after disabling or moving the peer.
                self.charge(binding, received, sent)
            allowed = kernel_ok and self.permitted(binding.peer) == binding
        session.rx, session.tx = rx, tx
        session.touched = self.monotonic()
        if close:
            session.closed = True
            return SETTLED
        session.denied = not allowed
        return SETTLED if allowed else DENIED

    def request(self, value):
        self.prune()
        if not isinstance(value, dict):
            return DENIED
        operation = value.get('op')
        if operation == 'auth' and set(value) == {'op', 'password'}:
            return self.auth(value['password'])
        if operation in ('check', 'close') and set(value) == {'op', 'id', 'rx', 'tx'}:
            identifier = value['id']
            rx, tx = value['rx'], value['tx']
            if (isinstance(identifier, str) and SESSION_ID.fullmatch(identifier)
                    and type(rx) is int and type(tx) is int and 0 <= rx <= MAX_BYTES and 0 <= tx <= MAX_BYTES):
                return self.progress(identifier, rx, tx, close=operation == 'close')
        return DENIED


def fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate field')
    return result


def receive(client):
    deadline = time.monotonic() + REQUEST_TIMEOUT
    line = bytearray()
    while len(line) < MAX_REQUEST:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        client.settimeout(remaining)
        part = client.recv(MAX_REQUEST - len(line))
        if not part:
            return None
        line.extend(part)
        if b'\n' in part:
            if line.count(b'\n') != 1 or not line.endswith(b'\n'):
                return None
            return json.loads(line, object_pairs_hook=fields)
    return None


def serve_client(client, policy, relay_uid):
    try:
        _, uid, _ = PEERCRED.unpack(client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEERCRED.size))
        if uid != relay_uid:
            return
        result = policy.request(receive(client))
    except (OSError, sqlite3.Error, ValueError, OverflowError, TypeError):
        result = DENIED
    try:
        client.settimeout(REQUEST_TIMEOUT)
        client.sendall(json.dumps(result, separators=(',', ':')).encode('ascii') + b'\n')
    except OSError:
        pass


def issuer_key(path, key_group):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != key_group
                or stat.S_IMODE(info.st_mode) != 0o640 or info.st_size != 32):
            raise ValueError('issuer key permissions')
        key = os.read(fd, 33)
        if len(key) != 32:
            raise ValueError('issuer key size')
        return key
    finally:
        os.close(fd)


def billing_type():
    path = Path(__file__).with_name('billing.py')
    spec = importlib.util.spec_from_file_location('oracle_relay_billing', path)
    billing = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(billing)
    return billing.Ledger


def main():
    if os.geteuid() != 0:
        raise ValueError('root service required')
    os.umask(0o077)
    relay = pwd.getpwnam(RELAY_USER)
    group = grp.getgrnam(RELAY_USER)
    key_group = grp.getgrnam(ISSUER_GROUP)
    runtime = SOCKET.parent.lstat()
    database = DATABASE.lstat()
    if (relay.pw_uid == 0 or group.gr_gid == 0 or relay.pw_gid != group.gr_gid
            or not stat.S_ISDIR(runtime.st_mode) or runtime.st_uid != 0 or runtime.st_gid != group.gr_gid
            or stat.S_IMODE(runtime.st_mode) != 0o750 or not stat.S_ISREG(database.st_mode)
            or database.st_uid != 0 or database.st_mode & 0o022):
        raise ValueError('policy socket or ledger permissions')
    key = issuer_key(ISSUER_KEY, key_group.gr_gid)
    db = sqlite3.connect(DATABASE.as_uri() + '?mode=rw', uri=True, timeout=SQLITE_TIMEOUT, isolation_level=None)
    try:
        if db.execute('PRAGMA journal_mode').fetchone()[0] != 'wal':
            raise ValueError('policy ledger WAL required')
        db.execute('PRAGMA synchronous=FULL')
        policy = Policy(db, key, billing_type(), KernelPolicy())
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(SOCKET))
            try:
                os.chown(SOCKET, 0, group.gr_gid)
                os.chmod(SOCKET, 0o660)
                listener.listen(32)
                listener.settimeout(SOCKET_TIMEOUT)
                print('FLCLASH_POLICY_READY', flush=True)
                while True:
                    try:
                        client, _ = listener.accept()
                    except TimeoutError:
                        policy.prune()
                        continue
                    with client:
                        serve_client(client, policy, relay.pw_uid)
            finally:
                SOCKET.unlink(missing_ok=True)
    finally:
        db.close()


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, sqlite3.Error, ValueError):
        raise SystemExit('FLCLASH_POLICY_START_FAILED') from None

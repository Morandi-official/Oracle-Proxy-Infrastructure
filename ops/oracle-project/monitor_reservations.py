"""Bounded review of retired test addresses. Never read a WireGuard configuration."""
from collections import Counter
from contextlib import closing
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import sqlite3
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
LEDGER = Path('/var/lib/oracle-proxy-control/ledger.sqlite3')
AGENT = Path('/usr/local/libexec/oracle-project/control-agent.py')
WINDOWS = '0.2.2+1d595973ffc24ccfed468f5b6f768a40f086e0fb'
HOSTED = r'(?:fv-az[0-9]+-[0-9]+|runnervm[a-z0-9]{1,32})'
ULA = ipaddress.ip_network('fd42:6f70:78:77::/64')
NATIVE = 'system:client-api'


def fingerprint(key):
    return hashlib.sha256(key.encode()).hexdigest()[:12]


def checked(path, private=False):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_nlink != 1
            or info.st_mode & (0o077 if private else 0o022)):
        raise ValueError('UNTRUSTED_MONITOR_METADATA')
    return info


def observation():
    def query(*args):
        return subprocess.run(args, check=True, text=True, capture_output=True, stdin=subprocess.DEVNULL,
                              timeout=4).stdout

    if query('systemctl', 'is-active', 'oracle-proxy-control.service').strip() != 'active':
        raise ValueError('CONTROLLER_NOT_READY')
    sources = HERE.parents[1] / 'server/admin-oracle/control'
    matching = True
    for name in ('agent.py', 'ingress.py', 'ipv6_addresses.py'):
        target = AGENT if name == 'agent.py' else AGENT.with_name(name)
        checked(target)
        matching &= target.read_bytes() == (sources / name).read_bytes()
    # Only metadata. Require these files to predate the hosted key generation.
    config = Path('/etc/wireguard/wg0.conf')
    updated = checked(config, True).st_ctime
    backup = config.with_name('wgopbackup.conf')
    if backup.is_symlink() or backup.exists():
        updated = max(updated, checked(backup, True).st_ctime)
    interfaces = query('wg', 'show', 'interfaces').split()
    if 'wg0' not in interfaces or set(interfaces) - {'wg0', 'wgopbackup'}:
        raise ValueError('UNKNOWN_WIREGUARD_INTERFACES')
    keys, networks = set(), []
    for interface in interfaces:
        for row in query('wg', 'show', interface, 'allowed-ips').splitlines():
            key, allowed = row.split('\t', 1)
            keys.add(key)
            networks.extend(ipaddress.ip_network(ip) for ip in allowed.replace(',', ' ').split()
                            if ip != '(none)')
    data = json.loads(query('ip', '-j', '-4', 'address', 'show', 'dev', 'wg0'))
    gateway, = [ipaddress.ip_interface(f"{item['local']}/{item['prefixlen']}")
                for device in data for item in device['addr_info'] if item['family'] == 'inet']
    if not gateway.ip.is_private or gateway.network.prefixlen != 24:
        raise ValueError('UNEXPECTED_ADDRESS_POOL')
    leases = set()
    for family in ('4', '6'):
        for line in query('ipset', 'save', 'OPXOK' + family).splitlines():
            parts = line.split()
            if parts and parts[0] == 'add':
                leases.add(ipaddress.ip_address(parts[2]))
    return matching, updated, gateway, keys, networks, leases


# The administration DB belongs to the application. Open it with the web
# service's own UID, with no privilege to write the control database.
WEB_CHECK = """
import hashlib,json,sqlite3,sys,uuid
db = sqlite3.connect('file:/var/lib/oracle-proxy-admin/admin.sqlite3?mode=ro', uri=True, timeout=2)
db.execute('PRAGMA query_only=ON')
salt, records = json.load(sys.stdin)
owners = {str(uuid.UUID(uid)):hashlib.sha256((salt + name.casefold()).encode()).hexdigest()
          for uid, name in db.execute('SELECT user_id,username FROM console_clientaccount')}
result = []
for key, owner, at, fingerprint in records:
    if owner not in owners: continue
    if db.execute('SELECT 1 FROM console_clientsession WHERE public_key=?', (key,)).fetchone(): continue
    if db.execute('SELECT 1 FROM console_flclashprofile WHERE public_key=?', (key,)).fetchone(): continue
    proof = db.execute('''SELECT 1 FROM console_audit WHERE actor='system:client-api'
        AND action='device.deleted' AND resource=? AND abs(strftime('%s',occurred_at)-?)<=15''',
        (fingerprint, at)).fetchall()
    if len(proof) == 1: result.append([fingerprint, owners[owner]])
print(json.dumps(result))
"""


def web_evidence(salt, rows):
    account = pwd.getpwnam('oracle-proxy-admin')
    req = [(row['key'], row['user_id'], row['deleted_at'], fingerprint(row['key'])) for row in rows]
    result = subprocess.run(['/usr/bin/python3', '-I', '-B', '-c', WEB_CHECK],
                            input=json.dumps((salt, req)), capture_output=True, text=True,
                            user=account.pw_uid, group=account.pw_gid, extra_groups=[], timeout=6, check=True)
    pairs = json.loads(result.stdout)
    matches = {value for _, value in pairs}
    if len(matches) != 1:
        return set()
    print('CI_MONITOR_ACCOUNT_CHECK=' + matches.pop(), flush=True)
    return {fp for fp, _ in pairs}


def eligible(db, jobs, salt, live, now, evidence=web_evidence):
    matching, updated, gateway, keys, networks, leases = live
    stats = Counter(controller_match=int(matching))
    occupied, hashes = Counter(), Counter()
    for key, raw in db.execute('SELECT key, addresses FROM devices'):
        hashes[fingerprint(key)] += 1
        occupied.update(ipaddress.ip_network(addr) for addr in json.loads(raw))
    candidates = []
    rows = db.execute('''
        SELECT d.*, e.machine_name, e.client_version, e.confirmed_at, x.deleted_at
        FROM devices d JOIN device_enrollments e ON d.key=e.key AND d.user_id=e.user_id
        JOIN deleted_devices x ON d.key=x.key JOIN revoked_devices r ON d.key=r.key
        WHERE d.owned=1 AND e.confirmed_at>0 AND x.deleted_at>=e.confirmed_at
          AND x.deleted_at-e.confirmed_at<=300 AND x.deleted_at<=?
        ORDER BY e.confirmed_at,d.key
    ''', (now - 7*86400,)).fetchall()
    stats['retired_short'] = len(rows)
    for row in rows:
        name, version = row['name'], row['client_version']
        if name == 'Android port monitor':
            stats['android_labels'] += 1
            if version != '0.2.2-android':
                continue
            platform = 'android'
        elif name == row['machine_name'] and re.fullmatch(HOSTED, name, re.I):
            stats['hosted_labels'] += 1
            if version != WINDOWS:
                continue
            platform = 'windows'
        else:
            continue
        stats[platform] += 1
        start, end = row['confirmed_at'], row['deleted_at']
        runs = [run for run, job in jobs.items() if job[platform][0]-3 <= start <= end <= job[platform][1]+3]
        if len(runs) != 1:
            continue
        stats['job_match'] += 1
        key = row['key']
        mark = fingerprint(key)
        events = db.execute('''SELECT actor,action,at FROM audit WHERE resource=?
               AND action IN ('peer.create','peer.delete','peer.assign','device.confirmed') ORDER BY id''',
                            (mark,)).fetchall()
        if hashes[mark] != 1 or [tuple(x[:2]) for x in events] != [
                (NATIVE, 'peer.create'), (NATIVE, 'device.confirmed'), (NATIVE, 'peer.delete')]:
            continue
        if not (start-10 <= events[0][2] <= start == events[1][2] and end == events[2][2]):
            continue
        stats['audit_match'] += 1
        if updated >= jobs[runs[0]][platform][0]-60:
            continue
        stats['config_predates_job'] += 1
        addresses = [ipaddress.ip_network(a) for a in json.loads(row['addresses'])]
        if len(addresses) != 2 or any(a.prefixlen != a.max_prefixlen for a in addresses):
            continue
        v4, v6 = [a.network_address for a in addresses]
        if (v4.version != 4 or v4 not in gateway.network or v4 in
                (gateway.ip, gateway.network.network_address, gateway.network.broadcast_address)
                or v6 != ULA.network_address + int(v4)):
            continue
        if (key in keys or {v4, v6} & leases or any(occupied[a] != 1 for a in addresses)
                or any(a.overlaps(n) for a in addresses for n in networks if a.version == n.version)):
            continue
        candidates.append((runs[0], platform, dict(row)))
    stats['detached'] = len(candidates)
    verified = evidence(salt, [r for _, _, r in candidates])
    counts = Counter((run, platform) for run, platform, _ in candidates)
    result = []
    for run in jobs:
        if not all(counts[run, platform] == 1 for platform in ('windows','android')):
            continue
        pair = [row for job, _, row in candidates if job == run]
        if (len({r['user_id'] for r in pair}) == 1 and
                all(fingerprint(r['key']) in verified for r in pair)):
            result.extend(pair)
    stats['verified_pairs'] = len(result)//2
    print('CI_MONITOR_REVIEW=' + json.dumps(dict(stats), sort_keys=True), flush=True)
    return result if matching else []


def inventory(db):
    """Count broad historical evidence classes only. Never select rows for release here."""
    categories = Counter()
    for row in db.execute('''
        SELECT d.name, e.machine_name, e.client_version, u.name AS user_name,
        r.key IS NOT NULL AS revoked, x.key IS NOT NULL AS deleted, d.owned,
        du.user_id IS NOT NULL AS account_deleted
        FROM devices d LEFT JOIN device_enrollments e ON d.key=e.key AND d.user_id=e.user_id
        LEFT JOIN revoked_devices r ON d.key=r.key LEFT JOIN deleted_devices x ON x.key=d.key
        LEFT JOIN users u ON d.user_id=u.id LEFT JOIN deleted_users du ON du.user_id=u.id
    '''):
        name = row['name']
        if name == 'Android port monitor':
            category = 'port-monitor'
        elif re.fullmatch(HOSTED, row['machine_name'] or '', re.I):
            category = 'hosted'
        elif name.startswith('Android CI '):
            category = 'android-ci'
        elif name.startswith('CI FlClash UDP '):
            category = 'flclash-probe'
        elif (row['user_name'] or '').startswith('ci-flclash-'):
            category = 'ci-subscription'
        elif row['client_version'] == 'FlClash-UDP-v1':
            category = 'subscription'
        elif not row['client_version']:
            category = 'no-enrollment'
        elif 'android' in row['client_version']:
            category = 'other-android'
        else:
            category = 'other'
        state = 'deleted' if row['deleted'] and row['revoked'] else 'revoked' if row['revoked'] else 'live'
        categories[category+'-'+state] += 1
    print('CI_MONITOR_INVENTORY=' + json.dumps(dict(categories), sort_keys=True), flush=True)


def inspect(salt, revision):
    if (os.geteuid() != 0 or not re.fullmatch('[0-9a-f]{64}', salt)
            or not re.fullmatch('[0-9a-f]{40}', revision)
            or json.loads((HERE / 'request.json').read_text()) !=
            {'operation':'deploy','request_id':'flclash-hysteria2-rollout'}):
        raise ValueError('SEALED_CI_REVIEW_REQUIRED')
    jobs = json.loads((HERE / 'retired-monitor-jobs.json').read_text())
    for suffix in ('', '-wal', '-shm'):
        checked(Path(str(LEDGER)+suffix), True)
    with closing(sqlite3.connect(LEDGER.as_uri()+'?mode=ro', uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        inventory(db)
        rows = eligible(db, jobs, salt, observation(), int(time.time()))
    print('CI_MONITOR_ELIGIBLE=' + str(len(rows)), flush=True)
    print('CI_MONITOR_PLAN=' + digest(rows, revision, salt), flush=True)
    return rows


def digest(rows, revision, salt):
    return hashlib.sha256(json.dumps([revision, salt, rows], sort_keys=True).encode()).hexdigest()


def backup(db, directory):
    """Consistent root-only backup including committed changes in WAL."""
    import tempfile
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError('UNTRUSTED_CONTROL_DIRECTORY')
    with tempfile.NamedTemporaryFile(prefix='.before-monitor-archive-', suffix='.sqlite3',
                                     dir=directory, delete=False) as file:
        started = time.monotonic()

        def limit(status, remaining, total):
            if time.monotonic() - started > 15:
                raise ValueError('BACKUP_TIME_LIMIT')

        with closing(sqlite3.connect(file.name)) as copy:
            db.backup(copy, pages=256, progress=limit)
            if copy.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                raise ValueError('BACKUP_VALIDATION_FAILED')
        os.fsync(file.fileno())
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    print('CI_MONITOR_LEDGER_BACKUP=VERIFIED', flush=True)


def archive_exact(db, rows, plan, now):
    """Move retired address bindings atomically. Key tombstones remain authoritative."""
    if not db.in_transaction or len(rows) != 28 or len({r['key'] for r in rows}) != 28:
        raise ValueError('EXACT_BATCH_REQUIRED')
    if [c[1] for c in db.execute('PRAGMA table_info(devices)')] != ['key','user_id','name','addresses','owned']:
        raise ValueError('UNEXPECTED_DEVICE_SCHEMA')
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND tbl_name IN ('devices','audit')").fetchone():
        raise ValueError('UNEXPECTED_DEVICE_TRIGGER')
    # One archived batch only. The table's existence also rejects a repeated operation.
    db.execute('''CREATE TABLE archived_monitor_devices_v1(
        key TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL,
        addresses TEXT NOT NULL, owned INTEGER NOT NULL, archived_at INTEGER NOT NULL,
        batch TEXT NOT NULL)''')
    for row in rows:
        values = tuple(row[field] for field in ('key','user_id','name','addresses','owned'))
        saved = db.execute('''INSERT INTO archived_monitor_devices_v1
            SELECT key,user_id,name,addresses,owned,?,? FROM devices
            WHERE key=? AND user_id=? AND name=? AND addresses=? AND owned=? AND owned=1
              AND key IN (SELECT key FROM deleted_devices)
              AND key IN (SELECT key FROM revoked_devices)''', (now,plan,*values))
        if saved.rowcount != 1:
            raise ValueError('RETIRED_BINDING_CHANGED')
        moved = db.execute('''DELETE FROM devices
            WHERE key=? AND key IN (SELECT key FROM archived_monitor_devices_v1 WHERE batch=?)''',
                           (row['key'],plan))
        if moved.rowcount != 1:
            raise ValueError('RESERVATION_ARCHIVE_FAILED')
    db.execute('INSERT INTO audit(at,actor,action,resource) VALUES (?,?,?,?)',
               (now, 'system:maintenance', 'monitor.bindings.archived', plan[:12]))
    count, = db.execute('''SELECT COUNT(*) FROM archived_monitor_devices_v1 a
        JOIN deleted_devices d USING(key) JOIN revoked_devices r USING(key)
        JOIN device_enrollments e ON e.key=a.key AND e.user_id=a.user_id
        WHERE a.batch=? AND NOT EXISTS (SELECT 1 FROM devices WHERE key=a.key)''', (plan,)).fetchone()
    if count != 28:
        raise ValueError('ARCHIVE_POSTCONDITION_FAILED')


def health(revision, free):
    result = subprocess.run([sys.executable, '-I', '-B', str(HERE / 'flclash_relay.py'), 'inspect', revision],
                            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=45, check=True)
    report = result.stdout.splitlines()
    required = ['FLCLASH_CONTROL_FRESH=1','FLCLASH_BUDGET_BLOCKED=0','FLCLASH_POLICY_SAMPLE=7/7',
                'FLCLASH_RELAY_INSPECT=ACTIVE','FLCLASH_CERT_VALID_24H=PASS',f'FLCLASH_FREE_IPV4={free}',
                f'FLCLASH_RESERVED_ROWS={253-free}', f'FLCLASH_RETIRED_ROWS={246-free}']
    if any(report.count(line) != 1 for line in required):
        raise ValueError('UNEXPECTED_LIVE_STATE')
    print(f'CI_MONITOR_HEALTH=ACTIVE LEASES=7/7 FREE_IPV4={free}', flush=True)


def apply_archive(revision, salt, plan):
    # This path is opt-in and cannot be reached from a schedule or preflight.
    if not re.fullmatch('[0-9a-f]{64}', plan):
        raise ValueError('PLAN_REQUIRED')
    rows = inspect(salt, revision)
    if len(rows) != 28 or digest(rows, revision, salt) != plan:
        raise ValueError('REVIEW_CHANGED')
    health(revision, 0)
    with closing(sqlite3.connect(LEDGER.as_uri()+'?mode=rw', uri=True, isolation_level=None, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA synchronous=FULL')
        backup(db, LEDGER.parent)
        # Do not hold a ledger writer lock across a backup or web database access.
        proof = web_evidence(salt, rows)
        jobs = json.loads((HERE / 'retired-monitor-jobs.json').read_text())
        live = observation()
        with db:
            db.execute('BEGIN IMMEDIATE')
            now = int(time.time())
            current = eligible(db, jobs, salt, live, now, lambda *_: proof)
            if current != rows:
                raise ValueError('REVIEW_CHANGED_UNDER_LOCK')
            archive_exact(db, current, plan, now)
    print('CI_MONITOR_ARCHIVED=28', flush=True)
    # Observe another complete enforcement cycle. Never roll back unrelated new usage.
    time.sleep(7)
    health(revision, 28)


if __name__ == '__main__':
    try:
        salt = sys.stdin.read(65).strip()
        if len(sys.argv) == 2:
            inspect(salt, sys.argv[1])
        elif len(sys.argv) == 3:
            apply_archive(sys.argv[1], salt, sys.argv[2])
        else:
            raise ValueError('INVALID_ARGUMENTS')
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch('[A-Z_]{1,72}', str(exc)) else type(exc).__name__
        sys.exit('CI_MONITOR_REVIEW_BLOCKED=' + reason)

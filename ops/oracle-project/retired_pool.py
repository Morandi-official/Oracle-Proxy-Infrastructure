"""Release historical reservations for fully deleted, detached device bindings only."""
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import sqlite3
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
CUTOFF = int(datetime(2026, 12, 15, 5, 45, tzinfo=timezone.utc).timestamp())
MAXIMUM = 218


def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    item = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(item)
    return item


control, history = module('monitor_reservations'), module('ci_history')


def web_refs():
    account = pwd.getpwnam('oracle-proxy-admin')
    script = """
import sqlite3, json
db = sqlite3.connect('file:/var/lib/oracle-proxy-admin/admin.sqlite3?mode=ro', uri=True, timeout=2)
db.execute('PRAGMA query_only=ON')
print(json.dumps([r[0] for r in db.execute('''SELECT public_key FROM console_clientsession
                                           UNION SELECT public_key FROM console_flclashprofile''')]))
"""
    result = subprocess.run(['/usr/bin/python3', '-I', '-B', '-c', script], capture_output=True, text=True,
                            user=account.pw_uid, group=account.pw_gid, extra_groups=[], timeout=6,
                            stdin=subprocess.DEVNULL, check=True)
    return set(json.loads(result.stdout))


def detached(row, events, state, occupied, refs, now):
    matching, updated, gateway, keys, networks, leases = state
    if not matching or row['owned'] != 1:
        return 'not-controller-owned'
    if row['key'] in keys or row['key'] in refs:
        return 'still-referenced'
    if not 0 < row['deleted_at'] <= min(CUTOFF, now - 86400):
        return 'recent'
    starts = [at for _, action, at in events if action == 'peer.create']
    deletes = [at for _, action, at in events if action == 'peer.delete']
    if len(starts) != 1 or row['deleted_at'] not in deletes or starts[0] > row['deleted_at']:
        return 'incomplete-history'
    if updated >= starts[0] - 60:
        return 'configuration-age'
    values = [ipaddress.ip_network(addr) for addr in json.loads(row['addresses'])]
    if (sorted(a.version for a in values) not in ([4], [4,6]) or
            any(a.num_addresses != 1 or occupied[a] != 1 for a in values)):
        return 'ambiguous-address'
    hosts = {a.network_address for a in values}
    v4, = [a for a in hosts if a.version == 4]
    if v4 not in gateway.network or v4 in (gateway.network.network_address, gateway.network.broadcast_address,
                                           gateway.ip):
        return 'outside-pool'
    v6 = control.ULA.network_address + int(v4)
    if hosts - {v4, v6}:
        return 'foreign-ipv6'
    if len(hosts) == 1 and occupied[ipaddress.ip_network(f'{v6}/128')]:
        return 'occupied-ipv6'
    if {v4, v6} & leases or any(v4 in n or v6 in n for n in networks):
        return 'live-address'
    return None


def review(db, state, refs, now):
    # Classify provenance separately from release eligibility. A label, an
    # elapsed lease or the absence of a handshake never authorizes a release.
    seen, occupied = Counter(), Counter()
    for key, raw in db.execute('SELECT key,addresses FROM devices'):
        seen[control.fingerprint(key)] += 1
        occupied.update(ipaddress.ip_network(a) for a in json.loads(raw))
    audit = defaultdict(list)
    for actor, action, at, mark in db.execute("""SELECT actor,action,at,resource FROM audit
        WHERE action IN ('peer.create','device.confirmed','peer.assign','peer.revoke','peer.delete')
        ORDER BY id"""):
        audit[mark].append((actor,action,at))
    stats = Counter()
    selected = []
    for row in db.execute('''
        SELECT d.*, e.machine_name, e.client_version, e.confirmed_at, x.deleted_at,
               u.name AS user_name, u.enabled, u.quota, u.expires, du.deleted_at AS user_deleted_at, l.maximum
        FROM devices d JOIN revoked_devices r ON r.key=d.key JOIN deleted_devices x ON x.key=d.key
        LEFT JOIN device_enrollments e ON e.key=d.key AND e.user_id=d.user_id
        LEFT JOIN users u ON d.user_id=u.id LEFT JOIN deleted_users du ON du.user_id=d.user_id
        LEFT JOIN device_limits l ON l.user_id=d.user_id ORDER BY d.key
    '''):
        mark = control.fingerprint(row['key'])
        events = audit[mark]
        reason = detached(row, events, state, occupied, refs, now)
        if seen[mark] != 1 or reason:
            stats['held-'+(reason or 'ambiguous-id')] += 1
            continue
        # The owner also requested release of unused addresses. Limit that to
        # independently deleted and revoked devices with a matching audit event.
        kind = history.classify(row, events, now) or 'deleted-other'
        stats[kind] += 1
        selected.append(dict(row, disposition=kind))
    print('RETIRED_POOL_REVIEW=' + json.dumps(dict(stats), sort_keys=True), flush=True)
    if len(selected) > MAXIMUM:
        raise ValueError('BATCH_EXCEEDS_HISTORICAL_POOL')
    return selected


def move(db, rows, plan, now):
    if (not db.in_transaction or not 1 <= len(rows) <= MAXIMUM
            or len({r['key'] for r in rows}) != len(rows)):
        raise ValueError('INVALID_RETIRED_BATCH')
    if [c[1] for c in db.execute('PRAGMA table_info(devices)')] != ['key','user_id','name','addresses','owned']:
        raise ValueError('UNEXPECTED_DEVICE_SCHEMA')
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND tbl_name IN ('devices','audit','archived_retired_devices_v1')").fetchone():
        raise ValueError('UNEXPECTED_DEVICE_TRIGGER')
    db.execute('''CREATE TABLE IF NOT EXISTS archived_retired_devices_v1(
        key TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL,
        addresses TEXT NOT NULL, owned INTEGER NOT NULL, archived_at INTEGER NOT NULL,
        batch TEXT NOT NULL, disposition TEXT NOT NULL)''')
    for row in rows:
        values = tuple(row[name] for name in ('key','user_id','name','addresses'))
        saved = db.execute('''INSERT INTO archived_retired_devices_v1
            SELECT key,user_id,name,addresses,owned,?,?,? FROM devices
            WHERE key=? AND user_id=? AND name=? AND addresses=? AND owned=1
              AND key IN (SELECT key FROM deleted_devices WHERE deleted_at=?)
              AND key IN (SELECT key FROM revoked_devices)''',
                           (now,plan,row['disposition'],*values,row['deleted_at']))
        if saved.rowcount != 1:
            raise ValueError('RETIRED_BINDING_CHANGED')
    moved = db.execute('''DELETE FROM devices WHERE key IN
        (SELECT key FROM archived_retired_devices_v1 WHERE batch=?)''', (plan,))
    if moved.rowcount != len(rows):
        raise ValueError('RETIREMENT_COUNT_MISMATCH')
    db.execute('INSERT INTO audit(at,actor,action,resource) VALUES (?,?,?,?)',
               (now,'system:maintenance','deleted.bindings.archived',plan[:12]))
    count, = db.execute('''SELECT COUNT(*) FROM archived_retired_devices_v1 a
        JOIN deleted_devices d USING(key) JOIN revoked_devices r USING(key)
        WHERE a.batch=? AND NOT EXISTS (SELECT 1 FROM devices WHERE key=a.key)''', (plan,)).fetchone()
    if count != len(rows):
        raise ValueError('ARCHIVE_POSTCONDITION_FAILED')


def health(revision):
    response = subprocess.run([sys.executable, '-I', '-B', str(HERE/'flclash_relay.py'), 'inspect', revision],
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=45, check=True)
    data = dict(line.split('=', 1) for line in response.stdout.splitlines() if '=' in line)
    free = int(data['FLCLASH_FREE_IPV4'])
    if (data['FLCLASH_CONTROL_FRESH'] != '1' or data['FLCLASH_BUDGET_BLOCKED'] != '0'
            or data['FLCLASH_POLICY_SAMPLE'] != '8/8' or data['FLCLASH_RELAY_INSPECT'] != 'ACTIVE'
            or data['FLCLASH_CERT_VALID_24H'] != 'PASS'
            or int(data['FLCLASH_RESERVED_ROWS']) != 253 - free
            or int(data['FLCLASH_RETIRED_ROWS']) != 245 - free):
        raise ValueError('UNEXPECTED_ACTIVE_STATE')
    print(f'RETIRED_POOL_HEALTH=ACTIVE LEASES=8/8 FREE_IPV4={free}', flush=True)
    return free


def run(revision, salt, plan=None):
    if (os.geteuid() != 0 or not re.fullmatch('[0-9a-f]{64}', salt)
            or not re.fullmatch('[0-9a-f]{40}', revision)
            or json.loads((HERE/'request.json').read_text()) !=
            {'operation':'deploy','request_id':'flclash-hysteria2-rollout'}):
        raise ValueError('SEALED_POOL_REVIEW_REQUIRED')
    for suffix in ('', '-wal', '-shm'):
        control.checked(Path(str(control.LEDGER)+suffix), True)
    free = health(revision)
    with closing(sqlite3.connect(control.LEDGER.as_uri()+'?mode=ro', uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        control.inventory(db)
        rows = review(db, control.observation(), web_refs(), int(time.time()))
    expected = control.digest(rows, revision, salt)
    print('RETIRED_POOL_COUNT=' + str(len(rows)), flush=True)
    if plan is None:
        print('RETIRED_POOL_PLAN=' + expected, flush=True)
        return
    if not rows or plan != expected:
        raise ValueError('RETIRED_REVIEW_CHANGED')
    with closing(sqlite3.connect(control.LEDGER.as_uri()+'?mode=rw', uri=True, isolation_level=None, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA synchronous=FULL')
        control.backup(db, control.LEDGER.parent)
        refs, live = web_refs(), control.observation()
        with db:
            db.execute('BEGIN IMMEDIATE')
            now = int(time.time())
            if review(db, live, refs, now) != rows:
                raise ValueError('RETIRED_REVIEW_CHANGED_UNDER_LOCK')
            move(db, rows, plan, now)
    print('RETIRED_POOL_ARCHIVED=' + str(len(rows)), flush=True)
    time.sleep(7)
    if health(revision) != free + len(rows):
        raise ValueError('RETIRED_POOL_READBACK_MISMATCH')


if __name__ == '__main__':
    try:
        run(sys.argv[1], sys.stdin.read(65).strip(), *sys.argv[2:])
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch('[A-Z_]{1,72}', str(exc)) else type(exc).__name__
        sys.exit('RETIRED_POOL_BLOCKED=' + reason)

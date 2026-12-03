"""A short Oracle speed test on the existing listener with one isolated /32."""

from contextlib import closing
import fcntl
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import socket
import sqlite3
import stat
import sys
import time


SCRIPT = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location('relay_lab', SCRIPT.with_name('flclash_private_relay_lab.py'))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

SOURCE = ipaddress.IPv4Address('10.254.254.254')
HOST_ROUTE = str(SOURCE) + '/32'
ROUTE_PROTOCOL = 246
ORIGIN = '5.180.211.133'
BYTE_LIMIT = str(112 * 1024 * 1024)


def read_json(*command):
    return json.loads(lab.run(list(command)).stdout)


def addresses_of(interface):
    return [ipaddress.IPv4Interface(f"{item['local']}/{item['prefixlen']}")
            for row in read_json('ip', '-j', '-4', 'address', 'show', 'dev', interface)
            for item in row['addr_info'] if item['family'] == 'inet']


def peers(interface):
    return dict(line.split('\t', 1) for line in lab.run(['wg', 'show', interface, 'allowed-ips']).stdout.splitlines())


def contains(value):
    network = ipaddress.ip_network(value, strict=False)
    return network.version == 4 and SOURCE in network


def scope(public_key=None):
    if os.geteuid() != 0 or not (lab.CGROUP / 'cgroup.controllers').is_file():
        raise RuntimeError('OFFPOOL_ROOT_CGROUP_REQUIRED')
    catalog = json.loads((SCRIPT.parents[2] / 'ops/network/endpoints.json').read_bytes())
    if catalog['active'] != 'primary' or catalog['backup']['public_ipv4'] is not None or catalog['interface'] != 'enp0s6':
        raise RuntimeError('OFFPOOL_SINGLE_PRIMARY_REQUIRED')
    state = lab.control_state()
    if (state['error'] or state['budget']['guard_blocked'] or state['listen_port'] != 51820
            or not 0 <= time.time() - state['observed_at'] <= 15):
        raise RuntimeError('OFFPOOL_POLICY_UNAVAILABLE')
    if any(contains(row['dst']) for row in read_json('ip', '-j', '-4', 'route', 'show', 'table', 'all')
           if row.get('dst') not in ('default', '0.0.0.0/0', None)):
        raise RuntimeError('OFFPOOL_ROUTE_COLLISION')
    gateway, = (row.ip for row in addresses_of('wg0') if row.ip.is_private and row.network.prefixlen == 24)
    source_ip = ipaddress.IPv4Address(catalog['primary']['private_ipv4'])
    if source_ip not in {row.ip for row in addresses_of('enp0s6')}:
        raise RuntimeError('OFFPOOL_PRIMARY_ADDRESS_MISSING')
    egress, = read_json('ip', '-j', '-4', 'route', 'get', ORIGIN, 'from', str(source_ip))
    if egress.get('dev') != 'enp0s6' or Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() != '1':
        raise RuntimeError('OFFPOOL_PRIMARY_ROUTE_UNAVAILABLE')
    devices = ('wg0', 'wgopbackup') if lab.BACKUP_READY.is_file() else ('wg0',)
    for device in devices:
        rows = peers(device)
        if public_key in rows or any(contains(address) for value in rows.values()
                                     for address in value.replace(',', ' ').split() if address != '(none)'):
            raise RuntimeError('OFFPOOL_PEER_COLLISION')
    # The normal allocator cannot issue this address. Also check saved peers,
    # including tombstoned reservations, without changing the ledger.
    lab.inspect_capacity()
    with closing(sqlite3.connect(lab.LEDGER.as_uri() + '?mode=ro', uri=True, timeout=3)) as db:
        if any(key == public_key or any(contains(address) for address in json.loads(allowed))
               for key, allowed in db.execute('SELECT key,addresses FROM devices')):
            raise RuntimeError('OFFPOOL_LEDGER_COLLISION')
        if public_key and db.execute('SELECT 1 FROM revoked_devices WHERE key=? UNION ALL '
                                     'SELECT 1 FROM deleted_devices WHERE key=?', (public_key, public_key)).fetchone():
            raise RuntimeError('OFFPOOL_TEST_KEY_ALREADY_USED')
    if lab.socket_rows():
        raise RuntimeError('OFFPOOL_RELAY_PORT_IN_USE')
    lab.run(['ipset', 'test', 'OPXALL4', str(SOURCE)])
    return str(gateway), str(source_ip), catalog['primary']['public_ipv4'], state['server_public_key']


def insert_rules(table, entries):
    body = ['*' + table, *('-I ' + chain + ' 1 ' + shlex.join(rule) for chain, rule in reversed(entries)), 'COMMIT', '']
    lab.run(['iptables-restore', '-w', '5', '--noflush'], input='\n'.join(body))


def install_rules(unit, lease_set, gateway, source_ip):
    marker = ['-m', 'comment', '--comment', unit]
    inbound = ['-i', 'wg0', '-s', HOST_ROUTE]
    outbound = ['-o', 'wg0', '-d', HOST_ROUTE]
    tx_lease = ['-m', 'set', '--match-set', lease_set, 'src', '-m', 'set', '--match-set', 'OPXALL4', 'src']
    rx_lease = ['-m', 'set', '--match-set', lease_set, 'dst', '-m', 'set', '--match-set', 'OPXALL4', 'dst']
    relay = ['-d', gateway + '/32', '-p', 'udp', '--dport', str(lab.PORT)]
    upstream = ['-d', ORIGIN + '/32', '-p', 'tcp', '--dport', '443', '-o', 'enp0s6']
    downstream = ['-s', ORIGIN + '/32', '-p', 'tcp', '--sport', '443', '-i', 'enp0s6',
                  '-m', 'conntrack', '--ctstate', 'ESTABLISHED']
    quota = ['-m', 'quota', '--quota', BYTE_LIMIT]
    lab.run(['ipset', 'create', lease_set, 'hash:ip', 'family', 'inet', 'maxelem', '1',
             'timeout', str(lab.MAX_SECONDS)])
    lab.run(['ipset', 'add', lease_set, str(SOURCE)])
    insert_rules('filter', [
        ('INPUT', [*inbound, *relay, *tx_lease, *quota, *marker, '-j', 'ACCEPT']),
        ('INPUT', [*relay, *marker, '-j', 'DROP']),
        ('INPUT', [*inbound, *marker, '-j', 'DROP']),
        ('FORWARD', [*inbound, *upstream, *tx_lease, *quota, *marker, '-j', 'ACCEPT']),
        ('FORWARD', [*inbound, *marker, '-j', 'DROP']),
        ('FORWARD', [*outbound, *downstream, *rx_lease, *quota, *marker, '-j', 'ACCEPT']),
        ('FORWARD', [*outbound, *marker, '-j', 'DROP']),
    ])
    insert_rules('nat', [('POSTROUTING', ['-s', HOST_ROUTE, *upstream, *tx_lease, *marker,
                                         '-j', 'SNAT', '--to-source', source_ip])])
    for table, chain, count in (('filter', 'INPUT', 3), ('filter', 'FORWARD', 4), ('nat', 'POSTROUTING', 1)):
        lines = lab.run(['iptables', '-w', '5', '-t', table, '-S', chain]).stdout.splitlines()
        head = [shlex.split(item) for item in lines if item.startswith('-A ' + chain + ' ')][:count]
        if len(head) != count or any(unit not in rule for rule in head):
            raise RuntimeError('OFFPOOL_FIREWALL_ORDER_NOT_VERIFIED')


def remove_probe_rules(unit, table, chain):
    prefix = ['iptables', '-w', '5', '-t', table]
    for line in lab.run([*prefix, '-S', chain]).stdout.splitlines():
        rule = shlex.split(line)
        if rule[:2] == ['-A', chain] and unit in rule:
            if HOST_ROUTE not in rule:
                raise RuntimeError('OFFPOOL_RULE_OWNERSHIP_MISMATCH')
            lab.run([*prefix, '-D', chain, *rule[2:]])


def remove_peer_and_route(public_key):
    existing = peers('wg0').get(public_key)
    if existing is not None:
        if existing != HOST_ROUTE:
            raise RuntimeError('OFFPOOL_TEST_PEER_OWNERSHIP_MISMATCH')
        lab.run(['wg', 'set', 'wg0', 'peer', public_key, 'remove'])
    route = read_json('ip', '-j', '-4', 'route', 'show', 'exact', HOST_ROUTE, 'proto', str(ROUTE_PROTOCOL))
    if route:
        if len(route) != 1 or route[0].get('dev') != 'wg0':
            raise RuntimeError('OFFPOOL_ROUTE_OWNERSHIP_MISMATCH')
        lab.run(['ip', '-4', 'route', 'del', HOST_ROUTE, 'dev', 'wg0', 'proto', str(ROUTE_PROTOCOL)])


def cleanup_locked(token):
    directory, unit, lease_set = lab.temporary_names(token)
    executable_directory = Path('/opt') / unit
    receipt = directory / 'offpool.json'
    if not receipt.exists():
        lab.clean(token)
        return
    lab.run(['systemctl', 'stop', unit + '.service'], accepted=(0, 5))
    if lab.run(['systemctl', 'is-active', '--quiet', unit + '.service'], accepted=(0, 3, 4)).returncode == 0:
        raise RuntimeError('OFFPOOL_RELAY_PROCESS_STILL_RUNNING')
    value = lab.validate_request({'account_id': '00000000-0000-0000-0000-000000000000',
                                  'peer_public_key': json.loads(receipt.read_text())['public_key'],
                                  'password': 'x' * 43})
    remove_peer_and_route(value['peer_public_key'])
    remove_probe_rules(unit, 'nat', 'POSTROUTING')
    remove_probe_rules(unit, 'filter', 'FORWARD')
    # Two source drops don't need the temporary set. Remove the probe's full
    # INPUT block here before the shared relay stop/lease cleanup.
    prefix = ['iptables', '-w', '5', '-t', 'filter']
    for line in lab.run([*prefix, '-S', 'INPUT']).stdout.splitlines():
        row = shlex.split(line)
        if row[:2] == ['-A', 'INPUT'] and unit in row:
            lab.run([*prefix, '-D', 'INPUT', *row[2:]])
    if executable_directory.exists():
        info = executable_directory.lstat()
        marker = executable_directory / 'probe-owner'
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or not marker.is_file() or marker.is_symlink() or marker.read_text() != token):
            raise RuntimeError('OFFPOOL_EXECUTABLE_DIRECTORY_UNTRUSTED')
        shutil.rmtree(executable_directory)
    lab.clean(token)


def cleanup(token):
    directory, _, _ = lab.temporary_names(token)
    try:
        descriptor = os.open(directory / 'offpool-cleanup.lock', os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    except FileNotFoundError:
        lab.clean(token)
        return
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        cleanup_locked(token)
    finally:
        os.close(descriptor)


def staging(request):
    if not isinstance(request, dict) or set(request) != {'peer_public_key', 'password'}:
        raise ValueError('OFFPOOL_REQUEST_FIELDS')
    value = lab.validate_request({'account_id': '00000000-0000-0000-0000-000000000000', **request})
    public = value['peer_public_key']
    gateway, source_ip, endpoint, server_key = scope(public)
    token = secrets.token_hex(8)
    directory, unit, lease_set = lab.temporary_names(token)
    executable_directory = Path('/opt') / unit
    timer = unit + '-cleanup'
    deadline = time.monotonic() + lab.MAX_SECONDS - 5
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as lock:
        lock.bind('\0' + lab.PREFIX + 'lock')
        lab.run(['systemd-run', '--quiet', '--collect', '--unit=' + timer, '--on-active=' + str(lab.MAX_SECONDS) + 's',
                 '--timer-property=AccuracySec=1s', '--property=Type=oneshot', '--property=TimeoutStartSec=32s',
                 sys.executable, '-I', '-B', str(SCRIPT), '--cleanup', token])
        try:
            lab.run(['systemctl', 'is-active', '--quiet', timer + '.timer'])
            directory.mkdir()
            directory.chmod(0o711)
            (directory / 'offpool.json').write_text(json.dumps({'public_key': public}))
            executable_directory.mkdir()
            (executable_directory / 'probe-owner').write_text(token)
            executable_directory.chmod(0o711)
            executable, config, pin, credentials = lab.stage(
                directory, unit, value['password'], executable_directory=executable_directory,
            )
            config['experimental'] = {'quic-go-disable-gso': True}
            if scope(public) != (gateway, source_ip, endpoint, server_key) or deadline - time.monotonic() < 25:
                raise RuntimeError('OFFPOOL_SCOPE_CHANGED')
            install_rules(unit, lease_set, gateway, source_ip)
            lab.run(['ip', '-4', 'route', 'add', HOST_ROUTE, 'dev', 'wg0', 'proto', str(ROUTE_PROTOCOL)])
            lab.run(['wg', 'set', 'wg0', 'peer', public, 'allowed-ips', HOST_ROUTE])
            if peers('wg0').get(public) != HOST_ROUTE:
                raise RuntimeError('OFFPOOL_TEST_PEER_NOT_VERIFIED')
            lab.start_service(directory, unit, executable, config, credentials, gateway, str(SOURCE))
            print(json.dumps({'status': 'READY', 'client': str(SOURCE), 'endpoint': endpoint,
                              'wireguard_public_key': server_key, 'gateway': gateway,
                              'port': lab.PORT, 'fingerprint': pin}), flush=True)
            for _ in range(10):
                command = lab.stdin_line(deadline, 5)
                if command in (None, b'', b'STOP'):
                    break
                if command != b'STATS':
                    raise ValueError('OFFPOOL_COMMAND_INVALID')
                rows = lab.run(['wg', 'show', 'wg0', 'transfer']).stdout.splitlines()
                rx, tx = next(line.split()[1:] for line in rows if line.split()[0] == public)
                print(json.dumps({'status': 'STATS', 'rx': int(rx), 'tx': int(tx)}), flush=True)
        finally:
            for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, signal.SIG_IGN)
            cleanup(token)
            lab.run(['systemctl', 'stop', timer + '.timer'], accepted=(0, 5))
            print('PRIVATE_RELAY_CLEANUP=PASS', flush=True)


def origin_direct():
    if os.geteuid() != 0:
        raise RuntimeError('OFFPOOL_ROOT_REQUIRED')
    repo = SCRIPT.parents[2]
    sys.path.insert(0, str(repo / 'ops/tailscale/deploy'))
    import london_baseline
    import vm_origin

    (source, expected), _ = vm_origin.configured_addresses(repo / 'ops/network/endpoints.json')
    payload = bytes(london_baseline.HTTP_UPLOAD)
    return london_baseline.family_probe(source, expected, 'LIBRESPEED_HTTPS', payload, vm_origin)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if len(sys.argv) == 3 and sys.argv[1] == '--cleanup' and os.geteuid() == 0:
            cleanup(sys.argv[2])
        elif len(sys.argv) == 1:
            for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, lab.stop_now)
            line = lab.stdin_line(time.monotonic() + 10, 4096)
            if line in (b'', b'{"inspect":true}'):
                scope()
                print('OFFPOOL_PREFLIGHT=PASS', flush=True)
            elif line == b'{"origin_direct":true}':
                print(json.dumps(origin_direct()), flush=True)
            else:
                staging(json.loads(line))
        else:
            raise ValueError('OFFPOOL_INVOCATION_INVALID')
    except Exception as error:
        code = str(error)
        if not re.fullmatch(r'(?:OFFPOOL|RELAY)_[A-Z0-9_]{1,78}', code):
            code = 'OFFPOOL_' + type(error).__name__.upper()
        print('PRIVATE_RELAY_ERROR=' + code, flush=True)
        sys.exit(1)

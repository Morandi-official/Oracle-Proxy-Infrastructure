"""One short, private Hysteria2 relay for an issued disposable FlClash peer.

The sealed project preflight calls serve() as root and retains SSH stdin.
The first input line carries the account ID, public key and relay password,
or requests a read-only capacity count for the current WireGuard pool.
EOF or STOP on a subsequent line retires the relay. A separate transient
timer also stops it and removes the rules and files if the caller disappears.
"""

import base64
from contextlib import closing
import ctypes
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import time
import uuid


PORT = 41829
SERVER_NAME = 'oracle-flclash-relay.invalid'
ORIGINS = (('213.134.9.76', 8080), ('5.180.211.133', 443))
VERSION = 'v1.19.33'
ARCHIVE_SIZE = 20_824_326
ARCHIVE_SHA256 = 'ba408b317080ee265c46cb923a50018c1b82cbd708551cdd46a1e3e307396187'
ARCHIVE_URL = f'https://github.com/MetaCubeX/mihomo/releases/download/{VERSION}/mihomo-linux-arm64-{VERSION}.gz'
MAX_QUOTA = 192 * 1024 * 1024
MAX_SECONDS = 150
ROOT = Path('/run')
CGROUP = Path('/sys/fs/cgroup')
LEDGER = Path('/var/lib/oracle-proxy-control/ledger.sqlite3')
BACKUP_READY = Path('/run/oracle-proxy-control/ingress-ready')
PREFIX = 'oracle-flclash-private-relay-'
SCRIPT = Path(__file__).resolve()
IPTABLES = ('iptables', '-w', '5', '-t', 'filter')


def run(args, *, input=None, accepted=(0,), timeout=8):
    stdin = {'input': input} if input is not None else {'stdin': subprocess.DEVNULL}
    result = subprocess.run(args, **stdin, text=True, capture_output=True, timeout=timeout,
                            env={'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                                 'LANG': 'C.UTF-8', 'HOME': '/root'})
    if result.returncode not in accepted or len(result.stdout) > 1024 * 1024:
        command = Path(args[0]).name.upper().replace('-', '_')
        raise RuntimeError('RELAY_SYSTEM_' + command + '_FAILED')
    return result


def validate_request(value):
    if not isinstance(value, dict) or set(value) != {'account_id', 'peer_public_key', 'password'}:
        raise ValueError('RELAY_REQUEST_FIELDS')
    if not all(isinstance(field, str) for field in value.values()):
        raise ValueError('RELAY_REQUEST_TYPES')
    if str(uuid.UUID(value['account_id'])) != value['account_id']:
        raise ValueError('RELAY_ACCOUNT_ID')
    public = base64.b64decode(value['peer_public_key'], validate=True)
    if len(public) != 32 or not any(public) or base64.b64encode(public).decode() != value['peer_public_key']:
        raise ValueError('RELAY_PUBLIC_KEY')
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}', value['password']):
        raise ValueError('RELAY_PASSWORD_FORMAT')
    return value


def stdin_line(deadline, limit):
    data = bytearray()
    while len(data) <= limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([0], [], [], remaining)[0]:
            return None
        byte = os.read(0, 1)
        if not byte:
            return bytes(data)
        if byte == b'\n':
            return bytes(data)
        data.extend(byte)
    raise ValueError('RELAY_INPUT_LIMIT')


def candidate_networks(interfaces):
    for interface in interfaces:
        # Eligible prefixes have a network and broadcast address. Exclude the
        # gateway from that prefix, just as the peer allocator does.
        first = int(interface.network.network_address) + 1
        last = int(interface.network.broadcast_address) - 1
        gateway = int(interface.ip)
        for start, stop in ((first, min(last, gateway - 1)), (max(first, gateway + 1), last)):
            if start <= stop:
                yield from ipaddress.summarize_address_range(ipaddress.IPv4Address(start), ipaddress.IPv4Address(stop))


def inspect_capacity():
    if os.geteuid() != 0:
        raise RuntimeError('RELAY_CAPACITY_ROOT_REQUIRED')
    rows = json.loads(run(['ip', '-j', '-4', 'address', 'show', 'dev', 'wg0']).stdout)
    interfaces = [ipaddress.IPv4Interface(f"{row['local']}/{row['prefixlen']}") for item in rows
                  for row in item['addr_info'] if row['family'] == 'inet']
    interfaces = [item for item in interfaces if item.is_private and 16 <= item.network.prefixlen <= 30]

    occupied = []
    devices = ('wg0', 'wgopbackup') if BACKUP_READY.is_file() else ('wg0',)
    for device in devices:
        for row in run(['wg', 'show', device, 'allowed-ips']).stdout.splitlines():
            _, addresses = row.split('\t', 1)
            occupied.extend(ipaddress.ip_network(value) for value in addresses.replace(',', ' ').split()
                            if value != '(none)')

    # The active ledger uses WAL. Require existing sidecars so the inspection
    # cannot create them to open the database, and read committed WAL changes.
    for path in (LEDGER, Path(str(LEDGER) + '-wal'), Path(str(LEDGER) + '-shm')):
        info = path.lstat()
        if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise RuntimeError('RELAY_CAPACITY_LEDGER_NOT_VERIFIED')
    reserved_device_rows = 0
    retired_device_rows = 0
    with closing(sqlite3.connect(LEDGER.as_uri() + '?mode=ro', uri=True, timeout=3)) as db:
        db.execute('PRAGMA query_only=ON')
        for addresses, retired in db.execute('''
            SELECT d.addresses, EXISTS(SELECT 1 FROM deleted_devices WHERE key=d.key)
                OR EXISTS(SELECT 1 FROM revoked_devices WHERE key=d.key)
            FROM devices AS d
        '''):
            reserved_device_rows += 1
            retired_device_rows += retired
            occupied.extend(ipaddress.ip_network(value) for value in json.loads(addresses))

    reserved = list(ipaddress.collapse_addresses(network for network in occupied if network.version == 4))
    free = sum(network.num_addresses - sum(min(network.num_addresses, used.num_addresses)
                                           for used in reserved if network.overlaps(used))
               for network in ipaddress.collapse_addresses(candidate_networks(interfaces)))
    return {'status': 'CAPACITY', 'free_ipv4': free,
            'ipv4_prefix_lengths': sorted(item.network.prefixlen for item in interfaces),
            'reserved_device_rows': reserved_device_rows, 'retired_device_rows': retired_device_rows}


def control_state():
    account = pwd.getpwnam('oracle-proxy-admin')
    code = ("import json,sys; sys.path.insert(0,'/opt/oracle-proxy-admin/current'); "
            "from console.control import call; "
            "print(json.dumps(call('state','system:health',{})))")
    result = subprocess.run(['/opt/oracle-proxy-admin/current/.venv/bin/python', '-I', '-B', '-c', code],
                            user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)
    if result.returncode or len(result.stdout) > 1024 * 1024:
        raise RuntimeError('RELAY_CONTROL_STATE_UNAVAILABLE')
    return json.loads(result.stdout)


def scope(request):
    state = control_state()
    now = int(time.time())
    if (state['schema'] != 1 or state['error'] or state['budget']['guard_blocked']
            or not 0 <= now - state['observed_at'] <= 15 or state['listen_port'] != 51820):
        raise ValueError('RELAY_CONTROL_STATE_NOT_HEALTHY')
    account_id = request['account_id']
    users = [row for row in state['users'] if row['id'] == account_id]
    peers = [row for row in state['peers'] if row['user_id'] == account_id and not row['revoked']]
    if len(users) != 1 or len(peers) != 1:
        raise ValueError('RELAY_DISPOSABLE_IDENTITY_MISMATCH')
    user, peer = users[0], peers[0]
    if (not re.fullmatch(r'ci-flclash-[a-f0-9]{32}', user['name'])
            or user['status'] != 'active' or user['enabled'] is not True
            or not isinstance(user['expires'], int) or not 30 <= user['expires'] - now <= 3600
            or user['device_limit'] != 1 or user['device_count'] != 1
            or not isinstance(user['quota'], int) or not 0 < user['quota'] <= MAX_QUOTA
            or not user['remaining_bytes'] or any(user['rate'].values())
            or user['ingress'] != {'access': 'primary', 'preferred': 'primary'}):
        raise ValueError('RELAY_DISPOSABLE_ACCOUNT_NOT_VERIFIED')
    public = request['peer_public_key']
    if (peer['public_key'] != public or not all(peer[field] is True for field in ('present', 'managed', 'owned'))
            or (peer['enrollment'] or {}).get('client_version') != 'FlClash-UDP-v1'):
        raise ValueError('RELAY_DISPOSABLE_PEER_NOT_VERIFIED')
    allowed = {ipaddress.ip_network(value, strict=True) for value in peer['allowed_ips']}
    source, = (net.network_address for net in allowed if net.version == 4 and net.prefixlen == 32)
    rows = run(['wg', 'show', 'wg0', 'allowed-ips']).stdout.splitlines()
    kernel_ips = [parts[1] for row in rows if len(parts := row.split(maxsplit=1)) == 2 and parts[0] == public]
    if len(kernel_ips) != 1 or {ipaddress.ip_network(item) for item in kernel_ips[0].replace(',', ' ').split()} != allowed:
        raise ValueError('RELAY_KERNEL_PEER_MISMATCH')
    rows = json.loads(run(['ip', '-j', '-4', 'address', 'show', 'dev', 'wg0']).stdout)
    gateways = [ipaddress.IPv4Interface(f"{row['local']}/{row['prefixlen']}") for item in rows
                for row in item['addr_info'] if row['family'] == 'inet']
    gateway, = (item.ip for item in gateways if source in item.network and source != item.ip)
    if not all(ip.is_private and not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast)
               for ip in (gateway, source)):
        raise ValueError('RELAY_PRIVATE_GATEWAY_REQUIRED')
    routes = json.loads(run(['ip', '-j', '-4', 'route', 'get', str(source), 'from', str(gateway)]).stdout)
    if len(routes) != 1 or routes[0].get('dev') != 'wg0':
        raise ValueError('RELAY_PEER_RETURN_ROUTE_MISMATCH')
    run(['ipset', 'test', 'OPXOK4', str(source)])
    run(['ipset', 'test', 'OPXALL4', str(source)])
    return str(gateway), str(source)


def temporary_names(token):
    if not re.fullmatch(r'[a-f0-9]{16}', token):
        raise ValueError('RELAY_RUNTIME_TOKEN')
    name = PREFIX + token
    return ROOT / name, name, 'opxrl' + token


def stage(directory, unit, password, *, executable_directory=None, origins=ORIGINS):
    archive = directory / 'mihomo.gz'
    executable = (executable_directory or directory) / 'mihomo'
    run(['curl', '-q', '--fail', '--silent', '--show-error', '--location', '--max-redirs', '3',
         '--proto', '=https', '--proto-redir', '=https', '--connect-timeout', '6', '--max-time', '30',
         '--max-filesize', str(ARCHIVE_SIZE), '--output', str(archive), ARCHIVE_URL], timeout=32)
    if archive.stat().st_size != ARCHIVE_SIZE or hashlib.sha256(archive.read_bytes()).hexdigest() != ARCHIVE_SHA256:
        raise ValueError('RELAY_MIHOMO_ARCHIVE_MISMATCH')
    with executable.open('xb') as output:
        subprocess.run(['gzip', '-dc', str(archive)], stdin=subprocess.DEVNULL, stdout=output,
                       stderr=subprocess.DEVNULL, check=True, timeout=10)
    archive.unlink()
    executable.chmod(0o555)
    if not os.access(executable, os.X_OK):
        raise RuntimeError('RELAY_RUNTIME_MOUNT_NOEXEC')
    certificate = directory / 'relay.crt'
    key = directory / 'relay.key'
    run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
         '-days', '1', '-keyout', str(key), '-out', str(certificate), '-subj', '/CN=' + SERVER_NAME,
         '-addext', 'subjectAltName=DNS:' + SERVER_NAME])
    certificate_pem = certificate.read_text()
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate_pem)).hexdigest()
    credentials = Path('/run/credentials') / (unit + '.service')
    config = {
        'mode': 'rule', 'log-level': 'error', 'allow-lan': False, 'ipv6': False,
        'tun': {'enable': False}, 'dns': {'enable': False}, 'external-controller': '',
        'listeners': [{'name': 'private-relay', 'type': 'hysteria2', 'listen': '', 'port': PORT,
                       'users': {'disposable': password}, 'certificate': certificate_pem,
                       'private-key': key.read_text()}],
        'rules': [f'AND,((NETWORK,TCP),(IP-CIDR,{address}/32,no-resolve),(DST-PORT,{port})),DIRECT'
                  for address, port in origins] + ['MATCH,REJECT'],
    }
    return executable, config, fingerprint, credentials


def firewall_rules(unit, address_set, gateway, source):
    target = ['-d', gateway + '/32', '-p', 'udp', '--dport', str(PORT),
              '-m', 'set', '--match-set', address_set, 'dst', '-m', 'comment', '--comment', unit]
    lease = ['-m', 'set', '--match-set', 'OPXOK4', 'src', '-m', 'set', '--match-set', 'OPXALL4', 'src']
    return [['-i', 'wg0', '-s', source + '/32', *target, *lease, '-j', 'ACCEPT'], [*target, '-j', 'DROP']]


def install_firewall(unit, address_set, gateway, source):
    run(['ipset', 'create', address_set, 'hash:ip', 'family', 'inet', 'maxelem', '1', 'timeout', str(MAX_SECONDS + 15)])
    run(['ipset', 'add', address_set, gateway])
    rules = firewall_rules(unit, address_set, gateway, source)
    updates = ['*filter', *('-I INPUT 1 ' + shlex.join(rule) for rule in reversed(rules)), 'COMMIT', '']
    # Every rule argument is a fixed token, validated IPv4 address, or generated lowercase ASCII identifier.
    run(['iptables-restore', '-w', '5', '--noflush'], input='\n'.join(updates))
    installed = run([*IPTABLES, '-S', 'INPUT']).stdout.splitlines()
    first_two = [shlex.split(line) for line in installed if line.startswith('-A INPUT ')][:2]
    if len(first_two) != 2 or any(unit not in fields for fields in first_two) or first_two[0][-1] != 'ACCEPT' or first_two[1][-1] != 'DROP':
        raise RuntimeError('RELAY_FIREWALL_ORDER_UNVERIFIED')


def socket_rows(port=PORT):
    return run(['ss', '-H', '-u', '-a', '-n', '-p', 'sport', '=', ':' + str(port)]).stdout.splitlines()


class BpfQuery(ctypes.Structure):
    _fields_ = [('target_fd', ctypes.c_uint32), ('attach_type', ctypes.c_uint32),
                ('query_flags', ctypes.c_uint32), ('attach_flags', ctypes.c_uint32),
                ('prog_ids', ctypes.c_uint64), ('prog_count', ctypes.c_uint32)]


def verify_service_network_filter(unit):
    group = run(['systemctl', 'show', '-p', 'ControlGroup', '--value', unit]).stdout.strip()
    if group != '/system.slice/' + unit + '.service':
        raise RuntimeError('RELAY_SERVICE_CGROUP_MISMATCH')
    descriptor = os.open(CGROUP / group.lstrip('/'), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        bpf = ctypes.CDLL(None).syscall
        bpf.restype = ctypes.c_long
        # Linux ARM64 syscall 280, BPF_PROG_QUERY 16. Query direct ingress and egress attachments.
        for attach_type in (0, 1):
            query = BpfQuery(target_fd=descriptor, attach_type=attach_type)
            if bpf(280, 16, ctypes.byref(query), ctypes.sizeof(query)) != 0 or query.prog_count < 1:
                raise RuntimeError('RELAY_CGROUP_IP_FILTER_NOT_ATTACHED')
    finally:
        os.close(descriptor)


def start_service(directory, unit, executable, config, credentials, gateway, source, *, port=PORT, origins=ORIGINS):
    config['listeners'][0]['listen'] = gateway
    config['listeners'][0]['port'] = port
    config_file = directory / 'relay.json'
    config_file.write_text(json.dumps(config))
    engine_log = directory / 'engine.log'
    engine_log.touch(mode=0o600, exist_ok=False)
    # Configuration, credentials and the temporary home are accessible only in the service.
    user = 'opxrelay-' + unit[len(PREFIX):]
    try:
        pwd.getpwnam(user)
    except KeyError:
        pass
    else:
        raise RuntimeError('RELAY_DYNAMIC_USER_COLLISION')
    properties = [
        'DynamicUser=yes', 'User=' + user, 'NoNewPrivileges=yes', 'PrivateTmp=yes', 'PrivateDevices=yes',
        'ProtectSystem=strict', 'ProtectHome=yes', 'ProtectKernelTunables=yes', 'ProtectKernelModules=yes',
        f'ReadWritePaths={engine_log}',
        'ProtectControlGroups=yes', 'CapabilityBoundingSet=', 'RestrictAddressFamilies=AF_UNIX AF_INET',
        'IPAddressDeny=any', 'IPAddressAllow=' + ' '.join(ip + '/32' for ip in (source, *(ip for ip, _ in origins))),
        'MemoryMax=256M', 'TasksMax=64', 'UMask=0077', 'LimitFSIZE=1048576',
        'KillMode=control-group', 'TimeoutStopSec=4s', f'RuntimeMaxSec={MAX_SECONDS - 5}s',
        'StandardInput=null', f'StandardOutput=append:{engine_log}', f'StandardError=append:{engine_log}',
        f'LoadCredential=relay.json:{config_file}',
    ]
    run(['systemd-run', '--quiet', '--collect', '--unit=' + unit,
         *('--property=' + item for item in properties), str(executable),
         '-d', '/tmp/oracle-flclash-relay', '-f', str(credentials / config_file.name)])
    end = time.monotonic() + 7
    while time.monotonic() < end:
        main_pid = run(['systemctl', 'show', '-p', 'MainPID', '--value', unit]).stdout.strip()
        rows = socket_rows(port)
        if (main_pid.isdecimal() and int(main_pid) > 1 and len(rows) == 1
                and f'{gateway}:{port}' in rows[0].split() and re.search(r'\bpid=' + main_pid + r'(?=[,)\s])', rows[0])):
            status = (Path('/proc') / main_pid / 'status').read_text()
            uid = re.search(r'^Uid:\s+\d+\s+(\d+)', status, re.MULTILINE)
            if uid and int(uid[1]) > 0 and re.search(r'^CapEff:\s+0+$', status, re.MULTILINE):
                verify_service_network_filter(unit)
                return
        time.sleep(0.15)
    status = run(['systemctl', 'show', '-p', 'ActiveState', '-p', 'Result', '-p', 'ExecMainStatus', unit]).stdout
    properties = dict(line.split('=', 1) for line in status.splitlines() if '=' in line)
    code = properties.get('ExecMainStatus', '0')
    state = properties.get('ActiveState', 'unknown').upper()
    diagnostic = engine_log.read_text(errors='replace').lower()
    for category, phrases in {
        'CONFIG': ('parse config error', 'initial configuration error'),
        'BIND': ('bind:', 'cannot assign requested address', 'address already in use'),
        'READ': ('permission denied', 'no such file or directory'),
        'PANIC': ('panic:', 'fatal error:'),
    }.items():
        if any(phrase in diagnostic for phrase in phrases):
            raise RuntimeError('RELAY_ENGINE_' + category)
    if re.fullmatch(r'[A-Z]{1,16}', state) and re.fullmatch(r'\d{1,4}', code):
        raise RuntimeError(f'RELAY_LISTENER_{state}_EXIT_{code}_SOCKETS_{min(len(socket_rows(port)), 9)}')
    raise RuntimeError('RELAY_PRIVATE_LISTENER_UNVERIFIED')


def remove_runtime(directory, unit, address_set):
    # Stop all relay work before removing the exact INPUT rules.
    run(['systemctl', 'stop', unit + '.service'], accepted=(0, 5))
    if run(['systemctl', 'is-active', '--quiet', unit + '.service'], accepted=(0, 3, 4)).returncode == 0:
        raise RuntimeError('RELAY_PROCESS_STILL_ACTIVE')
    for line in run([*IPTABLES, '-S', 'INPUT']).stdout.splitlines():
        fields = shlex.split(line)
        if fields[:2] != ['-A', 'INPUT'] or unit not in fields:
            continue
        if address_set not in fields or fields[-1] not in ('ACCEPT', 'DROP'):
            raise RuntimeError('RELAY_RULE_OWNERSHIP_MISMATCH')
        run([*IPTABLES, '-D', 'INPUT', *fields[2:]])
    if unit in run([*IPTABLES, '-S', 'INPUT']).stdout:
        raise RuntimeError('RELAY_RULE_CLEANUP_UNVERIFIED')
    if address_set in run(['ipset', 'list', '-n']).stdout.splitlines():
        run(['ipset', 'destroy', address_set])
    if address_set in run(['ipset', 'list', '-n']).stdout.splitlines():
        raise RuntimeError('RELAY_ADDRESS_LEASE_CLEANUP_UNVERIFIED')
    if directory.exists():
        shutil.rmtree(directory)


def clean(token):
    directory, unit, address_set = temporary_names(token)
    try:
        descriptor = os.open(directory / 'cleanup.lock', os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    except FileNotFoundError:
        remove_runtime(directory, unit, address_set)
        return
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        remove_runtime(directory, unit, address_set)
    finally:
        os.close(descriptor)


def stop_now(_signum, _frame):
    raise InterruptedError('RELAY_INTERRUPTED')


def private_relay(request):
    if os.geteuid() != 0 or platform.machine() != 'aarch64' or not (CGROUP / 'cgroup.controllers').is_file():
        raise RuntimeError('RELAY_ROOT_ARM64_CGROUPV2_REQUIRED')
    os.umask(0o077)
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop_now)
    gateway, source = scope(request)
    token = secrets.token_hex(8)
    directory, unit, address_set = temporary_names(token)
    # The abstract socket serializes standalone invocations without a file on disk.
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as lock:
        lock.bind('\0' + PREFIX + 'lock')
        if socket_rows():
            raise RuntimeError('RELAY_UDP_PORT_IN_USE')
        deadline = time.monotonic() + MAX_SECONDS - 5
        watchdog = unit + '-cleanup'
        run(['systemd-run', '--quiet', '--collect', '--unit=' + watchdog, '--on-active=' + str(MAX_SECONDS) + 's',
             '--timer-property=AccuracySec=1s', '--property=Type=oneshot', '--property=TimeoutStartSec=30s',
             sys.executable, '-I', '-B', str(SCRIPT), '--cleanup', token])
        try:
            run(['systemctl', 'is-active', '--quiet', watchdog + '.timer'])
            directory.mkdir()
            directory.chmod(0o711)
            executable, config, fingerprint, credentials = stage(directory, unit, request['password'])
            if scope(request) != (gateway, source) or time.monotonic() >= deadline - 10:
                raise RuntimeError('RELAY_SCOPE_CHANGED_DURING_SETUP')
            install_firewall(unit, address_set, gateway, source)
            start_service(directory, unit, executable, config, credentials, gateway, source)
            print(json.dumps({'status': 'READY', 'gateway': gateway, 'port': PORT, 'fingerprint': fingerprint}), flush=True)
            if stdin_line(deadline, 4) not in (None, b'', b'STOP'):
                raise ValueError('RELAY_STOP_INVALID')
        finally:
            for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
                signal.signal(sig, signal.SIG_IGN)
            clean(token)
            run(['systemctl', 'stop', watchdog + '.timer'], accepted=(0, 5))
            print('PRIVATE_RELAY_CLEANUP=PASS', flush=True)


def serve():
    try:
        request = json.loads(stdin_line(time.monotonic() + 10, 4096))
        if isinstance(request, dict) and set(request) == {'inspect_capacity'} and request['inspect_capacity'] is True:
            print(json.dumps(inspect_capacity()), flush=True)
            return
        private_relay(validate_request(request))
    except Exception as error:
        code = str(error)
        safe = code if re.fullmatch(r'RELAY_[A-Z0-9_]{1,70}', code) else 'RELAY_FAILED_' + type(error).__name__.upper()
        print('PRIVATE_RELAY_ERROR=' + safe, flush=True)
        raise RuntimeError(safe) from None


if __name__ == '__main__':
    try:
        if sys.argv[1:2] == ['--cleanup'] and len(sys.argv) == 3 and os.geteuid() == 0:
            clean(sys.argv[2])
        elif len(sys.argv) == 1:
            serve()
        else:
            raise ValueError('RELAY_INVOCATION_INVALID')
    except Exception as error:
        code = str(error)
        print(code if re.fullmatch(r'RELAY_[A-Z0-9_]{1,70}', code) else 'RELAY_FAILED_' + type(error).__name__,
              file=sys.stderr)
        raise SystemExit(1) from None

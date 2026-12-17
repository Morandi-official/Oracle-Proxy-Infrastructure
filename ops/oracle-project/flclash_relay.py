"""Install the two FlClash service units through the sealed Oracle project gate."""

import grp
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time


REPO = Path(__file__).resolve().parents[2]
SOURCE = REPO / 'ops/flclash-relay'
CONFIG = Path('/etc/oracle-flclash')
RELEASES = Path('/opt/oracle-flclash-relay/releases')
CURRENT = RELEASES.parent / 'current'
UNIT_DIR = Path('/etc/systemd/system')
MANIFEST = CONFIG / 'installed.json'
PROFILE = CONFIG / 'profile.json'
CERT = CONFIG / 'tls.crt'
KEY = CONFIG / 'tls.key'
ISSUER = CONFIG / 'issuer.key'
POLICY_SOCKET = Path('/run/oracle-flclash-policy/policy.sock')
POLICY = 'oracle-flclash-policy.service'
RELAY = 'oracle-flclash-relay.service'
LEGACY = 'oracle-proxy-quic.service'
UNITS = (POLICY, RELAY)
ACCOUNT = 'oracle-flclash-relay'
ACCOUNT_GECOS = 'Oracle FlClash relay'
WEB_GROUP = 'oracle-proxy-admin'
PORT = 8443
SNI = 'oracle-flclash-relay.invalid'
MAX_BINARY_SIZE = 32 * 1024 * 1024
ENV = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/root'}


def command(*args, accepted=(0,), timeout=15):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            check=False, text=True, timeout=timeout, env=ENV)
    if result.returncode not in accepted or len(result.stdout) > 1024 * 1024:
        code = Path(args[0]).name.upper().replace('-', '_')
        raise RuntimeError('FLCLASH_RELAY_' + code + '_FAILED')
    return result.stdout


def properties(unit, *names):
    result = dict(line.split('=', 1) for line in command('systemctl', 'show', unit,
                  *('-p' + name for name in names)).splitlines())
    if result.keys() != set(names):
        raise RuntimeError('FLCLASH_RELAY_SYSTEMD_STATE_UNVERIFIED')
    return result


def root_path(path, kind):
    info = path.lstat()
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError('FLCLASH_RELAY_PATH_UNTRUSTED')
    return info


def directory(path):
    try:
        path.mkdir()
    except FileExistsError:
        pass
    else:
        path.chmod(0o755)
    if (root_path(path, stat.S_ISDIR).st_mode & 0o005) != 0o005:
        raise RuntimeError('FLCLASH_RELAY_DIRECTORY_NOT_TRAVERSABLE')


def content(path, limit=65536):
    info = root_path(path, stat.S_ISREG)
    if info.st_size > limit:
        raise RuntimeError('FLCLASH_RELAY_FILE_TOO_LARGE')
    return path.read_bytes()


def atomic(path, value, mode, group=0):
    if path.exists() or path.is_symlink():
        root_path(path, stat.S_ISREG)
    with tempfile.NamedTemporaryFile(prefix='.flclash-', dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchown(stream.fileno(), 0, group)
            os.fchmod(stream.fileno(), mode)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
            temporary.replace(path)
            parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        finally:
            temporary.unlink(missing_ok=True)


def save_json(path, value, mode):
    atomic(path, (json.dumps(value, sort_keys=True) + '\n').encode(), mode)


def socket_rows():
    return command('ss', '-H', '-u', '-a', '-n', '-p', 'sport', '=', f':{PORT}').splitlines()


def scope():
    catalog = json.loads((REPO / 'ops/network/endpoints.json').read_bytes())
    if (catalog['active'], catalog['interface'], catalog['backup']['public_ipv4']) != ('primary', 'enp0s6', None):
        raise RuntimeError('FLCLASH_RELAY_SINGLE_PRIMARY_REQUIRED')
    primary = catalog['primary']
    private = ipaddress.IPv4Address(primary['private_ipv4'])
    public = ipaddress.IPv4Address(primary['public_ipv4'])
    if (not public.is_global or private not in ipaddress.IPv4Network(catalog['subnet'])
            or not private.is_private):
        raise RuntimeError('FLCLASH_RELAY_ENDPOINT_UNVERIFIED')
    rows = json.loads(command('ip', '-j', '-4', 'address', 'show', 'dev', 'enp0s6'))
    if sum(row.get('local') == str(private) for item in rows for row in item['addr_info']) != 1:
        raise RuntimeError('FLCLASH_RELAY_PRIMARY_ADDRESS_NOT_LOCAL')
    if command('wg', 'show', 'wg0', 'listen-port').strip() != '51820':
        raise RuntimeError('FLCLASH_RELAY_WIREGUARD_PORT_UNVERIFIED')
    legacy = properties(LEGACY, 'ActiveState', 'UnitFileState')
    if legacy['ActiveState'] not in ('inactive', 'failed') or legacy['UnitFileState'] not in ('', 'disabled', 'masked', 'masked-runtime'):
        raise RuntimeError('FLCLASH_RELAY_LEGACY_QUIC_CONFLICT')
    spec = importlib.util.spec_from_file_location('relay_existing_firewall', Path(__file__).with_name('web_firewall.py'))
    firewall = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(firewall)
    command('iptables', '-w', '5', '-t', 'nat', '-C', 'PREROUTING', *firewall.UDP8443_RULE)
    command('iptables', '-w', '5', '-C', 'INPUT', *firewall.QUIC_RULE)
    return str(private), str(public)


def relay_account():
    try:
        group = grp.getgrnam(ACCOUNT)
    except KeyError:
        command('groupadd', '--system', ACCOUNT)
        group = grp.getgrnam(ACCOUNT)
    try:
        user = pwd.getpwnam(ACCOUNT)
    except KeyError:
        command('useradd', '--system', '--gid', ACCOUNT, '--home-dir', '/nonexistent', '--no-create-home',
                '--shell', '/usr/sbin/nologin', '--comment', ACCOUNT_GECOS, ACCOUNT)
        user = pwd.getpwnam(ACCOUNT)
    if (not 0 < user.pw_uid < 1000 or user.pw_gid <= 0 or user.pw_gid != group.gr_gid or group.gr_mem
            or user.pw_shell != '/usr/sbin/nologin' or user.pw_dir != '/nonexistent'
            or user.pw_gecos != ACCOUNT_GECOS or os.getgrouplist(ACCOUNT, group.gr_gid) != [group.gr_gid]):
        raise RuntimeError('FLCLASH_RELAY_SERVICE_ACCOUNT_UNVERIFIED')
    return group.gr_gid


def secret(path, mode, group, size_limit):
    info = root_path(path, stat.S_ISREG)
    if stat.S_IMODE(info.st_mode) != mode or info.st_gid != group:
        raise RuntimeError('FLCLASH_RELAY_SECRET_PERMISSIONS')
    return content(path, size_limit)


def certificate_fingerprint():
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(content(CERT).decode('ascii'))).hexdigest()


def profile_data(public):
    fingerprint = certificate_fingerprint()
    return {'server': public, 'port': PORT, 'sni': SNI, 'fingerprint': fingerprint}


def verify_profile(public):
    if stat.S_IMODE(root_path(PROFILE, stat.S_ISREG).st_mode) != 0o644 or json.loads(content(PROFILE, 4096)) != profile_data(public):
        raise RuntimeError('FLCLASH_RELAY_PROFILE_UNVERIFIED')


def configure(private, public, relay_group):
    web_group = grp.getgrnam(WEB_GROUP).gr_gid
    if not ISSUER.exists() and not ISSUER.is_symlink():
        atomic(ISSUER, secrets.token_bytes(32), 0o640, web_group)
    if len(secret(ISSUER, 0o640, web_group, 32)) != 32:
        raise RuntimeError('FLCLASH_RELAY_ISSUER_UNVERIFIED')

    if not CERT.exists() and not CERT.is_symlink():
        with tempfile.TemporaryDirectory(prefix='.flclash-tls-', dir=CONFIG) as stage:
            cert, key = Path(stage) / 'cert', Path(stage) / 'key'
            if KEY.exists() or KEY.is_symlink():
                secret(KEY, 0o640, relay_group, 16384)
                input_key = ('-key', str(KEY))
            else:
                input_key = ('-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', str(key))
            command('openssl', 'req', '-x509', *input_key, '-days', '365', '-out', str(cert),
                    '-subj', '/CN=' + SNI, '-addext', 'subjectAltName=DNS:' + SNI)
            if key.exists():
                atomic(KEY, content(key), 0o640, relay_group)
            atomic(CERT, content(cert), 0o644)
    secret(KEY, 0o640, relay_group, 16384)
    command('openssl', 'x509', '-in', str(CERT), '-noout', '-checkend', '86400')
    if (' does match certificate' not in command('openssl', 'x509', '-in', str(CERT), '-noout', '-checkhost', SNI)
            or command('openssl', 'x509', '-in', str(CERT), '-pubkey', '-noout')
            != command('openssl', 'pkey', '-in', str(KEY), '-pubout')):
        raise RuntimeError('FLCLASH_RELAY_TLS_PAIR_UNVERIFIED')
    profile = profile_data(public)
    env = {'FLCLASH_RELAY_LISTEN': f'{private}:{PORT}', 'FLCLASH_RELAY_CERT': CERT,
           'FLCLASH_RELAY_KEY': KEY, 'FLCLASH_RELAY_POLICY_SOCKET': POLICY_SOCKET,
           'FLCLASH_RELAY_PUBLIC_IPV4': public}
    atomic(CONFIG / 'relay.env', ''.join(f'{name}={value}\n' for name, value in env.items()).encode(), 0o640, relay_group)
    # outbound.resolve has a two-second deadline shared by both resolvers.
    # Leave time for the secondary when the primary drops a DNS request.
    atomic(CONFIG / 'resolv.conf', b'nameserver 1.1.1.1\nnameserver 9.9.9.9\noptions timeout:1 attempts:2\n', 0o644)
    return profile


def input_timeout(_signum, _frame):
    raise RuntimeError('FLCLASH_RELAY_ARTIFACT_INPUT_TIMEOUT')


def receive_artifact(stream, executable):
    old = signal.signal(signal.SIGALRM, input_timeout)
    signal.alarm(90)
    try:
        header = stream.readline(1025)
        if len(header) > 1024 or not header.endswith(b'\n'):
            raise ValueError('FLCLASH_RELAY_ARTIFACT_HEADER_INVALID')
        claim = json.loads(header)
        if (not isinstance(claim, dict) or set(claim) != {'sha256', 'size'}
                or not isinstance(claim['sha256'], str) or not re.fullmatch(r'[a-f0-9]{64}', claim['sha256'])
                or type(claim['size']) is not int or not 64 <= claim['size'] <= MAX_BINARY_SIZE):
            raise ValueError('FLCLASH_RELAY_ARTIFACT_HEADER_INVALID')
        digest = hashlib.sha256()
        remaining = claim['size']
        with executable.open('xb') as output:
            while remaining:
                block = stream.read(min(remaining, 65536))
                if not block:
                    raise ValueError('FLCLASH_RELAY_ARTIFACT_SHORT_READ')
                output.write(block)
                digest.update(block)
                remaining -= len(block)
            with executable.open('rb') as file:
                output.flush()
                header = file.read(64)
            if (header[:7] != b'\x7fELF\x02\x01\x01' or header[16:18] not in (b'\x02\x00', b'\x03\x00')
                    or header[18:20] != b'\xb7\x00' or digest.hexdigest() != claim['sha256'] or stream.read(1)):
                raise ValueError('FLCLASH_RELAY_ARTIFACT_UNVERIFIED')
            os.fchmod(output.fileno(), 0o555)
            os.fsync(output.fileno())
        return claim['sha256']
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def active_manifest():
    if not MANIFEST.exists() and not MANIFEST.is_symlink():
        return None
    value = json.loads(content(MANIFEST, 4096))
    if (set(value) != {'revision', 'artifact', 'units'} or not re.fullmatch(r'[a-f0-9]{40}', value['revision'])
            or not re.fullmatch(r'[a-f0-9]{64}', value['artifact']) or set(value['units']) != set(UNITS)
            or any(not re.fullmatch(r'[a-f0-9]{64}', digest) for digest in value['units'].values())):
        raise RuntimeError('FLCLASH_RELAY_RECEIPT_UNVERIFIED')
    return value


def unit_digest(data):
    return hashlib.sha256(data).hexdigest()


def unit_files():
    return {unit: (SOURCE / unit).read_bytes() for unit in UNITS}


def verify_installed_units(manifest):
    for unit, digest in manifest['units'].items():
        path = UNIT_DIR / unit
        if (path.exists() or path.is_symlink()) and unit_digest(content(path, 8192)) != digest:
            raise RuntimeError('FLCLASH_RELAY_FOREIGN_UNIT')


def verify_available_units():
    for unit in UNITS:
        state = properties(unit, 'LoadState', 'ActiveState')
        if state != {'LoadState': 'not-found', 'ActiveState': 'inactive'}:
            raise RuntimeError('FLCLASH_RELAY_FOREIGN_UNIT')


def verify_listener(private, group, release):
    relay_uid = pwd.getpwnam(ACCOUNT).pw_uid
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        policy = properties(POLICY, 'ActiveState', 'MainPID')
        relay = properties(RELAY, 'ActiveState', 'MainPID')
        if all(row['ActiveState'] == 'active' and row['MainPID'].isdecimal() and int(row['MainPID']) > 1
               for row in (policy, relay)) and POLICY_SOCKET.exists():
            sock = POLICY_SOCKET.lstat()
            if not stat.S_ISSOCK(sock.st_mode) or sock.st_uid != 0 or sock.st_gid != group or stat.S_IMODE(sock.st_mode) != 0o660:
                raise RuntimeError('FLCLASH_RELAY_POLICY_SOCKET_UNVERIFIED')
            pid = relay['MainPID']
            status = (Path('/proc') / pid / 'status').read_text()
            uid = re.search(r'^Uid:\s+\d+\s+(\d+)', status, re.MULTILINE)
            unprivileged = uid and int(uid[1]) == relay_uid and re.search(r'^CapEff:\s+0+$', status, re.MULTILINE)
            rows = socket_rows()
            if (unprivileged and len(rows) == 1 and f'{private}:{PORT}' in rows[0].split()
                    and re.search(fr'\bpid={pid}(?=[,)\s])', rows[0])
                    and (Path('/proc') / pid / 'exe').resolve() == release / 'relay'):
                spec = importlib.util.spec_from_file_location('relay_bpf_readback', Path(__file__).with_name('flclash_private_relay_lab.py'))
                observer = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(observer)
                observer.verify_service_network_filter(RELAY.removesuffix('.service'))
                return
        time.sleep(0.25)
    raise RuntimeError('FLCLASH_RELAY_SERVICE_NOT_READY')


def staged_release(revision, stream):
    release = RELEASES / revision
    with tempfile.TemporaryDirectory(prefix='.flclash-release-', dir=RELEASES) as stage:
        candidate = Path(stage) / 'release'
        directory(candidate)
        artifact = receive_artifact(stream, candidate / 'relay')
        for input_path, name in ((SOURCE / 'policy.py', 'policy.py'),
                                 (REPO / 'server/admin-oracle/control/billing.py', 'billing.py')):
            output = candidate / name
            output.write_bytes(input_path.read_bytes())
            output.chmod(0o444)
        if release.exists() or release.is_symlink():
            root_path(release, stat.S_ISDIR)
            for name, limit in (('relay', MAX_BINARY_SIZE), ('policy.py', 65536), ('billing.py', 65536)):
                if content(release / name, limit) != (candidate / name).read_bytes():
                    raise RuntimeError('FLCLASH_RELAY_RELEASE_INCONSISTENT')
        else:
            candidate.rename(release)
        return release, artifact


def withdraw(manifest):
    verify_installed_units(manifest)
    release = RELEASES / manifest['revision']
    if CURRENT.is_symlink():
        if CURRENT.lstat().st_uid != 0 or CURRENT.readlink() != release:
            raise RuntimeError('FLCLASH_RELAY_CURRENT_LINK_UNVERIFIED')
    elif CURRENT.exists():
        raise RuntimeError('FLCLASH_RELAY_CURRENT_LINK_UNVERIFIED')
    if PROFILE.exists() or PROFILE.is_symlink():
        root_path(PROFILE, stat.S_ISREG)
        PROFILE.unlink()
    for unit in (RELAY, POLICY):
        if (UNIT_DIR / unit).is_file():
            command('systemctl', 'disable', '--now', unit, timeout=25)
            if properties(unit, 'ActiveState')['ActiveState'] not in ('inactive', 'failed'):
                raise RuntimeError('FLCLASH_RELAY_ROLLBACK_SERVICE_STILL_RUNNING')
            (UNIT_DIR / unit).unlink()
    command('systemctl', 'daemon-reload')
    CURRENT.unlink(missing_ok=True)
    MANIFEST.unlink()


def origin_control():
    """One bounded direct comparison on upgrade, independent of peer capacity."""
    from concurrent.futures import ThreadPoolExecutor
    # Run curl without service privileges or proxy environment variables.
    nobody = pwd.getpwnam('nobody')
    host = 'lon.speedtest.clouvider.net'
    size = 4 * 1024 * 1024
    def transfer(upload):
        url = 'https://' + host + '/backend/'
        args = ['curl', '-q', '--silent', '--fail', '--proto', '=https', '--http1.1',
                '--resolve', host + ':443:5.180.211.133', '--max-time', '12', '--connect-timeout', '4',
                '--limit-rate', '4M', '--output', '/dev/null', '--write-out', '%{json}']
        args += (['-H', 'Expect:', '-H', 'Content-Type: application/octet-stream', '--data-binary', '@-',
                  '--max-filesize', '8192', url + 'empty.php'] if upload else
                 ['--max-filesize', str(size), url + 'garbage.php?ckSize=4'])
        result = subprocess.run(args, input=bytes(size) if upload else b'', capture_output=True,
                                cwd='/', env={'PATH': '/usr/bin:/bin'}, timeout=15,
                                user=nobody.pw_uid, group=nobody.pw_gid, extra_groups=[])
        report = json.loads(result.stdout)
        return (result.returncode == 0 and report['http_code'] == 200
                and report['size_upload' if upload else 'size_download'] == size)
    for upload in (False, True):
        start = time.monotonic()
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(transfer, [upload] * 6))
        rate = 6 * size * 8 / (time.monotonic() - start) / 1e6
        direction = 'UPLOAD' if upload else 'DOWNLOAD'
        print('ORACLE_DIRECT_' + direction + '_MBPS=' + (f'{rate:.2f}' if all(results) else 'INCOMPLETE'), flush=True)


def switch_release(target):
    with tempfile.TemporaryDirectory(dir=CURRENT.parent) as stage:
        link = Path(stage) / 'current'
        link.symlink_to(target, target_is_directory=True)
        link.replace(CURRENT)


def upgrade(manifest, revision, stream, private, public):
    # This upgrade only changes the unprivileged executable and resolver
    # timeout. Other revisions or changes to policy require a full rollout.
    resolver_timeouts = {
        'c61f9cde053f45c626fcbc5422c3c90dfbea72f9': 2,
        '1738319ae087ebd4c947f4335388be5e98430c86': 1,
    }
    previous_timeout = resolver_timeouts.get(manifest['revision'])
    if previous_timeout is None:
        raise RuntimeError('FLCLASH_RELAY_ROLLBACK_REQUIRED')
    old = RELEASES / manifest['revision']
    root_path(old, stat.S_ISDIR)
    if unit_digest(content(old / 'relay', MAX_BINARY_SIZE)) != manifest['artifact']:
        raise RuntimeError('FLCLASH_RELAY_PREDECESSOR_UNVERIFIED')
    for unit, data in unit_files().items():
        if content(UNIT_DIR / unit, 8192) != data:
            raise RuntimeError('FLCLASH_RELAY_UNIT_CHANGE_REQUIRES_ROLLBACK')
    resolver = CONFIG / 'resolv.conf'
    previous = content(resolver, 1024)
    expected = f'nameserver 1.1.1.1\nnameserver 9.9.9.9\noptions timeout:{previous_timeout} attempts:2\n'
    if previous != expected.encode('ascii'):
        raise RuntimeError('FLCLASH_RELAY_RESOLVER_UNVERIFIED')
    release, artifact = staged_release(revision, stream)
    for name in ('policy.py', 'billing.py'):
        if content(old / name) != content(release / name):
            raise RuntimeError('FLCLASH_RELAY_POLICY_CHANGE_REQUIRES_ROLLBACK')
    group = grp.getgrnam(ACCOUNT).gr_gid
    if scope() != (private, public) or CURRENT.readlink() != old or active_manifest() != manifest:
        raise RuntimeError('FLCLASH_RELAY_SCOPE_CHANGED')
    verify_listener(private, group, old)
    verify_profile(public)
    try:
        if previous_timeout != 1:
            atomic(resolver, previous.replace(b'timeout:2', b'timeout:1'), 0o644)
        switch_release(release)
        command('systemctl', 'restart', RELAY, timeout=25)
        verify_listener(private, group, release)
        verify_profile(public)
        save_json(MANIFEST, dict(manifest, revision=revision, artifact=artifact), 0o600)
    except BaseException:
        if previous_timeout != 1:
            atomic(resolver, previous, 0o644)
        switch_release(old)
        command('systemctl', 'restart', RELAY, timeout=25)
        verify_listener(private, group, old)
        save_json(MANIFEST, manifest, 0o600)
        print('FLCLASH_RELAY_PREVIOUS=RESTORED', flush=True)
        raise
    print('FLCLASH_RELAY_APPLY=UPGRADED', flush=True)
    if previous_timeout == 1:
        return
    try:
        origin_control()
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        print('ORACLE_DIRECT_CONTROL=UNAVAILABLE', flush=True)


def apply(revision, stream):
    private, public = scope()
    manifest = active_manifest()
    if manifest is not None:
        if not (PROFILE.exists() and CURRENT.is_symlink()):
            raise RuntimeError('FLCLASH_RELAY_ROLLBACK_REQUIRED')
        verify_installed_units(manifest)
        release = RELEASES / manifest['revision']
        if CURRENT.lstat().st_uid != 0 or CURRENT.readlink() != release:
            raise RuntimeError('FLCLASH_RELAY_CURRENT_LINK_UNVERIFIED')
        if manifest['revision'] != revision:
            return upgrade(manifest, revision, stream, private, public)
        _, artifact = staged_release(revision, stream)
        if artifact != manifest['artifact']:
            raise RuntimeError('FLCLASH_RELAY_RELEASE_INCONSISTENT')
        verify_listener(private, grp.getgrnam(ACCOUNT).gr_gid, release)
        verify_profile(public)
        print('FLCLASH_RELAY_APPLY=ALREADY_ACTIVE', flush=True)
        return

    if socket_rows() or any(path.exists() or path.is_symlink() for path in (PROFILE, CURRENT, *(UNIT_DIR / unit for unit in UNITS))):
        raise RuntimeError('FLCLASH_RELAY_LISTENER_OR_FILES_IN_USE')
    verify_available_units()
    for path in (CONFIG, RELEASES.parent, RELEASES):
        directory(path)
    release, artifact = staged_release(revision, stream)
    units = unit_files()
    manifest = {'revision': revision, 'artifact': artifact, 'units': {unit: unit_digest(data) for unit, data in units.items()}}
    group = relay_account()
    profile = configure(private, public, group)
    if scope() != (private, public) or socket_rows():
        raise RuntimeError('FLCLASH_RELAY_SCOPE_CHANGED')
    save_json(MANIFEST, manifest, 0o600)
    try:
        CURRENT.symlink_to(release, target_is_directory=True)
        for unit, data in units.items():
            atomic(UNIT_DIR / unit, data, 0o644)
        command('systemctl', 'daemon-reload')
        command('systemctl', 'start', *UNITS, timeout=25)
        verify_listener(private, group, release)
        command('systemctl', 'enable', *UNITS, timeout=25)
        save_json(PROFILE, profile, 0o644)
    except BaseException:
        withdraw(manifest)
        raise
    print('FLCLASH_RELAY_APPLY=ACTIVE', flush=True)


def check_access(lab):
    """Aggregate readiness only. No device keys, identities, usage, or destinations."""
    state = lab.control_state()
    spec = importlib.util.spec_from_file_location('profile_readback', Path(__file__).with_name('flclash_readback.py'))
    access = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(access)
    print(access.summarize(state, int(time.time())), flush=True)
    fresh = not state.get('error') and 0 <= time.time() - state['observed_at'] <= 20
    print('FLCLASH_CONTROL_FRESH=' + str(int(fresh)), flush=True)
    print('FLCLASH_BUDGET_BLOCKED=' + str(int(state['budget']['guard_blocked'])), flush=True)
    users = {user['id']: user for user in state['users'] if user['status'] == 'active'}
    candidates = leased = 0
    for peer in state['peers']:
        user = users.get(peer['user_id'])
        if (not user or not peer.get('present') or peer.get('revoked') or not peer.get('managed')
                or user.get('ingress', {}).get('access', 'primary') not in ('primary', 'both')
                or any((user.get('rate') or {}).values())):
            continue
        addresses = [ipaddress.ip_interface(raw) for raw in peer['allowed_ips']]
        ipv4 = [str(addr.ip) for addr in addresses if addr.version == 4 and addr.network.prefixlen == 32]
        if len(ipv4) != 1:
            continue
        candidates += 1
        if all(lab.run(['ipset', 'test', name, ipv4[0]], accepted=(0, 1)).returncode == 0
               for name in ('OPXOK4', 'OPXALL4')):
            leased += 1
        if candidates == 32:
            break
    print(f'FLCLASH_POLICY_SAMPLE={leased}/{candidates}', flush=True)
    for unit, label in ((RELAY, 'RELAY'), (POLICY, 'POLICY')):
        restarts = properties(unit, 'NRestarts')['NRestarts']
        print(f'FLCLASH_{label}_RESTARTS={int(restarts)}', flush=True)
    command('openssl', 'x509', '-in', str(CERT), '-noout', '-checkend', '86400')
    print('FLCLASH_CERT_VALID_24H=PASS', flush=True)
    print('FLCLASH_PUBLIC_PIN=' + certificate_fingerprint(), flush=True)


def main(args):
    if (os.geteuid() != 0 or platform.machine() != 'aarch64' or len(args) != 2
            or args[0] not in ('inspect', 'apply', 'rollback') or not re.fullmatch(r'[a-f0-9]{40}', args[1])):
        raise RuntimeError('FLCLASH_RELAY_SEALED_ARM64_REQUEST_REQUIRED')
    action, revision = args
    os.umask(0o077)
    if action == 'inspect':
        private, public = scope()
        manifest = active_manifest()
        if manifest is not None and PROFILE.exists():
            verify_installed_units(manifest)
            verify_listener(private, grp.getgrnam(ACCOUNT).gr_gid, RELEASES / manifest['revision'])
            verify_profile(public)
            status = 'ACTIVE'
        elif manifest is not None:
            status = 'ROLLBACK_REQUIRED'
        else:
            status = 'OCCUPIED' if socket_rows() else 'AVAILABLE'
        print('FLCLASH_RELAY_INSPECT=' + status, flush=True)
        # Existing subscriptions reuse their binding even at low capacity.
        spec = importlib.util.spec_from_file_location('capacity', Path(__file__).with_name('flclash_private_relay_lab.py'))
        capacity = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(capacity)
        available = capacity.inspect_capacity()
        print('FLCLASH_FREE_IPV4=' + str(available['free_ipv4']), flush=True)
        print('FLCLASH_RESERVED_ROWS=' + str(available['reserved_device_rows']), flush=True)
        print('FLCLASH_RETIRED_ROWS=' + str(available['retired_device_rows']), flush=True)
        print('FLCLASH_IPV4_PREFIXES=' + ','.join(map(str, available['ipv4_prefix_lengths'])), flush=True)
        if status == 'ACTIVE':
            print('FLCLASH_RELAY_REVISION=' + manifest['revision'], flush=True)
            check_access(capacity)
    elif action == 'apply':
        def interrupted(_signum, _frame):
            raise InterruptedError('FLCLASH_RELAY_INSTALL_INTERRUPTED')

        for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, interrupted)
        apply(revision, sys.stdin.buffer)
        # Public leaf fingerprint for the external QUIC check over pinned SSH.
        print('FLCLASH_PUBLIC_PIN=' + certificate_fingerprint(), flush=True)
    else:
        manifest = active_manifest()
        if manifest is not None:
            withdraw(manifest)
        print('FLCLASH_RELAY_ROLLBACK=INACTIVE', flush=True)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except Exception as error:
        detail = str(error)
        message = detail if re.fullmatch(r'(?:FLCLASH_)?RELAY_[A-Z0-9_]{1,79}', detail) else 'FLCLASH_RELAY_' + type(error).__name__.upper()
        print('FLCLASH_RELAY_ERROR=' + message, flush=True)
        raise SystemExit(1) from None

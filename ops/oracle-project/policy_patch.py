"""One reviewed controller change under the existing serialized project gate."""
from contextlib import contextmanager
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time

import enrollment_console as web

AGENT = Path('/usr/local/libexec/oracle-project/control-agent.py')
UNIT = 'oracle-proxy-control.service'
ROUTING = 'proxy-ingress-routing.service'
BEFORE = '1188bd2e4ed3e181ac156b9076d81bb6ab2b2debab987016b7449a2e00d92ac6'
AFTER = 'a560df1aae1f616f6d3a151cbb84182367470ebcb1ae3078d0cb43d444d8b31b'
UNIT_HASH = '8ac3705025c6ce1c34cadbda5418388f9ef178bfae399e11b4ffa8249d96f087'
ROUTING_HASH = '96e476316af7982ed719ea11fd2158322a0a47a1e376c45d7508d729f606a38e'
# The only optional override installed by ops/tailscale/deploy/host.py.
TAILNET = (b'[Unit]\nAfter=oracle-proxy-tailnet-exit.service\n\n'
           b'[Service]\nSupplementaryGroups=oracle-proxy-headscale\n')


def _read(path):
    info = web.owned(path, stat.S_ISREG).lstat()
    if info.st_nlink != 1 or info.st_size > 256 * 1024:
        raise ValueError('POLICY_PATCH_UNTRUSTED_FILE')
    return path.read_bytes()


def _digest(body):
    return hashlib.sha256(body).hexdigest()


def _unit(host, name, expected):
    path = host.UNIT_DIR / name
    result = host.command(['systemctl', 'show', '--all',
                           '--property=FragmentPath,DropInPaths,NeedDaemonReload,ActiveState,MainPID', name],
                          text=True, capture_output=True, timeout=5)
    fields = dict(line.split('=', 1) for line in result.stdout.splitlines())
    if (_digest(_read(path)) != expected or fields.get('FragmentPath') != str(path)
            or fields.get('NeedDaemonReload') != 'no' or fields.get('ActiveState') != 'active'):
        raise ValueError('POLICY_PATCH_UNIT_NOT_VERIFIED')
    override = host.UNIT_DIR / (UNIT + '.d') / 'oracle-proxy-tailnet.conf'
    if fields.get('DropInPaths') != '':
        if name != UNIT or fields.get('DropInPaths') != str(override) or _read(override) != TAILNET:
            raise ValueError('POLICY_PATCH_UNEXPECTED_OVERRIDE')
    return int(fields['MainPID'])


def _pid(host):
    pid = _unit(host, UNIT, UNIT_HASH)
    if (pid <= 0 or Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0') !=
            [b'/usr/bin/python3', b'-I', os.fsencode(AGENT), b'']):
        raise ValueError('POLICY_PATCH_PROCESS_NOT_VERIFIED')
    return pid


def _state():
    # Use the same unprivileged read-only RPC as the scheduled relay check.
    spec = importlib.util.spec_from_file_location('readback', Path(__file__).with_name('flclash_private_relay_lab.py'))
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    return probe.control_state()


def _sample():
    state = _state()
    observed, enforced = state.get('observed_at'), state.get('enforced_at')
    now = time.time()
    if (state.get('error') or state.get('lease_seconds') != 20
            or state.get('budget', {}).get('guard_blocked') is not False
            or type(observed) is not int or type(enforced) is not int
            or not now - 20 < observed <= enforced <= now):
        raise ValueError('POLICY_PATCH_CONTROL_NOT_FRESH')
    return observed, enforced


def _replace(expected, body):
    with tempfile.NamedTemporaryFile(dir=AGENT.parent, prefix='.policy-', delete=False) as stream:
        staged = Path(stream.name)
        try:
            stream.write(body)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
            if _digest(_read(AGENT)) != expected or _read(staged) != body:
                raise ValueError('POLICY_PATCH_FILE_CHANGED')
            os.replace(staged, AGENT)
        finally:
            staged.unlink(missing_ok=True)


def _restart(host, old_pid, digest):
    # Leave existing unit dependencies intact. The controller's runtime
    # directory and its routing-ready marker are rebuilt together on restart.
    started = int(time.time())
    host.command(['systemctl', 'restart', UNIT], timeout=60)
    pid = _pid(host)
    if pid == old_pid or _digest(_read(AGENT)) != digest:
        raise ValueError('POLICY_PATCH_RESTART_NOT_CONFIRMED')
    first = None
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            observed, enforced = _sample()
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            pass  # The first tick can precede the existing ingress-ready marker.
        else:
            if observed >= started:
                if first is None:
                    first = (observed, enforced)
                elif observed > first[0] and enforced > first[1]:
                    _unit(host, ROUTING, ROUTING_HASH)
                    if pid == _pid(host) and _digest(_read(AGENT)) == digest:
                        return pid
                    break
        time.sleep(1)
    raise ValueError('POLICY_PATCH_RENEWAL_NOT_CONFIRMED')


@contextmanager
def applied(host, operation, current):
    """Yield True when the patch is active. Preflight never writes or restarts."""
    if os.geteuid() != 0 or operation not in ('preflight', 'deploy'):
        raise ValueError('POLICY_PATCH_REQUEST_REJECTED')
    web.owned(AGENT.parent, stat.S_ISDIR)
    previous = _read(AGENT)
    candidate = _read(host.SOURCE / 'control/agent.py')
    observed = _digest(previous)
    if (observed not in (BEFORE, AFTER) or _digest(candidate) != AFTER
            or stat.S_IMODE(AGENT.lstat().st_mode) != 0o644):
        raise ValueError('POLICY_PATCH_PAYLOAD_NOT_EXACT')
    for module in ('ingress.py', 'ipv6_addresses.py', 'billing.py', 'qos.py'):
        if _read(AGENT.with_name(module)) != _read(host.SOURCE / 'control' / module):
            raise ValueError('POLICY_PATCH_DEPENDENCY_CHANGED')
    compile(candidate, str(AGENT), 'exec')
    _unit(host, ROUTING, ROUTING_HASH)
    old_pid = _pid(host)
    if not web.ready(host, current):
        raise ValueError('POLICY_PATCH_WEB_UNAVAILABLE')
    _sample()
    if operation == 'preflight' or observed == AFTER:
        yield observed == AFTER
        return
    new_pid = None
    _replace(BEFORE, candidate)
    try:
        new_pid = _restart(host, old_pid, AFTER)
        yield True
    except BaseException:
        try:
            _replace(AFTER, previous)
            # The attempted restart may have failed before a PID existed.
            _restart(host, new_pid, BEFORE)
        except Exception as recovery:
            raise ValueError('POLICY_PATCH_RECOVERY_UNVERIFIED') from recovery
        print('PROJECT_POLICY_PATCH=RESTORED', flush=True)
        raise
    print('PROJECT_POLICY_PATCH=ACTIVE', flush=True)

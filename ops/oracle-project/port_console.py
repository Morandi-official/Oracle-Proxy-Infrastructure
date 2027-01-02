"""Activate manifest-pinned console releases and the paired controller patch."""
from contextlib import nullcontext
import importlib.util
import re
import json
from pathlib import Path
import stat
import tempfile

import enrollment_console as web

REQUEST_ID = 'native-port-monitor-subscription-fix'
HYSTERIA2_REQUEST = 'flclash-hysteria2-rollout'
FILES = tuple(Path(name) for name in (
    'config/urls.py', 'console/views.py', 'console/port_monitor.py', 'console/flclash.py',
    'static/console/app.js', 'static/console/style.css', 'templates/dashboard.html',
))
HYSTERIA2_FILES = tuple(Path(name) for name in (
    'console/control.py', 'console/client_api.py', 'console/views.py',
    'console/flclash.py', 'console/flclash_hysteria2.py', 'static/console/app.js',
    'static/console/style.css', 'templates/dashboard.html',
))


def enabled(operation, request):
    return operation == request.get('operation') == 'deploy' and request.get('request_id') in (REQUEST_ID, HYSTERIA2_REQUEST)


def digests(directory, files=FILES):
    return {str(path): web.digest(directory / path) if (directory / path).exists() or
            (directory / path).is_symlink() else None for path in files}


def controller(host, operation, current):
    spec = importlib.util.spec_from_file_location('policy_patch', Path(__file__).with_name('policy_patch.py'))
    policy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(policy)
    return policy.applied(host, operation, current)


def dispatch(host, operation, request, revision):
    try:
        return _deploy(host, operation, request, revision)
    except ValueError as error:
        if re.fullmatch(r'(?:POLICY_PATCH|PORT_CONSOLE|CONSOLE)_[A-Z_]+', str(error)):
            print('PROJECT_PATCH_REFUSED=' + str(error), flush=True)
        raise


def _deploy(host, operation, request, revision):
    if not enabled('deploy', request) or operation not in ('preflight', 'deploy'):
        return False
    releases = web.owned(host.ROOT / 'releases', stat.S_ISDIR)
    current = web.active_release(host, releases)
    web.verify_unit(host)
    relay = request['request_id'] == HYSTERIA2_REQUEST
    files = HYSTERIA2_FILES if relay else FILES
    manifest_name = 'flclash-relay-console-manifest.json' if relay else 'port-console-manifest.json'
    marker_name = 'PROJECT_FLCLASH_HYSTERIA2_CONSOLE' if relay else 'PROJECT_PORT_MONITOR_CONSOLE'
    manifest = json.loads(Path(__file__).with_name(manifest_name).read_text())
    before, after = manifest['before'], manifest['after']
    if digests(host.SOURCE, files) != after:
        raise ValueError('PORT_CONSOLE_PAYLOAD_NOT_EXACT')
    observed = digests(current, files)
    # The deployed web-only releases may still use the preceding allauth
    # runtime. In that case apply only the health line to the pinned old view.
    # Never swap authentication code independently of its Python dependencies.
    legacy = relay and observed['console/views.py'] in manifest['legacy_views'].values()
    if legacy:
        before = {**before, 'console/views.py': manifest['legacy_views']['before']}
        after = {**after, 'console/views.py': manifest['legacy_views']['after']}
    if observed not in (before, after) or not web.ready(host, current):
        raise ValueError('PORT_CONSOLE_PREDECESSOR_NOT_VERIFIED')
    if operation == 'preflight' or observed == after:
        with controller(host, operation, current) if relay else nullcontext(True) as active:
            print(marker_name + ('=ACTIVE' if observed == after and active else '=READY'), flush=True)
        return True

    target = web.release_path(releases, revision)
    if not target.exists():
        with tempfile.TemporaryDirectory(prefix='.port-console-', dir=releases) as folder:
            candidate = Path(folder) / revision
            candidate.mkdir()
            web.copy_active(current, candidate, current, current / web.CLIENT_API)
            for path in files:
                if legacy and str(path) == 'console/views.py':
                    body = (current / path).read_bytes().replace(
                        b"bool(data.get('observed_at') and not data.get('error'))",
                        b"control.policy_fresh(data, timezone.now().timestamp())", 1)
                else:
                    body = (host.SOURCE / path).read_bytes()
                (candidate / path).write_bytes(body)
                (candidate / path).chmod(0o644)
            for name in ('.venv', 'staticfiles'):
                (candidate / name).symlink_to(web.shared_directory(current, name), target_is_directory=True)
            marker = candidate / 'revision.env'
            marker.write_text(f'ADMIN_SOURCE_REVISION={revision}\n')
            marker.chmod(0o644)
            candidate.rename(target)
    web.owned(target, stat.S_ISDIR)
    if digests(target, files) != after:
        raise ValueError('PORT_CONSOLE_STAGED_PAYLOAD_NOT_EXACT')
    host.require_ingress_release(target)
    environment = host.read_environment()
    environment['ADMIN_SOURCE_REVISION'] = revision
    host.as_user(host.APP_USER, [target / '.venv/bin/python', 'manage.py', 'check', '--deploy', '--fail-level', 'WARNING'],
                 cwd=target, env=environment)
    if relay:
        host.as_user(host.APP_USER, [target / '.venv/bin/python', 'manage.py', 'shell', '-c',
                     'from console.flclash import relay_settings; assert relay_settings() is not None'],
                     cwd=target, env=environment)
    # Stage and validate the entire web release before the short controller restart.
    with controller(host, operation, current) if relay else nullcontext():
        web.activate(host, target, current)
    print(marker_name + '=ACTIVE', flush=True)
    if not relay:
        host.as_user(host.APP_USER, [target / '.venv/bin/python', 'manage.py', 'shell', '-c',
                     "from console.port_monitor import snapshot; s=snapshot(); "
                     "print('PROJECT_PORT_MONITOR_READBACK='+str(s['available'])+':'+"
                     "str(sum(row.get(p) is not None for row in s['rows'] for p in ('windows','android'))))"],
                     cwd=target, env=environment)
    return True

"""Deploy the reviewed port monitor web files without restarting VPN services."""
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
    'console/flclash.py', 'console/flclash_hysteria2.py', 'static/console/app.js', 'templates/dashboard.html',
))


def enabled(operation, request):
    return operation == request.get('operation') == 'deploy' and request.get('request_id') in (REQUEST_ID, HYSTERIA2_REQUEST)


def digests(directory, files=FILES):
    return {str(path): web.digest(directory / path) if (directory / path).exists() or
            (directory / path).is_symlink() else None for path in files}


def dispatch(host, operation, request, revision):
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
    if observed == after and web.ready(host, current):
        print(marker_name + '=ACTIVE')
        return True
    if observed != before or not web.ready(host, current):
        raise ValueError('PORT_CONSOLE_PREDECESSOR_NOT_VERIFIED')
    if operation == 'preflight':
        print(marker_name + '=READY')
        return True

    target = web.release_path(releases, revision)
    if not target.exists():
        with tempfile.TemporaryDirectory(prefix='.port-console-', dir=releases) as folder:
            candidate = Path(folder) / revision
            candidate.mkdir()
            web.copy_active(current, candidate, current, current / web.CLIENT_API)
            for path in files:
                (candidate / path).write_bytes((host.SOURCE / path).read_bytes())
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
    web.activate(host, target, current)
    print(marker_name + '=ACTIVE', flush=True)
    if not relay:
        host.as_user(host.APP_USER, [target / '.venv/bin/python', 'manage.py', 'shell', '-c',
                     "from console.port_monitor import snapshot; s=snapshot(); "
                     "print('PROJECT_PORT_MONITOR_READBACK='+str(s['available'])+':'+"
                     "str(sum(row.get(p) is not None for row in s['rows'] for p in ('windows','android'))))"],
                     cwd=target, env=environment)
    return True

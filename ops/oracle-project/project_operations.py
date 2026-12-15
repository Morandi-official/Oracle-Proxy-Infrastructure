"""Project operations executed as root only after the SSH bridge verifies current main."""
import importlib.util
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SERVER = REPO / 'server/admin-oracle'
CADDY_MAIN = Path('/etc/caddy/Caddyfile')
CADDY_DIRECTORY = Path('/etc/caddy/oracle-proxy-admin')
WEB_BACKUPS = Path('/var/backups/oracle-project-ops')
spec = importlib.util.spec_from_file_location('oracle_admin_host', SERVER / 'deploy/host.py')
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
runtime_spec = importlib.util.spec_from_file_location('oracle_runtime_install', Path(__file__).with_name('runtime_install.py'))
runtime = importlib.util.module_from_spec(runtime_spec)
runtime_spec.loader.exec_module(runtime)


def run(arguments, **kwargs):
    return subprocess.run(arguments, check=True, **kwargs)


def runtime_python():
    for name in (str(runtime.PYTHON), 'python3.13', 'python3.12', 'python3.11', 'python3'):
        binary = shutil.which(name)
        if binary and subprocess.run([binary, '-c', 'import sys;sys.exit(sys.version_info<(3,11))'],
                                     check=False, stdout=subprocess.DEVNULL).returncode == 0:
            return binary
    raise ValueError('PYTHON_311_OR_NEWER_REQUIRED')


def ipv6_readiness():
    """Read-only readiness categories; never exports host addresses or changes routes."""
    result = {'status': 'OBSERVED', 'physical_global_address_count': 0,
              'physical_route_present': False, 'wireguard_address_count': 0,
              'forwarding_enabled': None, 'external_forwarding_acceptance': 'NOT_TESTED'}
    try:
        addresses = subprocess.run(['ip', '-j', '-6', 'address', 'show'],
                                   capture_output=True, text=True, check=True, timeout=5)
        route = subprocess.run(['ip', '-j', '-6', 'route', 'get', '2606:4700:4700::1111'],
                              capture_output=True, text=True, check=False, timeout=5)
        if len(addresses.stdout) > 65536 or len(route.stdout) > 65536 or route.returncode not in (0, 2):
            raise ValueError('INVALID_NETWORK_OBSERVATION')
        for interface in json.loads(addresses.stdout):
            name = interface.get('ifname')
            for item in interface.get('addr_info', []):
                if item.get('family') != 'inet6' or any(flag in item.get('flags', []) for flag in ('tentative', 'dadfailed')):
                    continue
                address = ipaddress.IPv6Address(item['local'])
                if name == 'wg0' and not address.is_link_local:
                    result['wireguard_address_count'] += 1
                elif name not in ('wg0', 'lo') and address.is_global:
                    result['physical_global_address_count'] += 1
        result['physical_route_present'] = route.returncode == 0 and any(
            item.get('dev') not in (None, 'lo', 'wg0') and not item.get('error') for item in json.loads(route.stdout))
        flag = Path('/proc/sys/net/ipv6/conf/all/forwarding').read_text().strip()
        if flag not in ('0', '1'): raise ValueError('INVALID_FORWARDING_OBSERVATION')
        result['forwarding_enabled'] = flag == '1'
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        result['status'] = 'OBSERVATION_UNAVAILABLE'
    return result


def official_usage_status():
    """Export only fixed public observation fields, never the complete root cache."""
    path = Path('/var/lib/oracle-proxy-control/oci-usage.json')
    try:
        if path.is_symlink() or path.stat().st_size > 32768:
            raise ValueError('INVALID_USAGE_CACHE')
        value = json.loads(path.read_text())
        if not isinstance(value, dict) or value.get('schema') != 1:
            raise ValueError('INVALID_USAGE_CACHE')
        fields = ('checked_at', 'period', 'status', 'monitoring_status', 'billing_status',
                  'vnic_count', 'vnic_outbound_bytes', 'metric_points', 'metric_from', 'metric_through',
                  'metric_query_from', 'metric_query_to', 'instance_created_at', 'billing_from', 'billing_through', 'billing_scope',
                  'billing_error_http_status', 'billing_error_category', 'billing_error_service_code', 'billing_error_exception_type','billing_hourly_error_category','billing_hourly_exception_type',
                  'billing_granularity','billing_hourly_status','billing_changed_at','next_check_at','free_tier_status','free_tier_limit_gb','free_tier_used_gb','free_tier_remaining_gb','free_tier_policy_checked')
        result = {name: value.get(name) for name in fields}
        if any(not (item is None or type(item) in (int,float) and math.isfinite(item) and 0<=item<=10**18 or isinstance(item, str) and len(item) <= 96)
               for item in result.values()):
            raise ValueError('INVALID_USAGE_SUMMARY')
        rows = value.get('billing_rows', [])
        if not isinstance(rows, list) or len(rows) > 32:
            raise ValueError('INVALID_BILLING_SUMMARY')
        result['billing_rows'] = []
        for row in rows:
            if not isinstance(row, dict): raise ValueError('INVALID_BILLING_SUMMARY')
            sku, unit, quantity = row.get('sku'), row.get('unit'), row.get('quantity')
            if (not isinstance(sku, str) or len(sku) > 160 or not isinstance(unit, str) or len(unit) > 40 or
                type(quantity) not in (int, float) or not math.isfinite(quantity) or not 0 <= quantity <= 10**18):
                raise ValueError('INVALID_BILLING_SUMMARY')
            entry={'sku':sku,'unit':unit,'quantity':quantity}
            if row.get('part_number'):
                if not re.fullmatch(r'B[0-9]{5,8}',row['part_number']):raise ValueError('INVALID_BILLING_SKU')
                entry['part_number']=row['part_number']
            result['billing_rows'].append(entry)
        result['remaining_bytes'] = None
        return result
    except (OSError, ValueError):
        return {'status': 'CACHE_UNAVAILABLE', 'remaining_bytes': None}


def preflight():
    try:
        value = host.preflight()
    except OSError:
        value = {'required_network_inspection_tools': 'missing'}
    value['os_release'] = Path('/etc/os-release').read_text() if Path('/etc/os-release').exists() else 'unknown'
    value['application_configured'] = False
    try:
        host.read_environment(); value['application_configured'] = True
    except (OSError, ValueError):
        pass
    native_spec=importlib.util.spec_from_file_location('native_udp_readiness',Path(__file__).with_name('native_udp_readiness.py'))
    native=importlib.util.module_from_spec(native_spec);native_spec.loader.exec_module(native)
    value['native_udp_readiness']=native.observe()
    transport_spec=importlib.util.spec_from_file_location('udp_transport_diagnostics',Path(__file__).with_name('udp_transport_diagnostics.py'))
    transport=importlib.util.module_from_spec(transport_spec);transport_spec.loader.exec_module(transport)
    value['udp_transport_diagnostics']=transport.observe()
    value['ipv6_readiness'] = ipv6_readiness()
    ipv6_spec = importlib.util.spec_from_file_location('ipv6_egress', Path(__file__).with_name('ipv6_egress.py'))
    ipv6 = importlib.util.module_from_spec(ipv6_spec); ipv6_spec.loader.exec_module(ipv6)
    value['ipv6_https_egress'] = ipv6.observe()
    value['official_usage'] = official_usage_status()
    probe_spec=importlib.util.spec_from_file_location('udp_resolver_probe',Path(__file__).with_name('udp_resolver_probe.py'))
    probe=importlib.util.module_from_spec(probe_spec);probe_spec.loader.exec_module(probe)
    value['public_udp_resolver_controls']=probe.observe()
    secondary_spec=importlib.util.spec_from_file_location('secondary_endpoint',Path(__file__).with_name('secondary_endpoint.py'))
    secondary=importlib.util.module_from_spec(secondary_spec);secondary_spec.loader.exec_module(secondary)
    value['secondary_endpoint']=secondary.observe()
    ingress_spec=importlib.util.spec_from_file_location('ingress_readiness',Path(__file__).with_name('ingress_readiness.py'))
    ingress=importlib.util.module_from_spec(ingress_spec);ingress_spec.loader.exec_module(ingress)
    value['public_ingress_readiness']=ingress.observe()
    diagnostic_request=json.loads(Path(__file__).with_name('request.json').read_text())
    if diagnostic_request.get('operation')=='preflight' and diagnostic_request.get('request_id')=='udp-return-host-audit-20261107':
        audit_spec=importlib.util.spec_from_file_location('udp_return_host_audit',Path(__file__).with_name('udp_return_host_audit.py'))
        audit=importlib.util.module_from_spec(audit_spec);audit_spec.loader.exec_module(audit)
        value['udp_return_host_audit']=audit.observe()
        try:
            measured=subprocess.run(['/opt/oracle-proxy-admin/current/.venv/bin/python','-I',str(Path(__file__).with_name('udp_return_oci_audit.py'))],capture_output=True,text=True,check=True,timeout=60)
            if len(measured.stdout)>1048576:raise ValueError('OCI_AUDIT_OUTPUT_LIMIT')
            value['udp_return_oci_audit']=json.loads(measured.stdout)
        except (OSError,ValueError,subprocess.SubprocessError):value['udp_return_oci_audit']={'status':'UNAVAILABLE_OR_DEADLINE','support_case_submitted':False}
    if diagnostic_request.get('operation')=='preflight' and diagnostic_request.get('request_id','').startswith('network-performance-'):
        try:
            measured=subprocess.run([sys.executable,'-I',str(Path(__file__).with_name('performance_probe.py'))],capture_output=True,text=True,check=True,timeout=120)
            if len(measured.stdout)>65536:raise ValueError('PERFORMANCE_RESULT_LIMIT')
            value['performance_controls']=json.loads(measured.stdout)
        except (OSError,ValueError,subprocess.SubprocessError):value['performance_controls']={'status':'UNAVAILABLE_OR_DEADLINE'}
    if diagnostic_request.get('operation') == 'preflight' and diagnostic_request.get('request_id') == 'tailscale-admission-readiness':
        result = {'status': 'UNAVAILABLE'}
        try:
            measured = subprocess.run([sys.executable, '-I', str(REPO / 'ops/tailscale/deploy/admission_status.py')],
                                      capture_output=True, text=True, check=True, timeout=8)
            if len(measured.stdout) <= 2048:
                result = json.loads(measured.stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        value['tailscale_admission'] = result
    if diagnostic_request.get('operation') == 'preflight' and diagnostic_request.get('request_id') in (
        'tailscale-performance-observe', 'tailscale-performance-during-load',
    ):
        during_load = diagnostic_request['request_id'] == 'tailscale-performance-during-load'
        arguments = [sys.executable, '-I', str(REPO / 'ops/tailscale/deploy/performance.py')]
        if during_load:
            arguments.append('--during-load')
            print('PROJECT_TAILSCALE_LOAD_OBSERVER=WAITING', flush=True)
        try:
            measured = subprocess.run(arguments, capture_output=True, text=True, check=True,
                                      timeout=275 if during_load else 60)
            if len(measured.stdout) > 16384:
                raise ValueError('TAILNET_PERFORMANCE_REPORT_LIMIT')
            value['tailscale_performance'] = json.loads(measured.stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            value['tailscale_performance'] = {'status': 'UNAVAILABLE_OR_DEADLINE'}
    origin_probe = {
        'tailscale-vm-origin-parallel': ('vm_origin.py', 'tailscale_vm_origin', ()),
        'tailscale-london-origin-baseline': ('london_baseline.py', 'tailscale_london_origin', ()),
        'tailscale-london-origin-shared-path': ('london_baseline.py', 'tailscale_london_shared_path', ('--shared-path',)),
    }.get(diagnostic_request.get('request_id'))
    if diagnostic_request.get('operation') == 'preflight' and origin_probe is not None:
        script, report_key, options = origin_probe
        result = {'status': 'UNAVAILABLE_OR_DEADLINE'}
        try:
            measured = subprocess.run([sys.executable, '-I', str(REPO / 'ops/tailscale/deploy' / script), *options],
                                      capture_output=True, text=True,
                                      check=True, timeout=115)
            if len(measured.stdout) <= 16384:
                result = json.loads(measured.stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        value[report_key] = result
    if diagnostic_request.get('operation') == 'preflight' and diagnostic_request.get('request_id') == 'tailscale-vnic-capacity-observe':
        result = {'status': 'UNAVAILABLE_OR_DEADLINE'}
        try:
            measured = subprocess.run(['/opt/oracle-proxy-admin/current/.venv/bin/python', '-I',
                                       str(REPO / 'ops/tailscale/deploy/vnic_capacity.py')],
                                      capture_output=True, text=True, check=True, timeout=70)
            if len(measured.stdout) <= 16384:
                result = json.loads(measured.stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        value['tailscale_vnic_capacity'] = result
    print(json.dumps(value, indent=2))


def install_runtime():
    runtime.seal_permissions()
    if not all(shutil.which(name) for name in ('ipset','wg','ip','iptables','ip6tables')):
        run(['apt-get','update'],env={**os.environ,'DEBIAN_FRONTEND':'noninteractive','NEEDRESTART_MODE':'l'})
        run(['apt-get','install','-y','--no-install-recommends','ipset','wireguard-tools','iproute2','iptables'],
            env={**os.environ,'DEBIAN_FRONTEND':'noninteractive','NEEDRESTART_MODE':'l'})
    try:
        python = runtime_python()
        if shutil.which('caddy') and subprocess.run([python, '-c', 'import venv,ensurepip'],
                                                  check=False, stdout=subprocess.DEVNULL,
                                                  stderr=subprocess.DEVNULL).returncode == 0:
            print('PROJECT_RUNTIME=ALREADY_READY'); return
    except ValueError:
        pass
    # These are fixed distro packages, not caller-provided package names or scripts.
    if not shutil.which('apt-get'):
        raise ValueError('RUNTIME_AUTOMATION_CURRENTLY_REQUIRES_APT_DISTRO')
    run(['apt-get', 'update'], env={**os.environ, 'DEBIAN_FRONTEND': 'noninteractive'})
    runtime.install()
    runtime_python()
    print('PROJECT_RUNTIME=READY')


def parse_configuration(body):
    if len(body)>4096: raise ValueError('CONFIGURATION_REJECTED')
    try: value=json.loads(body)
    except (ValueError,UnicodeError): raise ValueError('CONFIGURATION_REJECTED') from None
    if not isinstance(value,dict): raise ValueError('CONFIGURATION_REJECTED')
    fields=set(value)
    if fields=={'admin_username','admin_password'}:
        if (not isinstance(value['admin_username'],str) or not re.fullmatch(r'[\w.@+-]{1,64}',value['admin_username']) or
                not isinstance(value['admin_password'],str) or not 12<=len(value['admin_password'])<=128):
            raise ValueError('CONFIGURATION_REJECTED')
    elif fields=={'client_id','client_secret'}:
        if (not isinstance(value['client_id'],str) or not re.fullmatch(r'[A-Za-z0-9]{8,100}',value['client_id']) or
                not isinstance(value['client_secret'],str) or not re.fullmatch(r'[A-Za-z0-9_=-]{16,256}',value['client_secret'])):
            raise ValueError('CONFIGURATION_REJECTED')
    else: raise ValueError('CONFIGURATION_REJECTED')
    return value


def password_hash(password, existing=None):
    import base64,hashlib,hmac,secrets
    # Keep the same encoded hash when deploying the same password so Django's
    # session-auth hash remains stable. Never accept unbounded KDF parameters.
    if isinstance(existing,str) and len(existing)<=256:
        fields=existing.split('$')
        if (len(fields)==4 and fields[0]=='pbkdf2_sha256' and fields[1]=='1200000'
                and re.fullmatch(r'[A-Za-z0-9_-]{16,64}',fields[2])):
            digest=hashlib.pbkdf2_hmac('sha256',password.encode(),fields[2].encode(),1200000)
            if hmac.compare_digest(base64.b64encode(digest).decode(),fields[3]):
                return existing
    salt=secrets.token_urlsafe(18)
    digest=hashlib.pbkdf2_hmac('sha256',password.encode(),salt.encode(),1200000)
    return 'pbkdf2_sha256$1200000$'+salt+'$'+base64.b64encode(digest).decode()


def configure(body):
    value=parse_configuration(body)
    try:host.prepare_configuration()
    except ValueError:pass
    info=host.regular(host.CONFIG)
    if info.st_uid!=0 or info.st_mode & 0o077:raise ValueError('UNTRUSTED_HOST_CONFIGURATION')
    old=host.CONFIG.read_bytes(); text=old.decode()
    if 'admin_username' in value:
        previous=re.findall(r'^ADMIN_LOCAL_PASSWORD_HASH=(.*)$',text,flags=re.MULTILINE)
        updates={'ADMIN_AUTH_MODE':'local','ADMIN_LOCAL_USERNAME':value['admin_username'],
                 'ADMIN_LOCAL_PASSWORD_HASH':password_hash(value['admin_password'],previous[0] if len(previous)==1 else None)}
    else:updates={'ADMIN_GITHUB_CLIENT_ID':value['client_id'],'ADMIN_GITHUB_CLIENT_SECRET':value['client_secret']}
    for name,entry in updates.items():
        text,count=re.subn(r'^'+name+r'=.*$',lambda _:name+'='+entry,text,flags=re.MULTILINE)
        if count>1:raise ValueError('DUPLICATE_CONFIGURATION_FIELD')
        if count==0:text=text.rstrip('\n')+'\n'+name+'='+entry+'\n'
    atomic(host.CONFIG,text.encode(),0o600)
    try:host.read_environment()
    except Exception:
        atomic(host.CONFIG,old,0o600);raise
    print('PROJECT_ADMIN_CONFIGURATION=UPDATED; stored password hash only')


def atomic(path, body, mode):
    if path.is_symlink(): raise ValueError('SYMLINK_CONFIGURATION_REJECTED')
    descriptor, temporary = tempfile.mkstemp(prefix='.oracle-project-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream: stream.write(body)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)


def enable_web_firewall():
    helper = Path('/usr/local/libexec/oracle-project/web_firewall.py')
    unit = Path('/etc/systemd/system/oracle-proxy-admin-web-firewall.service')
    marker = 'Description=Oracle Proxy admin HTTP HTTPS firewall allowance'
    if unit.is_symlink() or (unit.exists() and marker not in unit.read_text()):
        raise ValueError('FOREIGN_FIREWALL_UNIT_REJECTED')
    # Capture the prior rules for diagnosis without replacing or flushing any chains.
    for name in ('iptables-save', 'ip6tables-save'):
        if shutil.which(name):
            backup = WEB_BACKUPS / ('before-web-' + name)
            if not backup.exists():
                atomic(backup, subprocess.check_output([name]), 0o600)
    atomic(helper, Path(__file__).with_name('web_firewall.py').read_bytes(), 0o644)
    atomic(unit, (f'[Unit]\n{marker}\nAfter=network-pre.target netfilter-persistent.service\n'
                 'Before=caddy.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
                 'ExecStart=/usr/bin/python3 -I /usr/local/libexec/oracle-project/web_firewall.py\n'
                 '[Install]\nWantedBy=multi-user.target\n').encode(), 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', 'oracle-proxy-admin-web-firewall.service'])
    run(['systemctl', 'restart', 'oracle-proxy-admin-web-firewall.service'])


def deploy(revision):
    catalog_spec=importlib.util.spec_from_file_location('endpoint_addresses',Path(__file__).with_name('endpoint_addresses.py'))
    catalog=importlib.util.module_from_spec(catalog_spec);catalog_spec.loader.exec_module(catalog)
    requested = catalog.module().validate(json.loads((REPO / 'ops/network/endpoints.json').read_text()))
    if requested['backup']['public_ipv4'] is None:
        import socket
        address = requested['primary']['public_ipv4']
        resolved = {row[4][0] for row in socket.getaddrinfo(requested['api_host'], 443, socket.AF_INET)}
        if resolved != {address}:
            raise ValueError('SINGLE_PUBLIC_ENDPOINT_DNS_NOT_READY')
        source = requested['primary']['private_ipv4']
        trace = subprocess.run(
            ['curl', '--fail', '--silent', '--noproxy', '*', '--connect-timeout', '4', '--max-time', '8',
             '--interface', source, 'https://1.1.1.1/cdn-cgi/trace'],
            capture_output=True, text=True, check=True, timeout=10)
        if [line[3:] for line in trace.stdout.splitlines() if line.startswith('ip=')] != [address]:
            raise ValueError('SINGLE_PUBLIC_ENDPOINT_BINDING_NOT_READY')
    print('ENDPOINT_CATALOG='+json.dumps(catalog.install(),sort_keys=True),flush=True)
    request=json.loads(Path(__file__).with_name('request.json').read_text())
    if request.get('request_id')=='rc21-console-deploy-20261027':
        spec=importlib.util.spec_from_file_location('previous_owned_browser_ci',Path(__file__).with_name('cleanup_rc20_webrtc_ci.py'))
        cleanup=importlib.util.module_from_spec(spec);spec.loader.exec_module(cleanup)
        cleanup.apply()
    if request.get('request_id') in ('rc29-compact-flclash-deploy-20261104','admin-capacity-health-20261104','admin-history-cleanup-20261105','flclash-doh-default-20261106'):
        # Web/UI/profile database only: the policy engine and transport units
        # are unchanged. Do not restart kernel lease renewal for an export page.
        current=host.ROOT/'current'
        if current.is_symlink() and current.resolve().name==revision:
            if not host.healthy():raise ValueError('APPLICATION_UNHEALTHY')
        else:run([runtime_python(),'-I',str(SERVER/'deploy/host.py'),'install','--revision',revision])
        verify_control();verify_ingress_egress()
        if request.get('request_id') in ('admin-capacity-health-20261104','admin-history-cleanup-20261105'):
            install_usage_probe()
            run(['systemctl','restart','oracle-proxy-admin-collect.timer'])
            run(['systemctl','start','oracle-proxy-admin-collect.service'])
            print('OFFICIAL_CURRENT_MONTH_RECONCILIATION='+json.dumps(official_usage_status(),sort_keys=True))
        print('PROJECT_WEB_PROFILE_DEPLOYMENT=VERIFIED; policy engine unchanged')
        return
    current = host.ROOT / 'current'
    if current.is_symlink() and current.resolve().name == revision:
        run(['systemctl', 'restart', host.UNIT_NAMES[0]])
        if not host.healthy(): raise ValueError('APPLICATION_UNHEALTHY')
        install_control()
        verify_control();verify_ingress_egress()
        install_usage_probe()
        print('PROJECT_DEPLOYMENT=ALREADY_CURRENT_HEALTHY'); return
    python = runtime_python()
    run([python, '-I', str(SERVER / 'deploy/host.py'), 'install', '--revision', revision])
    install_control()
    verify_control();verify_ingress_egress()
    install_usage_probe()


def verify_ingress_egress():
    spec=importlib.util.spec_from_file_location('verify_ingress_egress',Path(__file__).with_name('verify_ingress_egress.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    print('PROJECT_PAIRED_INGRESS_EGRESS='+json.dumps(module.verify(),sort_keys=True),flush=True)


def verify_control():
    import urllib.request
    import time
    for _ in range(15):
        request=urllib.request.Request('http://127.0.0.1:8787/api/health',headers={'Host':host.HOST,'X-Forwarded-Proto':'https'})
        try:
            with urllib.request.urlopen(request,timeout=4) as response:
                summary=json.load(response)['control']
            if summary['ready']:
                current=host.ROOT/'current'
                if (current/'console/management/commands/sync_account_cycles.py').is_file():
                    host.as_user(host.APP_USER,[current/'.venv/bin/python','manage.py','sync_account_cycles'],cwd=current,env=host.read_environment())
                print('PROJECT_POLICY_CONTROL_HEALTH='+json.dumps(summary,sort_keys=True));return
        except (OSError,ValueError,KeyError):pass
        time.sleep(1)
    raise ValueError('POLICY_CONTROL_OBSERVATION_NOT_READY')


def install_usage_probe():
    atomic(Path('/usr/local/libexec/oracle-project/oci-usage.py'),(SERVER/'control/oci_usage.py').read_bytes(),0o644)
    for name in ('oracle-proxy-oci-usage.service','oracle-proxy-oci-usage.timer'):
        path=Path('/etc/systemd/system')/name
        if path.is_symlink() or (path.exists() and 'Description=Oracle Proxy' not in path.read_text()): raise ValueError('FOREIGN_USAGE_PROBE_UNIT')
        atomic(path,(SERVER/'deploy'/name).read_bytes(),0o644)
    run(['systemctl','daemon-reload'])
    run(['systemctl','enable','--now','oracle-proxy-oci-usage.timer'])
    # Independent bounded process: failures cannot pause kernel lease renewal.
    result=subprocess.run(['systemctl','start','oracle-proxy-oci-usage.service'],check=False,timeout=90)
    cache=Path('/var/lib/oracle-proxy-control/oci-usage.json')
    if result.returncode==0 and cache.is_file():
        value=json.loads(cache.read_text())
        print('OCI_READ_ONLY_API_PROBE='+json.dumps({k:value.get(k) for k in ('status','monitoring_status','billing_status','vnic_count','vnic_outbound_bytes','metric_through',
                 'instance_created_at','metric_from','metric_points','billing_through',
                 'billing_error_http_status','billing_error_category','billing_error_service_code','billing_error_exception_type','billing_hourly_error_category','billing_hourly_exception_type',
                 'billing_granularity','billing_hourly_status','billing_changed_at','next_check_at','free_tier_status','free_tier_limit_gb','free_tier_used_gb','free_tier_remaining_gb')},sort_keys=True))
    else: print('OCI_READ_ONLY_API_PROBE=UNAVAILABLE; budget remains unknown')


def install_control():
    # This helper stays independent of the web current/previous symlink, preserving
    # kernel enforcement and the root-only ledger even during a web rollback.
    target = Path('/usr/local/libexec/oracle-project/control-agent.py')
    unit = Path('/etc/systemd/system/oracle-proxy-control.service')
    if unit.is_symlink() or (unit.exists() and 'Description=Oracle Proxy restricted policy' not in unit.read_text()):
        raise ValueError('FOREIGN_CONTROL_UNIT')
    for module in ('ip_set_hash_ip','ip_set_hash_net','xt_set','xt_CT'):
        run(['modprobe',module])
    lock = Path('/run/xtables.lock')
    if lock.is_symlink(): raise ValueError('UNTRUSTED_FIREWALL_LOCK')
    lock.touch(exist_ok=True)
    previous = target.read_bytes() if target.exists() else None
    previous_unit = unit.read_bytes() if unit.exists() else None
    modules = ('udp_capture.py','udp_diagnostics.py','billing.py','qos.py','ingress.py','endpoint_switch.py',
               'tailscale_control.py','tailscale_egress.py','tailscale_gateway.py','tailscale_registry.py')
    diagnostic_previous = {name:target.with_name(name).read_bytes() if target.with_name(name).exists() else None for name in modules}
    atomic(target.with_name('ipv6_addresses.py'), (SERVER/'control/ipv6_addresses.py').read_bytes(), 0o644)
    for name in modules:
        atomic(target.with_name(name),(SERVER/'control'/name).read_bytes(),0o644)
    atomic(target,(SERVER/'control/agent.py').read_bytes(),0o644)
    ingress_unit=Path('/etc/systemd/system/proxy-ingress-routing.service')
    if ingress_unit.exists() and 'Description=Proxy fixed backup ingress routing' not in ingress_unit.read_text():raise ValueError('INGRESS_FOREIGN_ROUTING_UNIT')
    atomic(ingress_unit,b'[Unit]\nDescription=Proxy fixed backup ingress routing\nAfter=oracle-proxy-control.service wg-quick@wg0.service oracle-proxy-ipv6-tunnel.service proxy-endpoint-addresses.service\nWants=proxy-endpoint-addresses.service\nPartOf=oracle-proxy-control.service\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 -I /usr/local/libexec/oracle-project/ingress.py\nRemainAfterExit=yes\nUMask=0077\n\n[Install]\nWantedBy=multi-user.target\n',0o644)

    atomic(unit,(SERVER/'deploy/oracle-proxy-control.service').read_bytes(),0o644)
    dropin = Path('/etc/systemd/system/wg-quick@wg0.service.d')
    if dropin.is_symlink(): raise ValueError('UNTRUSTED_WIREGUARD_UNIT_DIRECTORY')
    dropin.mkdir(mode=0o755,exist_ok=True)
    atomic(dropin/'oracle-proxy-control.conf',b'[Unit]\nWants=oracle-proxy-control.service\nAfter=oracle-proxy-control.service\n[Service]\nExecStartPre=/usr/bin/systemctl is-active --quiet oracle-proxy-control.service\n',0o644)
    run(['systemctl','daemon-reload'])
    run(['systemctl','enable','oracle-proxy-control.service'])
    try:
        run(['systemctl','restart','oracle-proxy-control.service'])
        import time
        for _ in range(20):
            if subprocess.run(['systemctl','is-active','--quiet','oracle-proxy-control.service'],check=False).returncode==0 and Path('/run/oracle-proxy-control/control.sock').exists():
                run(['systemctl','enable','--now','proxy-ingress-routing.service'])
                print('PROJECT_POLICY_CONTROL=ACTIVE; no existing Peer enrolled or quota enabled automatically')
                return
            time.sleep(1)
        raise ValueError('CONTROL_STARTUP_FAILED')
    except Exception:
        # Once the independent interface owns peers, an older controller cannot
        # safely enforce their leases or revoke them. Keep the aware controller
        # (which fails closed) rather than silently restoring shared-only code.
        if Path('/var/lib/oracle-proxy-control/backup-ingress.json').exists() and (previous is None or b'def ingress_peers(' not in previous):
            raise ValueError('INGRESS_CONTROL_ROLLBACK_REQUIRES_AWARE_VERSION') from None
        if previous is not None:
            atomic(target,previous,0o644)
            for name,body in diagnostic_previous.items():
                if body is None:target.with_name(name).unlink(missing_ok=True)
                else:atomic(target.with_name(name),body,0o644)
            if previous_unit is not None:atomic(unit,previous_unit,0o644)
            subprocess.run(['systemctl','daemon-reload'],check=False)
            subprocess.run(['systemctl','restart','oracle-proxy-control.service'],check=False)
        raise


def install_downloads():
    spec=importlib.util.spec_from_file_location('project_downloads',Path(__file__).with_name('downloads.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    module.install()
    preview_spec=importlib.util.spec_from_file_location('project_design_previews',Path(__file__).with_name('design_previews.py'))
    previews=importlib.util.module_from_spec(preview_spec);preview_spec.loader.exec_module(previews)
    previews.install()


def _retire_rc27_ci_device():
    spec=importlib.util.spec_from_file_location('owned_rc27_completed_ci',Path(__file__).with_name('cleanup_rc27_completed_ci.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    module.apply()


def _retire_rc30_ci_device():
    spec=importlib.util.spec_from_file_location('rc30_exact_completed_ci',Path(__file__).with_name('cleanup_rc30_completed_ci.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    module.apply()


def _retire_rc29_ci_device():
    spec=importlib.util.spec_from_file_location('rc29_exact_completed_ci',Path(__file__).with_name('cleanup_rc29_completed_ci.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    module.apply()


def _retire_rc28_ci_device():
    spec=importlib.util.spec_from_file_location('owned_rc28_completed_ci',Path(__file__).with_name('cleanup_rc28_completed_ci.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    module.apply()


def _retire_rc31_ci_device():
    spec=importlib.util.spec_from_file_location('owned_rc31_completed_ci',Path(__file__).with_name('cleanup_rc31_completed_ci.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    module.apply()


def _retire_rc32_ci_device():
    spec=importlib.util.spec_from_file_location('owned_rc32_completed_ci',Path(__file__).with_name('cleanup_rc32_completed_ci.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    module.apply()


def tailnet_deployment():
    spec = importlib.util.spec_from_file_location('oracle_tailnet_host', REPO / 'ops/tailscale/deploy/host.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def enable_https():
    request=json.loads(Path(__file__).with_name('request.json').read_text())
    if request.get('operation') == 'enable-https' and request.get('request_id') in (
        'tailscale-latency-apply', 'tailscale-latency-rollback',
    ):
        latency_spec = importlib.util.spec_from_file_location(
            'oracle_tailnet_latency', REPO / 'ops/tailscale/deploy/latency.py')
        latency = importlib.util.module_from_spec(latency_spec)
        latency_spec.loader.exec_module(latency)
        try:
            latency.change(tailnet_deployment(), request['request_id'] == 'tailscale-latency-apply')
        except ValueError as error:
            code = str(error)
            if re.fullmatch(r'TAILNET_LATENCY_[A-Z_]+', code):
                print('PROJECT_TAILSCALE_LATENCY_ERROR=' + code, flush=True)
            raise
        return
    if request.get('operation') == 'enable-https' and request.get('request_id') in (
        'tailscale-gro-apply', 'tailscale-gro-rollback',
    ):
        gro_spec = importlib.util.spec_from_file_location('oracle_tailnet_gro', REPO / 'ops/tailscale/deploy/gro.py')
        gro = importlib.util.module_from_spec(gro_spec)
        gro_spec.loader.exec_module(gro)
        try:
            (gro.install if request['request_id'] == 'tailscale-gro-apply' else gro.uninstall)()
        except ValueError as error:
            code = str(error)
            if re.fullmatch(r'TAILNET_GRO_[A-Z_]+', code):
                print('PROJECT_TAILSCALE_GRO_ERROR=' + code, flush=True)
            raise
        return
    if request.get('operation') == 'enable-https' and request.get('request_id') in (
        'tailscale-stage-apply', 'tailscale-stage-rollback',
    ):
        tailnet = tailnet_deployment()
        operation = tailnet.apply if request['request_id'] == 'tailscale-stage-apply' else tailnet.rollback
        try:
            operation(CADDY_MAIN, CADDY_DIRECTORY / 'admin.caddy')
        except ValueError as error:
            code = str(error)
            if re.fullmatch(r'TAILNET_[A-Z0-9_]{1,80}', code):
                print('PROJECT_TAILSCALE_STAGE_ERROR=' + code, flush=True)
            raise
        except subprocess.SubprocessError as error:
            details = getattr(error, 'cmd', ())
            command_name = Path(details[0]).name if details else ''
            if command_name in ('systemctl', 'caddy', 'curl', 'nft', 'tailscale', 'headscale', 'useradd'):
                print('PROJECT_TAILSCALE_STAGE_COMMAND_FAILED=' + command_name, flush=True)
            raise
        return
    if request.get('request_id')=='retire-only-rc32-completed-ci-20261107':
        _retire_rc32_ci_device()
        return # One exact completed hosted CI peer; no mirror or deployment.
    if request.get('request_id')=='deliver-windows-rc31-and-retire-ci-20261106':
        install_downloads()
        _retire_rc31_ci_device()
        return # Static files and one exact completed hosted CI peer only.
    if request.get('request_id')=='deliver-windows-rc30-and-retire-ci-20261104':
        install_downloads()
        _retire_rc30_ci_device()
        return
    if request.get('request_id')=='rc29-completed-owned-ci-slot-release-20261104':
        _retire_rc29_ci_device()
        return
    if request.get('request_id')=='deliver-windows-rc28-and-retire-ci-20261104':
        install_downloads()
        _retire_rc28_ci_device()
        return # Static files plus one completed CI peer; no Caddy, routing or firewall changes.
    if request.get('request_id')=='deliver-windows-rc27-and-retire-ci-20261104':
        install_downloads()
        _retire_rc27_ci_device()
        return # Static release delivery plus one exact completed CI device; no Caddy, routing or firewall changes.
    if request.get('request_id')=='rc26-completed-owned-ci-slot-release-20261104':
        cleanup_spec=importlib.util.spec_from_file_location('owned_rc26_completed_ci',Path(__file__).with_name('cleanup_rc26_completed_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id')=='publish-udp-path-controls-20261104':
        diagnostic_spec=importlib.util.spec_from_file_location('publish_udp_control',Path(__file__).with_name('publish_udp_control.py'))
        diagnostic=importlib.util.module_from_spec(diagnostic_spec);diagnostic_spec.loader.exec_module(diagnostic)
        diagnostic.install();diagnostic.verify_public();return # Static asset only; no Caddy, routes, firewall or service changes.
    if request.get('request_id')=='old-hosted-ci-three-slots-20261103':
        cleanup_spec=importlib.util.spec_from_file_location('old_hosted_ci_cleanup',Path(__file__).with_name('cleanup_old_hosted_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id')=='rc23-uu-path-owned-ci-slot-release-20261028':
        cleanup_spec=importlib.util.spec_from_file_location('rc23_path_owned_ci_cleanup',Path(__file__).with_name('cleanup_rc23_path_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id')=='rc23-uu-ui-owned-ci-slot-release-20261028':
        cleanup_spec=importlib.util.spec_from_file_location('rc23_owned_ci_cleanup',Path(__file__).with_name('cleanup_rc23_owned_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id')=='rc22-transient-owned-ci-slot-release-20261027':
        cleanup_spec=importlib.util.spec_from_file_location('rc22_transient_owned_ci_cleanup',Path(__file__).with_name('cleanup_rc22_transient_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id')=='rc22-dormant-owned-ci-slot-release-20261027':
        cleanup_spec=importlib.util.spec_from_file_location('rc22_dormant_owned_ci_cleanup',Path(__file__).with_name('cleanup_rc22_dormant_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id')=='rc22-preflight-owned-ci-slot-release-20261027':
        cleanup_spec=importlib.util.spec_from_file_location('rc22_preflight_owned_ci_cleanup',Path(__file__).with_name('cleanup_rc22_preflight_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id')=='rc21-owned-ci-slot-release-20261027':
        cleanup_spec=importlib.util.spec_from_file_location('rc21_owned_ci_cleanup',Path(__file__).with_name('cleanup_rc21_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id')=='webrtc-rc20-owned-slot-release-v7-20261026':
        cleanup_spec=importlib.util.spec_from_file_location('rc20_browser_ci_cleanup',Path(__file__).with_name('cleanup_rc20_webrtc_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id')=='webrtc-rc20-owned-slot-release-20261026':
        cleanup_spec=importlib.util.spec_from_file_location('rc20_owned_ci_cleanup',Path(__file__).with_name('cleanup_rc20_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id')=='ipv6-owned-ci-slot-release-20261026':
        cleanup_spec=importlib.util.spec_from_file_location('ipv6_owned_ci_cleanup',Path(__file__).with_name('cleanup_rc19_webrtc_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id') in ('ipv6-tunnel-base-apply-20261026','ipv6-tunnel-base-rollback-20261026'):
        ipv6_spec=importlib.util.spec_from_file_location('ipv6_tunnel',Path(__file__).with_name('ipv6_tunnel.py'))
        ipv6=importlib.util.module_from_spec(ipv6_spec);ipv6_spec.loader.exec_module(ipv6)
        if request['request_id']=='ipv6-tunnel-base-apply-20261026':
            install_control();ipv6.install()
        else:run(['systemctl','disable','--now','oracle-proxy-ipv6-tunnel.service'])
        return
    if request.get('request_id')=='webrtc-owned-ci-slot-release-v7-20261026':
        cleanup_spec=importlib.util.spec_from_file_location('rc19_ci_cleanup',Path(__file__).with_name('cleanup_rc19_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id')=='webrtc-owned-ci-slot-release-v7-20261026':
        cleanup_spec=importlib.util.spec_from_file_location('secondary_ci_cleanup',Path(__file__).with_name('cleanup_secondary_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup)
        cleanup.apply();return
    if request.get('request_id') in ('secondary-vpn-promote-20261026','secondary-vpn-rollback-20261026'):
        secondary_spec=importlib.util.spec_from_file_location('secondary_vpn',Path(__file__).with_name('secondary_vpn.py'))
        secondary=importlib.util.module_from_spec(secondary_spec);secondary_spec.loader.exec_module(secondary)
        if request['request_id']=='secondary-vpn-promote-20261026':secondary.install()
        else:secondary.rollback()
        return
    if request.get('request_id') in ('secondary-endpoint-apply-20261026','secondary-endpoint-rollback-20261026'):
        secondary_spec=importlib.util.spec_from_file_location('secondary_endpoint',Path(__file__).with_name('secondary_endpoint.py'))
        secondary=importlib.util.module_from_spec(secondary_spec);secondary_spec.loader.exec_module(secondary)
        if request['request_id']=='secondary-endpoint-apply-20261026':secondary.install()
        else:secondary.rollback()
        return # No Caddy reload, downloads, DHCP, route, or firewall refresh.
    install_downloads()
    main = CADDY_MAIN
    directory = CADDY_DIRECTORY
    snippet = directory / 'admin.caddy'
    if main.is_symlink() or directory.is_symlink() or snippet.is_symlink():
        raise ValueError('SYMLINK_WEB_CONFIGURATION_REJECTED')
    existed = main.exists()
    info = main.stat() if existed else None
    original = main.read_bytes() if existed else b''
    main_mode = (info.st_mode & 0o777) if info else 0o644
    previous_snippet = snippet.read_bytes() if snippet.exists() else None
    marker = b'import /etc/caddy/oracle-proxy-admin/*.caddy'
    if host.HOST.encode() in original:
        raise ValueError('HOST_ALREADY_DEFINED_IN_EXISTING_WEB_CONFIGURATION')
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    directory.chmod(0o755)
    backup_dir = WEB_BACKUPS
    if backup_dir.is_symlink(): raise ValueError('SYMLINK_BACKUP_DIRECTORY_REJECTED')
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    backup_dir.chmod(0o700)
    # Preserve the exact prior files, including a missing snippet, for host recovery.
    backup = backup_dir / ('caddy-' + str(os.stat(main).st_mtime_ns if main.exists() else 0))
    if not backup.exists(): atomic(backup, original, 0o600)
    if previous_snippet is not None:
        atomic(backup_dir / 'previous-admin.caddy', previous_snippet, 0o600)
    updated = original if marker in original.splitlines() else original + b'\n' + marker + b'\n'
    caddy_body = (SERVER / 'deploy/Caddyfile').read_bytes()
    tailnet = tailnet_deployment()
    if tailnet.enabled():
        caddy_body = tailnet.render_caddy(caddy_body, True)
    atomic(snippet, caddy_body, 0o644)
    candidate = main.parent / '.oracle-project-candidate'
    atomic(candidate, updated, 0o644)
    try:
        run(['caddy', 'validate', '--config', str(candidate), '--adapter', 'caddyfile'])
        enable_web_firewall()
        atomic(main, updated, main_mode)
        if info is not None: os.chown(main, info.st_uid, info.st_gid)
        run(['systemctl', 'reload', 'caddy'])
    except Exception:
        if existed:
            atomic(main, original, main_mode)
            os.chown(main, info.st_uid, info.st_gid)
        else: main.unlink(missing_ok=True)
        if previous_snippet is None: snippet.unlink(missing_ok=True)
        else: atomic(snippet, previous_snippet, 0o644)
        subprocess.run(['systemctl', 'reload', 'caddy'], check=False, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        raise
    finally:
        candidate.unlink(missing_ok=True)
    print('PROJECT_HTTPS_CONFIGURATION=ENABLED; existing Caddy hosts preserved')
    # Queue changes require a distinct, explicit GitOps request. Ordinary HTTPS
    # refresh, deploy and preflight never alter queue discipline.
    request=json.loads(Path(__file__).with_name('request.json').read_text())
    action=request.get('request_id','')
    if action=='webrtc-owned-ci-slot-observe-20261024':
        cleanup_spec=importlib.util.spec_from_file_location('observe_webrtc_ci',Path(__file__).with_name('cleanup_webrtc_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup);cleanup.observe_only()
    if action in ('webrtc-owned-ci-slot-release-20261024','webrtc-owned-ci-slot-release-v2-20261024'):
        cleanup_spec=importlib.util.spec_from_file_location('cleanup_webrtc_ci',Path(__file__).with_name('cleanup_webrtc_ci.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup);cleanup.apply()
    if action=='webrtc-owned-ci-slot-release-v7-20261025':
        cleanup_spec=importlib.util.spec_from_file_location('cleanup_webrtc_ci_oct25',Path(__file__).with_name('cleanup_webrtc_ci_20261025.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup);cleanup.apply()
    if action=='webrtc-owned-ci-slot-release-v7-20261025':
        cleanup_spec=importlib.util.spec_from_file_location('cleanup_webrtc_ci_0941',Path(__file__).with_name('cleanup_webrtc_ci_0941.py'))
        cleanup=importlib.util.module_from_spec(cleanup_spec);cleanup_spec.loader.exec_module(cleanup);cleanup.apply()
    if action in ('publish-native-port-diagnostic-20261025','publish-native-port-diagnostic-v2-20261025','publish-native-port-diagnostic-v3-20261025'):
        diagnostic_spec=importlib.util.spec_from_file_location('publish_port_diagnostic',Path(__file__).with_name('publish_port_diagnostic.py'))
        diagnostic=importlib.util.module_from_spec(diagnostic_spec);diagnostic_spec.loader.exec_module(diagnostic);diagnostic.install();diagnostic.verify_public()
    if action=='publish-udp-return-control-20261025':
        diagnostic_spec=importlib.util.spec_from_file_location('publish_udp_control',Path(__file__).with_name('publish_udp_control.py'))
        diagnostic=importlib.util.module_from_spec(diagnostic_spec);diagnostic_spec.loader.exec_module(diagnostic);diagnostic.install();diagnostic.verify_public()
    if action.startswith(('network-queue-apply-','network-queue-rollback-')):
        module_spec=importlib.util.spec_from_file_location('network_queue',Path(__file__).with_name('network_queue.py'))
        module=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(module)
        if action.startswith('network-queue-apply-'):module.install()
        else:module.uninstall()



def status():
    transport_spec=importlib.util.spec_from_file_location('udp_transport_diagnostics',Path(__file__).with_name('udp_transport_diagnostics.py'))
    transport=importlib.util.module_from_spec(transport_spec);transport_spec.loader.exec_module(transport)
    print('UDP_TRANSPORT_BEFORE='+json.dumps(transport.observe(),sort_keys=True),flush=True)
    packet_spec=importlib.util.spec_from_file_location("native_udp_packets",Path(__file__).with_name("native_udp_packets.py"))
    packets=importlib.util.module_from_spec(packet_spec);packet_spec.loader.exec_module(packets)
    # Extended pairing is explicit and bounded; ordinary status remains five minutes.
    request_id=json.loads(Path(__file__).with_name('request.json').read_text()).get('request_id','')
    seconds=900 if request_id.startswith('udp8443-paired-extended-') else 300
    print("NATIVE_UDP_PASSIVE_SUMMARY="+json.dumps(packets.observe(seconds=seconds),sort_keys=True),flush=True)
    print("UDP_TRANSPORT_AFTER="+json.dumps(transport.observe(),sort_keys=True),flush=True)
    for unit in (*host.UNIT_NAMES, 'caddy.service', 'wg-quick@wg0.service'):
        result = subprocess.run(['systemctl', 'show', unit, '--property=ActiveState,SubState,User'],
                                capture_output=True, text=True, check=False)
        print(unit + '\n' + result.stdout.strip())
    print('LOCAL_APPLICATION_HEALTHY=' + str(host.healthy()))
    try:
        print('ADMIN_DNS=' + json.dumps(sorted({x[4][0] for x in socket.getaddrinfo(host.HOST, 443)})))
    except OSError: print('ADMIN_DNS=UNRESOLVED')
    # Read-only networking diagnostics; no private keys, config bodies or Peer inventories.
    for command in (['ss', '-lnt', '( sport = :80 or sport = :443 or sport = :8787 )'],
                    ['iptables', '-S', 'INPUT'], ['ip6tables', '-S', 'INPUT'],
                    ['ufw', 'status'],
                    ['journalctl', '--no-pager', '-n', '25', '-u', 'caddy.service']):
        if shutil.which(command[0]):
            result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=15)
            print('DIAGNOSTIC=' + command[0] + '\n' + result.stdout[:20000])


def logs():
    result = subprocess.run(['journalctl', '--no-pager', '-n', '80', '-u', host.UNIT_NAMES[0],
                             '-u', host.UNIT_NAMES[1]], capture_output=True, text=True, check=False)
    text = result.stdout
    try:
        for key, value in host.read_environment().items():
            if any(part in key for part in ('SECRET','KEY','PASSWORD')):
                text = text.replace(value, '[REDACTED]')
    except (OSError, ValueError):
        # No raw diagnostic log is exported when redaction keys are unavailable.
        print('PROJECT_LOGS=UNAVAILABLE_UNTIL_CONFIGURATION_READY'); return
    print(text)


def main(arguments):
    if os.geteuid() != 0 or len(arguments) != 2 or not re.fullmatch(r'[a-f0-9]{40}', arguments[1]):
        raise ValueError('ROOT_PROJECT_OPERATION_REQUIRED')
    operation, revision = arguments
    request = (json.loads(Path(__file__).with_name('request.json').read_text())
               if operation in ('install-runtime', 'rollback', 'deploy', 'preflight') else {})
    relay_release = request == {'operation': 'deploy', 'request_id': 'flclash-hysteria2-rollout'}
    if relay_release and operation in ('install-runtime', 'rollback'):
        action = 'apply' if operation == 'install-runtime' else 'rollback'
        run([sys.executable, '-I', '-B', str(Path(__file__).with_name('flclash_relay.py')), action, revision])
        return
    if operation in ('deploy', 'preflight'):
        spec = importlib.util.spec_from_file_location('enrollment_console', Path(__file__).with_name('enrollment_console.py'))
        console = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(console)
        if console.dispatch(host, operation, request, revision):
            return
        if request.get('request_id') == 'native-port-monitor-subscription-fix' or relay_release:
            # The existing web-only helper is loaded from the same sealed source.
            sys.modules['enrollment_console'] = console
            spec = importlib.util.spec_from_file_location('port_console', Path(__file__).with_name('port_console.py'))
            monitor = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(monitor)
            if monitor.dispatch(host, operation, request, revision):
                if relay_release and operation == 'preflight':
                    run([sys.executable, '-I', '-B', str(Path(__file__).with_name('flclash_relay.py')), 'inspect', revision])
                return
    if operation == 'preflight':
        request=json.loads(Path(__file__).with_name('request.json').read_text())
        if request == {'operation': 'preflight', 'request_id': 'flclash-offpool-speed-acceptance'}:
            run([sys.executable, '-I', str(Path(__file__).with_name('flclash_offpool_lab.py'))])
            return
        if request == {'operation': 'preflight', 'request_id': 'flclash-direct-hysteria-acceptance'}:
            run([sys.executable, '-I', str(Path(__file__).with_name('flclash_public_probe.py'))])
            return
        if request.get('request_id') == 'flclash-private-relay-lab' and request.get('operation') == 'preflight':
            run([sys.executable, '-I', str(Path(__file__).with_name('flclash_private_relay_lab.py'))])
            return
        if request.get('request_id')=='retire-rc38-observed-ci-two-20261109':
            spec=importlib.util.spec_from_file_location('cleanup_rc38_observed_ci',Path(__file__).with_name('cleanup_rc38_observed_ci.py'))
            cleanup=importlib.util.module_from_spec(spec);spec.loader.exec_module(cleanup)
            cleanup.apply()
            return # Two exact completed diagnostic identities only; no deployment or network changes.
        if request.get('request_id')=='retire-only-rc38-failed-ci-20261109':
            spec=importlib.util.spec_from_file_location('cleanup_rc38_failed_main',Path(__file__).with_name('cleanup_rc38_failed_main.py'))
            cleanup=importlib.util.module_from_spec(spec);spec.loader.exec_module(cleanup)
            cleanup.apply()
            return # Exact completed hosted CI peer only; no deployment or network changes.
        if request.get('request_id')=='retire-migrated-legacy-endpoints-20261109':
            spec=importlib.util.spec_from_file_location('retire_migrated_endpoints',Path(__file__).with_name('retire_migrated_endpoints.py'))
            retirement=importlib.util.module_from_spec(spec);spec.loader.exec_module(retirement)
            print('LEGACY_ENDPOINT_RETIREMENT='+json.dumps(retirement.apply(),sort_keys=True),flush=True)
            return # Exact old aliases/helper and one completed CI identity; no deployment or OCI deletion.
        if request.get('request_id') in ('cloud-udp-current-ports-20261121','cloud-udp-current-ports-20261124','udp-flow-incident-20261124'):
            body=sys.stdin.buffer.read(4097)
            if len(body)>4096:raise ValueError('DIAGNOSTIC_INPUT_TOO_LARGE')
            diagnostic_spec=importlib.util.spec_from_file_location('cloud_udp_identity',Path(__file__).with_name('cloud_udp_identity.py'))
            diagnostic=importlib.util.module_from_spec(diagnostic_spec);diagnostic_spec.loader.exec_module(diagnostic)
            if not body.strip():
                print('CLOUD_UDP_OVERVIEW='+json.dumps(diagnostic.overview(),sort_keys=True),flush=True)
                if request.get('request_id')=='udp-flow-incident-20261124':
                    helper=Path(__file__).with_name('udp_flow_readback.py')
                    result=subprocess.run(['/opt/oracle-proxy-admin/current/.venv/bin/python','-I',str(helper),'--incident-20261124'],capture_output=True,text=True,check=True,timeout=65)
                    if len(result.stdout)>16384:raise ValueError('OCI_FLOW_READBACK_OUTPUT_LIMIT')
                    print('OCI_UDP_INCIDENT_READBACK='+json.dumps(json.loads(result.stdout),sort_keys=True),flush=True)
                return
            try:result=diagnostic.execute(json.loads(body),paired=True)
            except Exception as error:
                code=str(error)
                print('CLOUD_UDP_ERROR='+(code if re.fullmatch(r'[A-Z][A-Z0-9_]{1,80}',code) else type(error).__name__),flush=True)
                raise
            print('CLOUD_UDP_IDENTITY='+json.dumps(result,sort_keys=True),flush=True)
            return
        if request.get('request_id') == 'sole-ip-origin-speed-preflight-20261124':
            helper = Path(__file__).with_name('origin_speed_preflight.py')
            result = subprocess.run(
                ['/opt/oracle-proxy-admin/current/.venv/bin/python', '-I', str(helper)],
                capture_output=True, text=True, check=True, timeout=40)
            if len(result.stdout) > 4096:
                raise ValueError('ORIGIN_SPEED_PREFLIGHT_OUTPUT_LIMIT')
            print('ORIGIN_SPEED_PREFLIGHT=' + json.dumps(json.loads(result.stdout), sort_keys=True), flush=True)
            return
        if request.get('request_id') == 'single-public-ip-preflight-20261124':
            helper = Path(__file__).with_name('single_public_ip_inventory.py')
            result = subprocess.run(
                ['/opt/oracle-proxy-admin/current/.venv/bin/python', '-I', str(helper)],
                capture_output=True, text=True, check=True, timeout=65)
            if len(result.stdout) > 4096:
                raise ValueError('PUBLIC_IP_INVENTORY_OUTPUT_LIMIT')
            print('SINGLE_PUBLIC_IP_PREFLIGHT=' + json.dumps(json.loads(result.stdout), sort_keys=True), flush=True)
            return
        if request.get('request_id') == 'udp-readback-0443-20261124':
            current = host.ROOT / 'current'
            command = """from datetime import datetime, timezone
from hashlib import sha256
import json
from console.models import UdpDiagnostic

start = datetime(2026, 11, 24, 4, 43, 20, tzinfo=timezone.utc)
end = datetime(2026, 11, 24, 4, 44, 5, tzinfo=timezone.utc)
rows = UdpDiagnostic.objects.filter(started_at__range=(start, end)).values('id', 'phase', 'started_at', 'report')[:8]
result = {'found': False}
for row in rows:
    if sha256(str(row['id']).encode()).hexdigest() != '572d5fa7bef0b0d3a9009844dc79e42cf85f2b83679612913b717d1187c53cad':
        continue
    report = row['report']
    result = {'found': True, 'phase': row['phase'], 'started_utc': row['started_at'].isoformat(),
              'capture_closed': report.get('server_capture_closed'), 'server_finish': report.get('server_finish'),
              'trials': []}
    for item in report.get('trials', [])[:6]:
        address, port = item.get('address'), item.get('port')
        if address not in {'152.67.154.225', '141.147.78.44'} or port not in {443, 8443, 51820}:
            continue
        server = item.get('server') or {}
        capture = server.get('capture') or {}
        client = (item.get('client') or {}).get('counters') or {}
        result['trials'].append({
            'address': address, 'port': port, 'started_at': server.get('server_started_at'),
            'client': {key: client.get(key) for key in ('tx_initiations', 'rx_responses', 'rx_invalid', 'read_errors')},
            'capture': {key: capture.get(key) for key in ('capture_status', 'ring_evictions', 'socket_drops',
                                                          'complete_observation', 'rx_initiations', 'tx_responses', 'tx_cookies')},
            'correlated': server.get('index_correlation_available'),
            'handshake': server.get('kernel_handshake_advanced'),
        })
    break
print('UDP_INCIDENT_SAVED_REPORT=' + json.dumps(result, sort_keys=True), flush=True)
"""
            host.as_user(host.APP_USER, [current / '.venv/bin/python', 'manage.py', 'shell', '-c', command],
                         cwd=current, env=host.read_environment())
            return
        if request.get('request_id')=='udp-flow-filter-configuration-20261121':
            helper=Path(__file__).with_name('udp_flow_filter_configuration.py')
            result=subprocess.run(['/opt/oracle-proxy-admin/current/.venv/bin/python','-I',str(helper)],capture_output=True,text=True,check=True,timeout=65)
            if len(result.stdout)>16384:raise ValueError('OCI_FLOW_CONFIGURATION_OUTPUT_LIMIT')
            print('OCI_UDP_FLOW_CONFIGURATION='+json.dumps(json.loads(result.stdout),sort_keys=True),flush=True)
            return
        if request.get('request_id')=='udp-flow-log-coverage-20261121':
            helper=Path(__file__).with_name('udp_flow_readback.py')
            result=subprocess.run(['/opt/oracle-proxy-admin/current/.venv/bin/python','-I',str(helper),'--coverage'],capture_output=True,text=True,check=True,timeout=65)
            if len(result.stdout)>16384:raise ValueError('OCI_FLOW_READBACK_OUTPUT_LIMIT')
            print('OCI_UDP_FLOW_COVERAGE='+json.dumps(json.loads(result.stdout),sort_keys=True),flush=True)
            return
        if request.get('request_id') == 'udp-flow-readback-1833-20261121':
            helper = Path(__file__).with_name('udp_flow_readback.py')
            result = subprocess.run(
                ['/opt/oracle-proxy-admin/current/.venv/bin/python', '-I', str(helper), '--incident-1833'],
                capture_output=True, text=True, check=True, timeout=65)
            if len(result.stdout) > 16384:
                raise ValueError('OCI_FLOW_READBACK_OUTPUT_LIMIT')
            print('OCI_UDP_FLOW_READBACK=' + json.dumps(json.loads(result.stdout), sort_keys=True), flush=True)
            current = host.ROOT / 'current'
            command = """import json
from datetime import datetime, timezone
from console.models import UdpDiagnostic
row = UdpDiagnostic.objects.filter(pk='32b40016-054e-4de5-9956-6945f4a3a130').values('phase', 'started_at', 'report').first()
result = {}
if row:
    report = row['report']
    result = {'phase': row['phase'], 'server_capture_closed': report.get('server_capture_closed'),
              'started_at': row['started_at'].isoformat(), 'trials': []}
    for item in report.get('trials', [])[:6]:
        if item.get('port') != 443:
            continue
        server = item.get('server') or {}
        capture = server.get('capture') or {}
        stamp = server.get('server_started_at')
        result['trials'].append({
            'address': item.get('address'),
            'server_started_at': datetime.fromtimestamp(stamp, timezone.utc).isoformat() if type(stamp) is int else None,
            'capture': {key: capture.get(key) for key in
                        ('complete_observation', 'rx_initiations', 'tx_responses', 'socket_drops', 'ring_evictions')},
            'kernel_handshake_advanced': server.get('kernel_handshake_advanced')})
print('UDP_DIAGNOSTIC_443=' + json.dumps(result, sort_keys=True))
"""
            host.as_user(host.APP_USER, [current / '.venv/bin/python', 'manage.py', 'shell', '-c', command],
                         cwd=current, env=host.read_environment())
            return
        if request.get('request_id')=='udp-flow-readback-1544-20261121':
            result=subprocess.run(['/opt/oracle-proxy-admin/current/.venv/bin/python','-I',str(Path(__file__).with_name('udp_flow_readback.py')),'--incident-1544'],capture_output=True,text=True,check=True,timeout=65)
            if len(result.stdout)>16384:raise ValueError('OCI_FLOW_READBACK_OUTPUT_LIMIT')
            print('OCI_UDP_FLOW_READBACK='+json.dumps(json.loads(result.stdout),sort_keys=True),flush=True)
            current=host.ROOT/'current'
            command="""from datetime import datetime, timezone
import json
from console.models import UdpDiagnostic
start=datetime.fromtimestamp(1795246830,timezone.utc)
end=datetime.fromtimestamp(1795247100,timezone.utc)
matches=[]
for row in UdpDiagnostic.objects.filter(started_at__range=(start,end)).values('id','started_at','phase','report')[:32]:
    for item in row['report'].get('trials',[])[:6]:
        if (item.get('address'),item.get('port'))!=('150.230.113.158',443):
            continue
        server=item.get('server') or {}
        stamp=server.get('server_started_at')
        if type(stamp) is not int or not 1795247035-12 <= stamp <= 1795247035+4:
            continue
        capture=server.get('capture') or {}
        counters=item.get('client',{}).get('counters',{})
        matches.append({'id':str(row['id']),'phase':row['phase'],'report_start_utc':row['started_at'].isoformat(),
                        'trial_start_utc':datetime.fromtimestamp(stamp,timezone.utc).isoformat(),
                        'server_capture_closed':row['report'].get('server_capture_closed'),
                        'client_counts':{k:counters.get(k) for k in ('tx_initiations','rx_responses')},
                        'server_counts':{k:capture.get(k) for k in ('complete_observation','rx_initiations','tx_responses','socket_drops','ring_evictions')},
                        'kernel_handshake_advanced':server.get('kernel_handshake_advanced')})
print('UDP_BACKUP_443_MATCHES='+json.dumps(matches,sort_keys=True))
"""
            host.as_user(host.APP_USER,[current/'.venv/bin/python','manage.py','shell','-c',command],cwd=current,env=host.read_environment())
            return
        if request.get('request_id')=='udp-flow-readback-1532-20261121':
            result=subprocess.run(['/opt/oracle-proxy-admin/current/.venv/bin/python','-I',str(Path(__file__).with_name('udp_flow_readback.py')),'--incident-1532'],capture_output=True,text=True,check=True,timeout=65)
            if len(result.stdout)>16384:raise ValueError('OCI_FLOW_READBACK_OUTPUT_LIMIT')
            print('OCI_UDP_FLOW_READBACK='+json.dumps(json.loads(result.stdout),sort_keys=True),flush=True)
            current=host.ROOT/'current'
            command="""import json
from console.models import UdpDiagnostic
row=UdpDiagnostic.objects.filter(pk='d90690c9-4807-4403-a0bc-8fdca123f2e8').values('phase','report').first()
data={}
if row:
    report=row['report']
    data={'phase':row['phase'],'closed':report.get('server_capture_closed'),'server_finish':report.get('server_finish'),'trials':[]}
    for item in report.get('trials',[])[:6]:
        server=item.get('server') or {}
        capture=server.get('capture') or {}
        filtered={k:capture.get(k) for k in ('capture_status','ring_evictions','socket_drops','complete_observation','rx_initiations','tx_responses')}
        data['trials'].append({'address':item.get('address'),'port':item.get('port'),'started_at':server.get('server_started_at'),'capture':filtered})
print('UDP_SAVED_REPORT_READBACK='+json.dumps(data,sort_keys=True))
"""
            host.as_user(host.APP_USER,[current/'.venv/bin/python','manage.py','shell','-c',command],cwd=current,env=host.read_environment())
            return
        if request.get('request_id')=='udp-flow-readback-20261121':
            result=subprocess.run(['/opt/oracle-proxy-admin/current/.venv/bin/python','-I',str(Path(__file__).with_name('udp_flow_readback.py'))],capture_output=True,text=True,check=True,timeout=65)
            if len(result.stdout)>16384:raise ValueError('OCI_FLOW_READBACK_OUTPUT_LIMIT')
            print('OCI_UDP_FLOW_READBACK='+json.dumps(json.loads(result.stdout),sort_keys=True),flush=True)
            return
        if request.get('request_id')=='endpoint-retirement-audit-20261109':
            spec=importlib.util.spec_from_file_location('endpoint_retirement_audit',Path(__file__).with_name('endpoint_retirement_audit.py'))
            audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
            print('ENDPOINT_RETIREMENT_AUDIT='+json.dumps(audit.observe(),sort_keys=True),flush=True)
            return # Read-only inventory; no deployment, restarts, or resource deletion.
        if request.get('request_id')=='endpoint-catalog-apply':
            catalog_spec=importlib.util.spec_from_file_location('endpoint_addresses',Path(__file__).with_name('endpoint_addresses.py'))
            catalog=importlib.util.module_from_spec(catalog_spec);catalog_spec.loader.exec_module(catalog)
            print('ENDPOINT_CATALOG='+json.dumps(catalog.install(),sort_keys=True),flush=True)
            run(['systemctl','restart','oracle-proxy-control.service'])
            verify_control()
            expected = catalog.module().read()
            if expected and set(expected['egress_ipv4']) == {expected[role]['public_ipv4'] for role in ('primary','backup')}:
                verify_ingress_egress()
        elif request.get('request_id')=='cloud-udp-selected-pair-20261108':
            body=sys.stdin.buffer.read(4097)
            if len(body)>4096:raise ValueError('DIAGNOSTIC_INPUT_TOO_LARGE')
            if body.strip():
                spec=importlib.util.spec_from_file_location('cloud_udp_identity',Path(__file__).with_name('cloud_udp_identity.py'))
                diagnostic=importlib.util.module_from_spec(spec);spec.loader.exec_module(diagnostic)
                print('CLOUD_UDP_IDENTITY='+json.dumps(diagnostic.execute(json.loads(body)),sort_keys=True),flush=True)
                return
            for role in ('primary','backup'):
                endpoint_spec=importlib.util.spec_from_file_location('migration_'+role,Path(__file__).with_name('migration_'+role+'_endpoint.py'))
                endpoint=importlib.util.module_from_spec(endpoint_spec);endpoint_spec.loader.exec_module(endpoint)
                endpoint.install()
            print('SELECTED_PAIR_PREPARED_WITH_24H_ALIAS_LEASES=True',flush=True)
        elif request.get('request_id')=='retire-udp-third-endpoint-20261108':
            retirement_spec=importlib.util.spec_from_file_location('retire_udp_return_ab',Path(__file__).with_name('retire_udp_return_ab.py'))
            retirement=importlib.util.module_from_spec(retirement_spec);retirement_spec.loader.exec_module(retirement)
            print('THIRD_IP_RETIREMENT='+json.dumps(retirement.execute(),sort_keys=True),flush=True)
        elif request.get('request_id')=='cloud-udp-third-ip-reconcile-20261108':
            body=sys.stdin.buffer.read(4097)
            if len(body)>4096:raise ValueError('DIAGNOSTIC_INPUT_TOO_LARGE')
            if body.strip():
                diagnostic_spec=importlib.util.spec_from_file_location('cloud_udp_identity',Path(__file__).with_name('cloud_udp_identity.py'))
                diagnostic=importlib.util.module_from_spec(diagnostic_spec);diagnostic_spec.loader.exec_module(diagnostic)
                try:result=diagnostic.execute(json.loads(body))
                except Exception as error:
                    code=str(error)
                    print('CLOUD_UDP_ERROR='+(code if re.fullmatch(r'[A-Z][A-Z0-9_]{1,80}',code) else type(error).__name__),flush=True)
                    raise
                print('CLOUD_UDP_IDENTITY='+json.dumps(result,sort_keys=True),flush=True)
            else:preflight()
        else:preflight()
    elif operation == 'install-runtime': install_runtime()
    elif operation == 'configure':
        body = sys.stdin.buffer.read(4097)
        review = re.fullmatch(rb'ci-monitor-review-v1 ([0-9a-f]{40}) ([0-9a-f]{64})\n', body)
        if review and review[1].decode('ascii') == revision:
            run([sys.executable, '-I', '-B', str(Path(__file__).with_name('monitor_reservations.py')), revision],
                input=review[2])
            return
        archive = re.fullmatch(rb'ci-monitor-archive-v1 ([0-9a-f]{40}) ([0-9a-f]{64}) ([0-9a-f]{64})\n', body)
        if archive and archive[1].decode('ascii') == revision:
            run([sys.executable, '-I', '-B', str(Path(__file__).with_name('monitor_reservations.py')), revision,
                 archive[3].decode('ascii')], input=archive[2])
            return
        pool = re.fullmatch(rb'ci-retired-pool-v1 ([0-9a-f]{40}) ([0-9a-f]{64})(?: ([0-9a-f]{64}))?\n', body)
        if pool and pool[1].decode('ascii') == revision:
            args = [sys.executable, '-I', '-B', str(Path(__file__).with_name('retired_pool.py')), revision]
            if pool[3]:
                args.append(pool[3].decode('ascii'))
            run(args, input=pool[2])
            return
        configure(body)
    elif operation == 'deploy': deploy(revision)
    elif operation == 'enable-https': enable_https()
    elif operation == 'status': status()
    elif operation == 'logs': logs()
    elif operation in ('start', 'stop', 'restart'):
        run(['systemctl', operation, host.UNIT_NAMES[0]])
    elif operation == 'rollback': host.rollback()
    else: raise ValueError('OPERATION_REJECTED')
    if operation in ('deploy','enable-https'):
        current=host.ROOT/'current'
        if (current/'console/management/commands/admin_bootstrap_status.py').is_file():
            host.as_user(host.APP_USER,[current/'.venv/bin/python','manage.py','admin_bootstrap_status'],cwd=current,env=host.read_environment())


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except Exception:
        print('PROJECT_OPERATION_FAILED_CHECK_PREFLIGHT_OR_SERVICE_STATUS', file=sys.stderr)
        raise SystemExit(2) from None

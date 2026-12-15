"""Choose an allowlisted GitOps action; never put credentials in request.json."""
import json
import os
import re
import subprocess
from pathlib import Path
from enrollment_console import REVIEW as ENROLLMENT_REVIEW, enabled as enrollment_console_enabled
from port_console import enabled as port_console_enabled

def console_only(operation, request):
    return enrollment_console_enabled(operation,request) or port_console_enabled(operation,request)

OPERATIONS = frozenset(('preflight', 'install-runtime', 'configure', 'deploy', 'enable-https',
                        'status', 'logs', 'start', 'stop', 'restart', 'rollback'))
REQUEST = 'ops/oracle-project/request.json'
RELAY_REQUEST = {'operation': 'deploy', 'request_id': 'flclash-hysteria2-rollout'}


def parse_request(body):
    if len(body) > 1024: raise ValueError('REQUEST_TOO_LARGE')
    value = json.loads(body)
    if (not isinstance(value, dict) or set(value) != {'operation', 'request_id'} or
        not isinstance(value['operation'], str) or value['operation'] not in OPERATIONS or not isinstance(value['request_id'], str) or
        not re.fullmatch(r'[a-z0-9-]{1,64}', value['request_id'])):
        raise ValueError('REQUEST_REJECTED')
    return value['operation']


def is_ci_retirement(operation, request):
    return operation == 'enable-https' and request.get('request_id') == 'retire-only-rc32-completed-ci-20261107'


def choose():
    manual = os.environ.get('GITHUB_EVENT_NAME') == 'workflow_dispatch'
    if manual:
        operation = os.environ.get('REQUESTED_OPERATION', '')
        if operation not in OPERATIONS: raise ValueError('REQUEST_REJECTED')
        if operation != 'deploy': return operation
    else:
        before = os.environ.get('BEFORE_REVISION', '')
        if re.fullmatch(r'[a-f0-9]{40}', before) and before != '0' * 40:
            changed = subprocess.check_output(['git', 'diff', '--name-only', before, 'HEAD'], text=True).splitlines()
            if changed and all(path.startswith('ops/network/') for path in changed):return 'preflight'
            # An explicitly updated request may accompany a diagnostics implementation fix.
            if REQUEST in changed: return parse_request(Path(REQUEST).read_bytes())
    # Only a potential deployment needs to inspect a standing enrollment request.
    request = json.loads(Path(REQUEST).read_bytes())
    review = request.get('operation') == 'preflight' and request.get('request_id') == ENROLLMENT_REVIEW
    if review or (not manual and console_only('deploy', request)):
        return 'preflight'
    return 'deploy'


if __name__ == '__main__':
    operation = choose()
    with open(os.environ['GITHUB_OUTPUT'], 'a') as stream:
        stream.write('operation=' + operation + '\n')
        request=json.loads(Path(REQUEST).read_text())
        inspection = operation == 'preflight' and request == RELAY_REQUEST
        stream.write('inspection='+str(inspection).lower()+'\n')
        stream.write('enrollment_console='+str(console_only(operation,request)).lower()+'\n')
        stream.write('ci_retirement='+str(is_ci_retirement(operation,request)).lower()+'\n')
        stream.write('transport_probe='+str(operation=='preflight' and request.get('request_id','').startswith('udp-path-check-')).lower()+'\n')
        secondary=operation=='enable-https' and request.get('request_id') in ('secondary-endpoint-apply-20261026','secondary-vpn-promote-20261026')
        stream.write('secondary_endpoint='+str(secondary).lower()+'\n')
        stream.write('secondary_vpn='+str(secondary and request.get('request_id')=='secondary-vpn-promote-20261026').lower()+'\n')

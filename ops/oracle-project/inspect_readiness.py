"""Validate a sealed Oracle readback without exporting raw SSH output."""
import json
import os
from pathlib import Path
import re
import sys

from ci_request import RELAY_REQUEST, REQUEST


def check_request():
    if json.loads(Path(REQUEST).read_text()) != RELAY_REQUEST:
        raise ValueError('READ_ONLY_RELAY_REQUEST_REQUIRED')


def validate(report, *, require_active=True):
    def field(name, pattern):
        values = [row[len(name)+1:] for row in report.splitlines() if row.startswith(name + '=')]
        if len(values) != 1 or not re.fullmatch(pattern, values[0]):
            raise ValueError('ORACLE_CHECK_FAILED_' + name)
        return values[0]

    console = field('PROJECT_FLCLASH_HYSTERIA2_CONSOLE', 'ACTIVE' if require_active else 'ACTIVE|READY')
    field('FLCLASH_RELAY_INSPECT', 'ACTIVE')
    field('FLCLASH_CONTROL_FRESH', '1')
    field('FLCLASH_BUDGET_BLOCKED', '0')
    field('FLCLASH_CERT_VALID_24H', 'PASS')
    pin = field('FLCLASH_PUBLIC_PIN', '[a-f0-9]{64}')
    leases = field('FLCLASH_POLICY_SAMPLE', r'[0-9]{1,2}/[0-9]{1,2}')
    leased, candidates = map(int, leases.split('/'))
    if leased != candidates or not 1 <= candidates <= 32:
        raise ValueError('ORACLE_INCOMPLETE_POLICY_LEASES')
    free = int(field('FLCLASH_FREE_IPV4', '[0-9]{1,5}'))
    reserved = int(field('FLCLASH_RESERVED_ROWS', '[0-9]{1,6}'))
    retired = int(field('FLCLASH_RETIRED_ROWS', '[0-9]{1,6}'))
    prefixes = field('FLCLASH_IPV4_PREFIXES', '[0-9]{2}(,[0-9]{2})*')
    if retired > reserved:
        raise ValueError('ORACLE_INVALID_DEVICE_LEDGER')
    if os.environ.get('PROFILE_REVIEW') == 'true' and os.environ.get('GITHUB_EVENT_NAME') == 'workflow_dispatch':
        from flclash_readback import FORMAT
        access = field('FLCLASH_PROFILE_ACCESS', FORMAT)
        revision = field('FLCLASH_RELAY_REVISION', '[a-f0-9]{40}')
        print(f'RELAY_REVISION={revision[:12]}')
        print(f'FLCLASH_PROFILE_ACCESS={access}')
    print(f'PREFIX_LENGTHS={prefixes} RESERVED_ROWS={reserved} RETIRED_ROWS={retired}')
    for service in ('RELAY', 'POLICY'):
        restarts = field('FLCLASH_' + service + '_RESTARTS', '[0-9]{1,10}')
        print(f'FLCLASH_{service}_RESTARTS={restarts}')
    print(f'CONSOLE={console} RELAY=ACTIVE CONTROL=FRESH POLICY={leases} CERTIFICATE=VALID FREE_IPV4={free}')
    return pin, free


def publish(report):
    pin, free = validate(report, require_active=os.environ.get('INSPECT_MODE') != 'preflight')
    required = int(os.environ.get('NEEDED_ADDRESSES', '0'))
    if required not in (0, 1, 2):
        raise ValueError('UNKNOWN_CAPACITY_REQUIREMENT')
    # Preserve room for human enrollment even when several builds overlap.
    reserve = 8
    ready = free >= required + reserve
    summary = f'Oracle console, control, relay, lease sample and certificate checked. Free device IPv4 addresses: **{free}**.'
    if not ready:
        warning = (f'Device capacity low ({free} available, {reserve} reserved for users). '
                   'New-device acceptance is unavailable. No new test device or acceptance proof will be created.')
        print('::warning title=Oracle enrollment capacity::' + warning)
        summary += '\n\n**Degraded enrollment** — ' + warning
    with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
        print(f'pin={pin}\nfree={free}\ncan_enroll={str(ready).lower()}', file=output)
    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as output:
        print(summary, file=output)


if __name__ == '__main__':
    check_request()
    if sys.argv[1:] != ['--check-request']:
        publish(Path(sys.argv[1]).read_text())

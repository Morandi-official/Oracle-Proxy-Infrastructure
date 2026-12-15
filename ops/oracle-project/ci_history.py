"""Recognize historical CI enrollments without changing any state.

The caller must verify unique fingerprints, matching enrollment owners,
revocation, persistent and live network state, and absence of web credentials.
This module checks the *origin* of an already retired device. Its input audit
records must include all device ownership changes in insertion order.
"""
import hashlib
import json
from pathlib import Path
import re


# Frozen copies of the old cleanup profiles and production-facing GitHub
# Actions steps. A run and job identify the source of each UTC window. The
# binary version comes from that build or its explicitly downloaded payload.
# Reruns which replay identical completed step metadata are counted once.
# Legacy records name the original cleanup script. Never import those scripts.
JOBS = json.loads(Path(__file__).with_name('ci_history_jobs.json').read_text())
NATIVE = 'system:client-api'
# cleanup_webrtc_ci.py is the common revocation helper for the old scripts.
RETIRE_ACTOR = 'github:204281968'
HOSTED = re.compile(r'(?:fv-az[0-9]+-[0-9]+|runnervm[a-z0-9]{1,32})', re.I | re.ASCII)
ACCOUNT = re.compile(r'ci-flclash-[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
QUOTAS = frozenset(mib * 2**20 for mib in (10, 48, 72, 96, 192, 320))


def _temporary(row, start, end):
    """issued_profile.py uses a fresh UUIDv4 account with a one-hour expiry."""
    owner = row['user_name']
    removed = row['user_deleted_at']
    expiry = row['expires']
    return (
        isinstance(owner, str) and ACCOUNT.fullmatch(owner)
        and row['client_version'] == 'FlClash-UDP-v1'
        and row['name'] == row['machine_name'] == owner + '的第1个FlClash设备'
        and row['enabled'] == 0 and row['maximum'] == 1 and row['quota'] in QUOTAS
        and type(removed) is int and type(expiry) is int
        and 3000 <= expiry - start <= 3610 and end <= removed <= expiry
    )


def _legacy(row, mark):
    # Exact inclusive UTC windows recorded in cleanup_rc*.py and
    # retire_migrated_endpoints.py. The rc38 profiles also require the logged
    # key fingerprint. Older WebRTC jobs use a test label and a hosted VM.
    name, machine = row['name'], row['machine_name']
    return bool(HOSTED.fullmatch(machine)) and sum(
        job['version'] == row['client_version']
        and job['start'] <= row['confirmed_at'] <= job['end']
        and name == job.get('label', machine)
        and machine == job.get('machine', machine)
        and mark == job.get('fingerprint', mark)
        for job in JOBS['legacy']
    ) == 1


def _job_matches(row, job, mark):
    # GitHub runner and ledger times are integer UTC seconds on separate hosts.
    if (job['version'] != row['client_version']
            or not job['start'] - 3 <= row['confirmed_at'] <= job['end'] + 3
            or job.get('fingerprint', mark) != mark
            or job.get('machine', row['machine_name']) != row['machine_name']):
        return False
    # Some failed Windows jobs were cleaned up by a later dedicated run. Only
    # independently logged key evidence can extend past the original job.
    return row['deleted_at'] <= job['end'] + 3 or (
        job.get('fingerprint') == mark and job['kind'] == 'windows-acceptance'
    )


def _native(row, mark):
    name, machine = row['name'], row['machine_name']
    # Android supplies the literal Actions run ID at enrollment. The emulator
    # model alone is never an identity. Windows supplies the machine twice.
    android = re.fullmatch(r'Android CI ([1-9][0-9]{0,19})', name)
    if android and machine != name:
        kinds = ('android-acceptance',)
    elif name == machine == 'CI FlClash UDP ' + mark:
        kinds = ('flclash-probe',)
    elif name == machine and HOSTED.fullmatch(machine):
        kinds = ('windows-acceptance', 'windows-monitor')
    else:
        return None
    matches = [job for job in JOBS['steps']
               if job['kind'] in kinds and _job_matches(row, job, mark)
               and (not android or android[1] == str(job['run']))]
    return matches[0]['kind'] if len(matches) == 1 else None


def classify(row, events, now):
    """Return a verified CI kind or None for missing or conflicting evidence.

    row contains devices.*, its matching enrollment, deleted_at (possibly
    NULL for old revocations), and for temporary accounts the user details.
    events contains (actor, action, at) triples for this key's unique audit ID.
    """
    try:
        row = dict(row)
        start, end = row['confirmed_at'], row['deleted_at']
        if (row['owned'] != 1 or type(start) is not int or not 0 < start <= now
                or any(not isinstance(row[k], str) or not row[k]
                       for k in ('key', 'name', 'machine_name', 'client_version'))):
            return None
        mark = hashlib.sha256(row['key'].encode()).hexdigest()[:12]
        # Reject reassignment, duplicate receipts, repeated delete, or a loop
        # which changed ownership. A missing event must never count as proof.
        created, confirmed, terminal = map(tuple, events)
        actor, action, at = created
        who, operation, retired = terminal
        if (action != 'peer.create' or type(at) is not int or not start - 10 <= at <= start
                or confirmed != (actor, 'device.confirmed', start)
                or type(retired) is not int or not start <= retired <= now):
            return None
        if operation == 'peer.revoke':
            if (end is None and actor == NATIVE and who == RETIRE_ACTOR
                    and _legacy(row, mark)):
                return 'legacy-windows'
            return None
        if operation != 'peer.delete' or type(end) is not int or retired != end or actor != who:
            return None
        if actor == NATIVE:
            return _native(row, mark)
        if (re.fullmatch(r'local:[1-9][0-9]{0,19}', actor)
                and _temporary(row, start, end) and row['user_deleted_at'] <= now):
            return 'flclash-temporary'
    except (KeyError, TypeError, ValueError):
        return None
    return None

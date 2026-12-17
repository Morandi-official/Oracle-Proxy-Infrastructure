"""Aggregate a raw control snapshot without reading profile secrets or usage."""

from collections import Counter


# The control snapshot has no Django username. Match the fixed probe by its
# display label or its device name (ops/flclash-diagnosis/test_account.py).
_PROBE_LABEL = 'FlClash 自动化测试（固定地址）· '
_PROBE_DEVICE = 'oracle-ci-probe的第1个FlClash设备'
_REASONS = ('ELIGIBLE', 'DISABLED', 'EXPIRED', 'QUOTA', 'REVOKED', 'MISSING', 'BLOCKED', 'UNKNOWN')
_FIELDS = _REASONS + ('RATE_LIMITED', 'BACKUP_ONLY')
FORMAT = (' '.join(key + '=(?:0|[1-9][0-9]*)' for key in ('TOTAL',) + _FIELDS)
          + ' WG_5M=(?:YES|NO|HIDDEN|UNKNOWN) WG_1H=(?:YES|NO|HIDDEN|UNKNOWN)')


def _reason(peer, user, fresh, guard):
    if peer.get('revoked'):
        return 'REVOKED'
    if not user or peer.get('user_deleted') or not peer.get('managed'):
        return 'MISSING'
    status = user.get('status')
    if status in ('disabled', 'expired', 'quota'):
        return status.upper()
    if status != 'active' or not fresh or type(guard) is not bool:
        return 'UNKNOWN'
    if not peer.get('present'):
        return 'MISSING'
    return 'BLOCKED' if guard else 'ELIGIBLE'


def summarize(state, now):
    """Count devices by control policy. Eligibility cannot verify a token or relay.

    Rates and backup-only access are overlapping subsets of eligible devices.
    A WireGuard handshake may be a health check, even without user traffic.
    """
    observed = state.get('observed_at')
    fresh = (not state.get('error') and type(observed) in (int, float)
             and observed > 0 and 0 <= now - observed <= 20)
    guard = state.get('budget', {}).get('guard_blocked')
    users = {user['id']: user for user in state['users'] if user.get('id')}
    counts = Counter()
    owners = set()
    latest = 0
    uncertain = False
    for peer in state['peers']:
        enrollment = peer.get('enrollment') or {}
        if enrollment.get('client_version') != 'FlClash-UDP-v1':
            continue
        user = users.get(peer.get('user_id'), {})
        if ((user.get('name') or '').startswith(_PROBE_LABEL)
                or _PROBE_DEVICE in (peer.get('name'), enrollment.get('machine_name'))):
            continue
        reason = _reason(peer, user, fresh, guard)
        counts[reason] += 1
        if reason != 'ELIGIBLE':
            continue
        owners.add(user['id'])
        if any((user.get('rate') or {}).values()):
            counts['RATE_LIMITED'] += 1
        if (user.get('ingress') or {}).get('access') == 'backup':
            counts['BACKUP_ONLY'] += 1
        stamp = peer.get('handshake')
        if type(stamp) is int and 0 <= stamp <= now:
            latest = max(latest, stamp)
        else:
            uncertain = True

    def recent(seconds):
        if not fresh:
            return 'UNKNOWN'
        if len(owners) < 2:
            return 'HIDDEN'
        if latest and now - latest <= seconds:
            return 'YES'
        return 'UNKNOWN' if uncertain else 'NO'

    total = sum(counts[key] for key in _REASONS)
    fields = ' '.join(f'{key}={counts[key]}' for key in _FIELDS)
    return f'FLCLASH_PROFILE_ACCESS=TOTAL={total} {fields} WG_5M={recent(300)} WG_1H={recent(3600)}'

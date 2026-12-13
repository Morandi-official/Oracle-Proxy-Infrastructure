"""Render the opt-in stock FlClash Hysteria2 subscription variant."""

from copy import deepcopy
import ipaddress
import re


_DNS_LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
_TLS_HOSTNAME = re.compile(rf'(?:{_DNS_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?', re.IGNORECASE | re.ASCII)
_NODE_NAME = 'Proxy UDP'


def _carrier_rule(server, port):
    return (f'AND,((IN-TYPE,TUN),(NETWORK,UDP),(IP-CIDR,{server}/32,no-resolve),'
            f'(DST-PORT,{port}),(PROCESS-NAME,com.follow.clash)),DIRECT')


def render_hysteria2(base, *, server, port, sni, password, android_0896=False, fingerprint=None,
                     pacing="legacy"):
    """Use the stock DNS/TUN settings with one directly reached Hysteria2 node.

    Supply the DNS SAN on a publicly trusted certificate for normal CA and
    hostname verification. An explicit fingerprint selects Mihomo's SHA-256
    certificate pinning instead. A leaf pin must be confirmed independently
    by the operator because stock Mihomo treats it as the trust anchor.
    """
    if not isinstance(server, str):
        raise ValueError('INVALID_HYSTERIA2_SERVER')
    try:
        endpoint = ipaddress.IPv4Address(server)
    except ipaddress.AddressValueError:
        raise ValueError('INVALID_HYSTERIA2_SERVER') from None
    if endpoint.is_unspecified or endpoint.is_multicast:
        raise ValueError('INVALID_HYSTERIA2_SERVER')
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('INVALID_HYSTERIA2_PORT')
    if not isinstance(sni, str) or len(sni) > 253 or not _TLS_HOSTNAME.fullmatch(sni):
        raise ValueError('INVALID_HYSTERIA2_TLS_HOSTNAME')
    if not isinstance(password, str) or not password.strip():
        raise ValueError('INVALID_HYSTERIA2_PASSWORD')

    node = {
        'name': _NODE_NAME,
        'type': 'hysteria2',
        'server': str(endpoint),
        'port': port,
        'sni': sni.lower(),
        'password': password,
        'skip-cert-verify': False,
    }
    # Missing direction selects BBR. Keep the legacy targets for generic
    # clients. A 59 Mbps target leaves room for the carrier on a 60 Mbps path.
    targets = {
        'legacy': (72, 62), 'mobile': (None, 62), 'adaptive': (None, None),
        'balanced': (59, 59), 'throughput': (72, 72),
    }
    if pacing not in targets:
        raise ValueError('INVALID_HYSTERIA2_PACING')
    up, down = targets[pacing]
    if down:
        node['down'] = f'{down} Mbps'
    if up and not android_0896:
        node['up'] = f'{up} Mbps'
    if fingerprint is not None:
        if not isinstance(fingerprint, str):
            raise ValueError('INVALID_HYSTERIA2_FINGERPRINT')
        pin = fingerprint.replace(':', '').strip().lower()
        if not re.fullmatch(r'[0-9a-f]{64}', pin):
            raise ValueError('INVALID_HYSTERIA2_FINGERPRINT')
        node['fingerprint'] = pin

    if base['rules'][-1:] != [f'MATCH,{_NODE_NAME}']:
        raise ValueError('INVALID_FLCLASH_HYSTERIA2_BASE')
    old_carriers = {_carrier_rule(proxy['server'], proxy['port'])
                    for proxy in base['proxies'] if proxy['type'] == 'wireguard'}
    result = deepcopy(base)
    result['proxies'] = [node]
    result['proxy-groups'] = []
    result['rules'] = [rule for rule in base['rules'] if rule not in old_carriers]
    if android_0896:
        result['rules'].insert(0, _carrier_rule(node['server'], port))
    return result

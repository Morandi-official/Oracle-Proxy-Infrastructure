"""Render FlClash Hysteria2 nodes and the automatic subscription."""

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


def with_relay_fallback(base, *, prefer_backup=False, android_0896=False, android_095=False, **settings):
    """One device and one visible policy group. Never fall back to a direct connection."""
    relay = render_hysteria2(base, android_0896=android_0896, pacing='adaptive', **settings)
    result = deepcopy(base)
    nodes = result['proxies']
    if not nodes or any(node['type'] != 'wireguard' for node in nodes):
        raise ValueError('INVALID_AUTOMATIC_BASE')
    if len(nodes) == 1:
        nodes[0]['name'] = 'WireGuard'
    primary = relay['proxies'][0]
    primary['name'] = 'Hysteria2'
    if android_095:
        # A positive value lets concurrent streams share one in-flight QUIC
        # handshake without blocking each caller behind the connection lock.
        primary['handshake-timeout'] = 5
        for node in nodes:
            # Leave room for WireGuard overhead on a 1280-byte IPv4 path.
            # Dual-stack interfaces need an inner MTU of at least 1280.
            if not node.get('ipv6') and node.get('allowed-ips') == ['0.0.0.0/0']:
                node['mtu'] = 1200
    # Retain the operator's first choice if there is a second authorized ingress.
    nodes.insert(1 if prefer_backup and len(nodes) > 1 else 0, primary)
    if android_0896:
        result['rules'].insert(0, _carrier_rule(primary['server'], primary['port']))
    result['proxy-groups'] = [{
        'name': _NODE_NAME, 'type': 'fallback', 'proxies': [node['name'] for node in nodes],
        # An IP-only check stays green when the relay cannot resolve domain
        # names. Exercise each outbound's own resolver and TLS handshake.
        'url': 'https://www.cloudflare.com/cdn-cgi/trace', 'interval': 10, 'timeout': 5000,
        'lazy': False, 'max-failed-times': 2, 'empty-fallback': 'REJECT',
    }]
    if android_095 and len(nodes) == 2:
        # Keep a working backup through small latency swings instead of
        # immediately reverting on the first good sample from a flapping path.
        # Multi-ingress configurations retain the operator's existing order.
        result['proxy-groups'][0].update(type='url-test', interval=8, timeout=4500, tolerance=650)
        # The selector may still be using a stale WireGuard path. Reference
        # both existing adapters so either path can rescue the other before
        # the selector refreshes. Never start a second peer with the same key.
        result['proxy-groups'].append({
            'name': 'Mobile Auto', 'type': 'fallback', 'proxies': [_NODE_NAME, 'WireGuard', 'Hysteria2'],
            'url': 'https://www.gstatic.com/generate_204', 'interval': 5, 'timeout': 3600,
            'hidden': True, 'lazy': True, 'max-failed-times': 2, 'empty-fallback': 'REJECT',
        })
        result['rules'][-1] = 'MATCH,Mobile Auto'
    return result

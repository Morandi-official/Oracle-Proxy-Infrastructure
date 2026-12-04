import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from .flclash_hysteria2 import render_hysteria2


_ANDROID_WG_PRIMARY = ('AND,((IN-TYPE,TUN),(NETWORK,UDP),(IP-CIDR,192.0.2.10/32,no-resolve),'
                       '(DST-PORT,51820),(PROCESS-NAME,com.follow.clash)),DIRECT')
_ANDROID_WG_BACKUP = ('AND,((IN-TYPE,TUN),(NETWORK,UDP),(IP-CIDR,192.0.2.11/32,no-resolve),'
                      '(DST-PORT,51820),(PROCESS-NAME,com.follow.clash)),DIRECT')
_ANDROID_HYSTERIA = ('AND,((IN-TYPE,TUN),(NETWORK,UDP),(IP-CIDR,198.51.100.12/32,no-resolve),'
                     '(DST-PORT,8443),(PROCESS-NAME,com.follow.clash)),DIRECT')


def baseline(*, android=False):
    return {
        'mixed-port': 7890,
        'allow-lan': False,
        'bind-address': '127.0.0.1',
        'mode': 'rule',
        'ipv6': False,
        'tun': {'enable': True, 'stack': 'mixed', 'auto-route': True, 'strict-route': True,
                'auto-detect-interface': True, 'dns-hijack': ['any:53', 'tcp://any:53']},
        'hosts': {'dns.google': ['8.8.8.8', '8.8.4.4']},
        'dns': {'enable': True, 'ipv6': False, 'enhanced-mode': 'fake-ip', 'respect-rules': True,
                'nameserver': ['https://1.1.1.1/dns-query', 'https://dns.google/dns-query'],
                'proxy-server-nameserver': ['https://1.1.1.1/dns-query', 'https://dns.google/dns-query'],
                'nameserver-policy': {'+.baidu.com': ['udp://223.5.5.5#DIRECT']}},
        'proxies': [{'name': f'WireGuard {index}', 'type': 'wireguard', 'server': f'192.0.2.{index}',
                     'port': 51820, 'private-key': 'synthetic-wireguard-key'} for index in (10, 11)],
        'proxy-groups': [{'name': 'Proxy UDP', 'type': 'fallback', 'proxies': ['WireGuard 10', 'WireGuard 11']}],
        'rules': ([_ANDROID_WG_PRIMARY, _ANDROID_WG_BACKUP] if android else []) +
                 ['DOMAIN-SUFFIX,baidu.com,DIRECT', 'MATCH,Proxy UDP'],
    }


def rendered(config, **overrides):
    options = {'server': '198.51.100.12', 'port': 8443, 'sni': 'relay.example.invalid',
               'password': 'synthetic-relay-password'}
    return render_hysteria2(config, **(options | overrides))


class Hysteria2FlClashTests(unittest.TestCase):
    def test_stock_profile_keeps_dns_and_uses_system_ca_and_hostname(self):
        config = baseline()
        profile = rendered(config)
        node, = profile['proxies']
        self.assertEqual(node, {
            'name': 'Proxy UDP', 'type': 'hysteria2', 'server': '198.51.100.12', 'port': 8443,
            'sni': 'relay.example.invalid', 'password': 'synthetic-relay-password',
            'skip-cert-verify': False, 'up': '72 Mbps', 'down': '62 Mbps',
        })
        self.assertEqual(profile['proxy-groups'], [])
        self.assertEqual(profile['rules'], config['rules'])
        self.assertEqual(profile['tun'], config['tun'])
        self.assertEqual(profile['dns'], config['dns'])
        self.assertEqual(profile['hosts'], config['hosts'])
        self.assertNotIn('synthetic-wireguard-key', json.dumps(profile))
        profile['dns']['enable'] = False
        self.assertEqual(config, baseline())

    def test_android_replaces_legacy_carrier_rules_with_exact_relay_tuple(self):
        config = baseline(android=True)
        profile = rendered(config, android_0896=True)
        self.assertNotIn('up', profile['proxies'][0])
        self.assertEqual(profile['proxies'][0]['down'], '62 Mbps')
        self.assertEqual(profile['rules'], [_ANDROID_HYSTERIA, 'DOMAIN-SUFFIX,baidu.com,DIRECT', 'MATCH,Proxy UDP'])
        self.assertEqual(config, baseline(android=True))
        self.assertEqual(rendered(config)['rules'], baseline()['rules'])

    def test_explicit_certificate_pin_uses_canonical_sha256(self):
        profile = rendered(baseline(), fingerprint=':'.join(['AF'] * 32))
        node, = profile['proxies']
        self.assertEqual(node['fingerprint'], 'af' * 32)
        self.assertFalse(node['skip-cert-verify'])
        for invalid in ('chrome', 'a' * 63, 'not-a-fingerprint', '', False):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, 'INVALID_HYSTERIA2_FINGERPRINT'):
                rendered(baseline(), fingerprint=invalid)

    def test_rejects_invalid_or_missing_endpoint_and_credentials(self):
        for overrides in ({'server': 'relay.example.invalid'}, {'server': '0.0.0.0'}, {'port': True}, {'port': 65536},
                          {'sni': ''}, {'sni': '198.51.100.12'}, {'sni': 'http://host.example.invalid'},
                          {'sni': '*.example.invalid'}, {'password': ''}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                rendered(baseline(), **overrides)

    @unittest.skipUnless(os.environ.get('FLCLASH_STOCK_CORE'), 'provide the core pinned by stock FlClash v0.8.96')
    def test_stock_core_parses_all_variants(self):
        binary = Path(os.environ['FLCLASH_STOCK_CORE']).resolve(strict=True)
        for android in (False, True):
            for fingerprint in (None, '61' * 32):
                with self.subTest(android=android, pinned=fingerprint is not None), tempfile.TemporaryDirectory() as root:
                    path = Path(root) / 'profile.yaml'
                    config = rendered(baseline(android=android), android_0896=android, fingerprint=fingerprint)
                    path.write_text(json.dumps(config), encoding='utf-8')
                    checked = subprocess.run([str(binary), '-t', '-d', root, '-f', str(path)],
                                             text=True, capture_output=True, timeout=20)
                    self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)

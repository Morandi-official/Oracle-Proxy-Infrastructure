"""Synthetic control snapshots only."""

import re
import unittest

from flclash_readback import FORMAT, summarize


NOW = 1700000000


class ProfileReadback(unittest.TestCase):
    def setUp(self):
        self.state = dict(users=[], peers=[], observed_at=NOW, error=None,
                          budget={'guard_blocked': False})

    def device(self, owner, status='active', **peer):
        user = dict(id=owner, status=status, name='private', usage={'rx': 123456})
        self.state['users'].append(user)
        row = dict(user_id=owner, name='private', managed=True, present=True,
                   revoked=False, handshake=0, public_key='private',
                   enrollment={'client_version': 'FlClash-UDP-v1'})
        row.update(peer)
        self.state['peers'].append(row)
        return user

    def readback(self):
        line = summarize(self.state, NOW)
        self.assertIsNotNone(re.fullmatch('FLCLASH_PROFILE_ACCESS=' + FORMAT, line))
        return line

    def test_account_and_peer_policy_is_per_device_and_allowlisted(self):
        user = self.device('private')
        user.update(rate={'upload_bps': 8000000}, ingress={'access': 'backup'})
        self.device('two', 'expired')
        self.device('three', 'disabled')
        self.device('four', 'quota')
        self.device('five', 'disabled', revoked=True)
        self.device('six', present=False)
        self.device('seven', 'private\nforged=1')
        self.state['peers'].append(dict(self.state['peers'][0], user_id='unbound'))
        self.assertEqual(self.readback(),
                         'FLCLASH_PROFILE_ACCESS=TOTAL=8 ELIGIBLE=1 DISABLED=1 EXPIRED=1 QUOTA=1 '
                         'REVOKED=1 MISSING=2 BLOCKED=0 UNKNOWN=1 RATE_LIMITED=1 BACKUP_ONLY=1 '
                         'WG_5M=HIDDEN WG_1H=HIDDEN')

    def test_probe_and_other_clients_cannot_create_a_group(self):
        self.device('real', handshake=NOW)
        self.state['peers'].append(self.state['peers'][0].copy())
        self.device('wg', enrollment=None)
        self.device('other', enrollment={'client_version': 'other'})
        self.device('probe')['name'] = 'FlClash 自动化测试（固定地址）· v1-receipt'
        device = 'oracle-ci-probe的第1个FlClash设备'
        self.device('renamed', name=device)
        self.device('machine', enrollment={'client_version': 'FlClash-UDP-v1', 'machine_name': device})
        self.device('revoked', revoked=True, handshake=NOW)
        line = self.readback()
        self.assertIn('TOTAL=3 ELIGIBLE=2 ', line)
        self.assertTrue(line.endswith('WG_5M=HIDDEN WG_1H=HIDDEN'))

    def test_windows_only_use_current_eligible_wireguard_peers(self):
        self.device('one')
        self.device('two')
        self.device('three', 'quota', handshake=NOW)
        self.device('four', name='oracle-ci-probe的第1个FlClash设备', handshake=NOW)
        for stamp, short, long in ((0, 'NO', 'NO'), (NOW - 300, 'YES', 'YES'),
                                   (NOW - 301, 'NO', 'YES'), (NOW - 3600, 'NO', 'YES'),
                                   (NOW - 3601, 'NO', 'NO'), (NOW + 1, 'UNKNOWN', 'UNKNOWN'),
                                   (None, 'UNKNOWN', 'UNKNOWN'), (True, 'UNKNOWN', 'UNKNOWN')):
            with self.subTest(stamp=stamp):
                self.state['peers'][0]['handshake'] = stamp
                self.assertTrue(self.readback().endswith(f'WG_5M={short} WG_1H={long}'))

    def test_budget_and_stale_data_do_not_report_eligibility(self):
        self.device('one', handshake=NOW)
        self.device('two')
        self.state['budget']['guard_blocked'] = True
        self.assertIn('BLOCKED=2 UNKNOWN=0 ', self.readback())
        self.state['budget']['guard_blocked'] = False
        for observed, error in ((NOW - 21, None), (NOW + 1, None), (NOW, 'private')):
            self.state.update(observed_at=observed, error=error)
            line = self.readback()
            self.assertIn('ELIGIBLE=0 ', line)
            self.assertIn('UNKNOWN=2 ', line)
            self.assertTrue(line.endswith('WG_5M=UNKNOWN WG_1H=UNKNOWN'))

    def test_format_rejects_non_count_values_extras_and_open_states(self):
        value = self.readback().split('=', 1)[1]
        for invalid in (value + '\n', value + ' ACCOUNT=private', value.replace('TOTAL=0', 'TOTAL=-1'),
                        value.replace('HIDDEN', 'private'), value.replace('EXPIRED=', 'private=')):
            self.assertIsNone(re.fullmatch(FORMAT, invalid))

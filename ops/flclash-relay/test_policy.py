"""Exercise the relay broker against the canonical control agent's SQLite schema."""

import base64
import hmac
import importlib.util
import json
import os
from pathlib import Path
import socket
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

import policy


CONTROL_FIXTURE = Path(__file__).resolve().parents[2] / 'server/admin-oracle/control/test_agent.py'
spec = importlib.util.spec_from_file_location('relay_control_fixture', CONTROL_FIXTURE)
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class PolicyTest(unittest.TestCase):
    def setUp(self):
        working = tempfile.TemporaryDirectory()
        self.addCleanup(working.cleanup)
        database = Path(working.name) / 'ledger.sqlite3'
        self.clock = 1792497600
        self.monotonic = 100
        self.signing_key = bytes(range(32))
        self.driver = fixture.FakeDriver()
        self.engine = fixture.agent.Engine(database, self.driver, lambda: self.clock)
        self.addCleanup(self.engine.db.close)
        self.engine.tick()
        self.owner = self.user('Owner')
        self.bind(fixture.KEY1, self.owner)
        self.db = sqlite3.connect(database, timeout=0.01, isolation_level=None)
        self.addCleanup(self.db.close)
        self.kernel = Mock(return_value=True)
        self.broker = policy.Policy(self.db, self.signing_key, fixture.agent.billing.Ledger, self.kernel,
                                    lambda: self.clock, lambda: self.monotonic)

    def native(self, operation, data):
        return self.engine.dispatch({'operation': operation, 'actor': 'local:1', 'data': data})

    def user(self, name):
        result = self.native('user.put', {'id': None, 'name': name, 'quota_bytes': 1000,
                                         'expires_at': None, 'enabled': True})
        return result['saved_user_id']

    def bind(self, peer, user):
        self.native('peer.assign', {'public_key': peer, 'user_id': user, 'name': 'Fixture'})

    def password(self, peer=fixture.KEY1, *, encoded=None):
        body = encoded or base64.urlsafe_b64encode(base64.b64decode(peer)).rstrip(b'=')
        signature = hmac.digest(self.signing_key, b'flclash-hysteria2/v1\0' + body, 'sha256')
        return body.decode() + '.' + base64.urlsafe_b64encode(signature).rstrip(b'=').decode()

    def auth(self, password=None):
        return self.broker.request({'op': 'auth', 'password': self.password() if password is None else password})

    def progress(self, identifier, rx, tx, op='check'):
        return self.broker.request({'op': op, 'id': identifier, 'rx': rx, 'tx': tx})

    def test_hmac_exact_managed_peer_socket_scope_and_canonical_encoding(self):
        accepted = self.auth()
        self.assertRegex(accepted['id'], r'^[a-f0-9]{32}$')
        self.assertNotEqual(accepted['id'], self.auth()['id'])
        self.assertEqual(self.kernel.call_args.args[0].ipv4, '10.250.0.2')
        self.assertEqual(self.auth(self.password(fixture.KEY2)), policy.DENIED)
        left, right = self.password().split('.')
        corrupted = ('A' if right[0] != 'A' else 'B') + right[1:]
        self.assertEqual(self.auth(left + '.' + corrupted), policy.DENIED)
        noncanonical = left[:-1] + 'F'
        self.assertEqual(base64.urlsafe_b64decode(left + '='), base64.urlsafe_b64decode(noncanonical + '='))
        self.assertEqual(self.auth(self.password(encoded=noncanonical.encode())), policy.DENIED)
        self.kernel.return_value = False
        self.assertEqual(self.auth(), policy.DENIED)

    def test_native_and_relay_share_account_cycle_without_double_counting_nic_or_retries(self):
        identifier = self.auth()['id']
        self.driver.value['peers'][fixture.KEY1]['rx'] += 16
        self.driver.value['peers'][fixture.KEY1]['tx'] += 8
        self.driver.value['nics']['eth0']['rx'] += 20
        self.driver.value['nics']['eth0']['tx'] += 11
        self.clock += 5
        self.engine.tick()
        self.assertEqual(self.progress(identifier, 50, 60), policy.SETTLED)
        self.assertEqual(self.progress(identifier, 50, 60), policy.SETTLED)
        self.assertEqual(self.progress(identifier, 49, 60), policy.DENIED)
        self.assertEqual(self.progress(identifier, 70, 75, 'close'), policy.SETTLED)
        self.assertEqual(self.progress(identifier, 70, 75, 'close'), policy.SETTLED)
        self.assertEqual(self.progress(identifier, 71, 75, 'close'), policy.DENIED)
        self.assertEqual(self.progress(identifier, 70, 75), policy.DENIED)
        expected = {'rx': 86, 'tx': 83}
        self.assertEqual(self.engine.used('user', self.owner), expected)
        self.assertEqual(self.engine.used('peer', fixture.KEY1), expected)
        self.assertEqual(self.engine.used('server', 'all'), {'rx': 20, 'tx': 11})
        for table in ('usage_hourly', 'cycle_daily'):
            usage = self.db.execute(f'SELECT rx,tx FROM {table} WHERE user_id=?', (self.owner,)).fetchone()
            self.assertEqual(dict(usage), expected)
        monthly = self.db.execute("SELECT rx,tx FROM usage WHERE kind='user' AND key=?", (self.owner,)).fetchone()
        self.assertEqual(dict(monthly), expected)

    def test_quota_crossing_denies_further_checks_and_books_final_bytes_once(self):
        identifier = self.auth()['id']
        self.assertEqual(self.progress(identifier, 900, 100), policy.DENIED)
        self.assertEqual(self.auth(), policy.DENIED)
        self.assertEqual(self.progress(identifier, 900, 100), policy.DENIED)
        self.assertEqual(self.progress(identifier, 901, 110, 'close'), policy.SETTLED)
        self.assertEqual(self.progress(identifier, 901, 110, 'close'), policy.SETTLED)
        self.assertEqual(self.engine.used('user', self.owner), {'rx': 901, 'tx': 110})

    def test_final_bytes_remain_with_authenticated_owner_after_peer_moves(self):
        identifier = self.auth()['id']
        second = self.user('Second')
        self.bind(fixture.KEY1, second)
        self.assertEqual(self.progress(identifier, 7, 8), policy.DENIED)
        self.assertEqual(self.progress(identifier, 10, 11, 'close'), policy.SETTLED)
        self.assertEqual(self.engine.used('user', self.owner), {'rx': 10, 'tx': 11})
        self.assertEqual(self.engine.used('user', second), {'rx': 0, 'tx': 0})

    def test_disable_expiry_revoke_delete_unsupported_policy_and_stale_state_deny(self):
        for change, undo, arguments in (
            ('UPDATE users SET enabled=0 WHERE id=?', 'UPDATE users SET enabled=1 WHERE id=?', (self.owner,)),
            ('UPDATE users SET expires=0 WHERE id=?', 'UPDATE users SET expires=NULL WHERE id=?', (self.owner,)),
            ('INSERT INTO revoked_devices VALUES (?)', 'DELETE FROM revoked_devices WHERE key=?', (fixture.KEY1,)),
            ('INSERT INTO deleted_devices VALUES (?,0)', 'DELETE FROM deleted_devices WHERE key=?', (fixture.KEY1,)),
            ('INSERT INTO deleted_users VALUES (?,0)', 'DELETE FROM deleted_users WHERE user_id=?', (self.owner,)),
            ("UPDATE ingress_policies SET access='backup', preferred='backup' WHERE user_id=?",
             "UPDATE ingress_policies SET access='primary', preferred='primary' WHERE user_id=?", (self.owner,)),
            ('INSERT INTO user_rates VALUES (?,1,48000,NULL)', 'DELETE FROM user_rates WHERE user_id=?', (self.owner,)),
        ):
            with self.subTest(change=change):
                self.engine.db.execute(change, arguments)
                self.assertEqual(self.auth(), policy.DENIED)
                self.engine.db.execute(undo, arguments)
        self.clock += policy.CONTROL_LEASE
        self.assertEqual(self.auth(), policy.DENIED)

    def test_global_budget_guard_and_missing_cycle_fail_closed(self):
        budget = self.engine.get('budget')
        self.engine.set('budget', {**budget, 'guard_enabled': True, 'prior_usage_bytes': None})
        self.assertEqual(self.auth(), policy.DENIED)
        self.engine.set('budget', {**budget, 'guard_enabled': True, 'prior_usage_bytes': budget['limit_bytes']})
        self.assertEqual(self.auth(), policy.DENIED)
        self.engine.set('budget', budget)
        self.engine.db.execute('DELETE FROM user_cycles WHERE user_id=?', (self.owner,))
        self.assertEqual(self.auth(), policy.DENIED)
        self.assertEqual(self.db.execute('SELECT count(*) FROM user_cycles').fetchone()[0], 0)

    def test_primary_entitlement_is_independent_of_backup_preference(self):
        self.engine.db.execute("UPDATE ingress_policies SET access='both', preferred='backup' WHERE user_id=?",
                               (self.owner,))
        self.assertTrue(self.auth()['ok'])
        self.kernel.return_value = False
        self.assertEqual(self.auth(), policy.DENIED)

    def test_expired_sessions_and_packets_are_bounded(self):
        identifier = self.auth()['id']
        self.monotonic += policy.SESSION_IDLE
        self.assertEqual(self.progress(identifier, 7, 8), policy.DENIED)
        self.assertEqual(self.progress(identifier, 7, 8, 'close'), policy.DENIED)
        with patch.object(policy, 'MAX_SESSIONS', 1):
            identifier = self.auth()['id']
            self.assertEqual(self.auth(), policy.DENIED)
        self.assertEqual(self.progress(identifier, True, 8), policy.DENIED)
        self.assertEqual(self.progress(identifier, 7, policy.MAX_BYTES + 1), policy.DENIED)
        self.assertEqual(self.progress(identifier, 7, 8), policy.SETTLED)

    def socket_round_trip(self, payload, uid):
        caller, broker = socket.socketpair()
        with caller, broker:
            caller.sendall(payload)
            policy.serve_client(broker, self.broker, uid)
            broker.shutdown(socket.SHUT_WR)
            return caller.recv(1024)

    def test_local_peer_uid_framing_and_busy_retry(self):
        uid = os.getuid()
        auth = json.dumps({'op': 'auth', 'password': self.password()}).encode() + b'\n'
        self.assertEqual(self.socket_round_trip(auth, uid + 1), b'')
        self.assertEqual(self.socket_round_trip(auth + b'{}\n', uid), b'{"ok":false}\n')
        self.assertEqual(self.socket_round_trip(b'x' * (policy.MAX_REQUEST + 1), uid), b'{"ok":false}\n')
        identifier = json.loads(self.socket_round_trip(auth, uid))['id']
        update = json.dumps({'op': 'check', 'id': identifier, 'rx': 15, 'tx': 20}).encode() + b'\n'
        self.engine.db.execute('BEGIN IMMEDIATE')
        try:
            self.assertEqual(self.socket_round_trip(update, uid), b'{"ok":false}\n')
        finally:
            self.engine.db.execute('ROLLBACK')
        self.assertEqual(self.socket_round_trip(update, uid), b'{"ok":true}\n')
        self.assertEqual(self.socket_round_trip(update, uid), b'{"ok":true}\n')
        self.assertEqual(self.engine.used('user', self.owner), {'rx': 15, 'tx': 20})

    def test_kernellookup_only_uses_expected_read_only_commands(self):
        binding = self.broker.permitted(fixture.KEY1)
        kernel = policy.KernelPolicy()
        with patch.object(policy.subprocess, 'run', side_effect=[
            Mock(stdout=fixture.KEY1 + '\t10.250.0.2/32\n'), Mock(returncode=0), Mock(returncode=1),
        ]) as command:
            self.assertFalse(kernel(binding))
            self.assertEqual([call.args[0] for call in command.call_args_list], [
                ['/usr/bin/wg', 'show', 'wg0', 'allowed-ips'],
                ['/usr/sbin/ipset', 'test', 'OPXOK4', '10.250.0.2'],
                ['/usr/sbin/ipset', 'test', 'OPXALL4', '10.250.0.2'],
            ])


if __name__ == '__main__':
    unittest.main()

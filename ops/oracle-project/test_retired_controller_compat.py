"""Exercise the unchanged controller against an isolated post-archive ledger."""
import base64
from contextlib import closing
import importlib.util
import ipaddress
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch


CONTROL = Path(__file__).resolve().parents[2] / 'server/admin-oracle/control'
spec = importlib.util.spec_from_file_location('retired_controller_fixture', CONTROL / 'test_agent.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
OLD = fixture.KEY3
NEW = base64.b64encode(bytes([5]) * 32).decode('ascii')


class RetiredControllerCompatibility(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        state = Path(directory.name)
        isolated = patch.object(fixture.agent, 'STATE', state)
        isolated.start()
        self.addCleanup(isolated.stop)
        self.path = state / 'ledger.sqlite3'
        self.now = 1796000000
        self.driver = fixture.FakeDriver()
        self.driver.value['networks'].append('fd42:6f70:78:77::1/64')
        self.start_controller()
        self.addCleanup(lambda: self.engine.db.close())
        self.ci = self.account('Completed monitor', download_bps=500000, upload_bps=200000)
        self.other = self.account('Unrelated account')

    def start_controller(self):
        self.engine = fixture.agent.Engine(self.path, self.driver, lambda: self.now)
        self.engine.tick()

    def call(self, operation, data, actor='local:1'):
        return self.engine.dispatch({'operation': operation, 'actor': actor, 'data': data})

    def account(self, name, **limits):
        return self.call('user.put', dict(id=None, name=name, quota_bytes=100000,
                                          expires_at=None, enabled=True, **limits))['saved_user_id']

    def enroll(self, owner, key):
        return self.call('peer.enroll', dict(user_id=owner, public_key=key, name='Monitor',
                         machine_name='Test runner', client_version='0.2.2', confirm=True),
                         'system:client-api')

    def retire(self):
        self.enroll(self.ci, OLD)
        peer = self.driver.value['peers'][OLD]
        addresses = list(peer['allowed_ips'])
        self.assertEqual(len(addresses), 2)
        peer.update(rx=120, tx=54)
        self.now += 5
        self.call('peer.delete-owned', dict(user_id=self.ci, public_key=OLD), 'system:client-api')
        self.engine.tick()
        self.assertEqual(self.engine.used('user', self.ci), {'rx': 120, 'tx': 54})
        self.assertNotIn(OLD, self.driver.value['peers'])
        return addresses

    def archive_binding(self):
        # Simulate the ledger transition from a second connection while the
        # production Engine remains open. Selection policy is tested separately.
        with closing(sqlite3.connect(self.path)) as writer, writer:
            writer.execute('BEGIN IMMEDIATE')
            writer.execute('''CREATE TABLE archived_bindings AS
                SELECT d.* FROM devices d
                JOIN deleted_devices x ON x.key=d.key
                JOIN revoked_devices r ON r.key=d.key
                WHERE d.owned=1 AND d.key=?''', (OLD,))
            removed = writer.execute('DELETE FROM devices WHERE key IN (SELECT key FROM archived_bindings)')
            self.assertEqual(removed.rowcount, 1)

    def assert_permanently_retired(self):
        self.assertTrue(self.engine.revoked(OLD))
        self.assertIn(OLD, self.engine.snapshot()['deleted_public_keys'])
        for owner in (self.ci, self.other):
            with self.assertRaisesRegex(ValueError, 'DEVICE_REVOKED'):
                self.enroll(owner, OLD)
            for operation in ('peer.create', 'peer.assign'):
                with self.assertRaisesRegex(ValueError, 'DEVICE_REVOKED'):
                    self.call(operation, dict(user_id=owner, public_key=OLD, name='Retry'))
        self.assertNotIn(OLD, self.driver.value['peers'])

    def test_exhausted_pool_reuses_only_the_address_and_preserves_the_ledger(self):
        self.driver.value['peers'].clear()
        self.driver.value['networks'][0] = '10.250.0.1/30'  # One usable client slot.
        addresses = self.retire()
        self.assert_permanently_retired()
        with self.assertRaisesRegex(ValueError, 'NO_FREE_IPV4_TUNNEL_ADDRESS'):
            self.enroll(self.other, NEW)
        db = self.engine.db
        original = db.execute('SELECT * FROM devices WHERE key=?', (OLD,)).fetchone()
        tables = ('users', 'user_rates', 'user_cycles', 'device_limits', 'device_enrollments',
                  'revoked_devices', 'deleted_devices', 'usage', 'usage_hourly', 'cycle_usage',
                  'cycle_daily', 'audit', 'counters')
        before = {t: db.execute(f'SELECT * FROM {t} ORDER BY rowid').fetchall() for t in tables}
        self.archive_binding()
        self.assertEqual(db.execute('SELECT * FROM archived_bindings').fetchall(), [original])
        self.assertEqual(db.execute('SELECT count(*) FROM devices').fetchone()[0], 0)
        for table, records in before.items():
            with self.subTest(table=table):
                self.assertEqual(db.execute(f'SELECT * FROM {table} ORDER BY rowid').fetchall(), records)
        self.assert_permanently_retired()
        self.enroll(self.other, NEW)
        self.assertEqual(self.driver.value['peers'][NEW]['allowed_ips'], addresses)
        self.assertEqual(self.engine.device_count(self.ci), 0)
        self.assertEqual(self.engine.device_count(self.other), 1)
        self.assertEqual(self.driver.rate_plan, [])
        self.assertEqual(self.engine.used('user', self.other), {'rx': 0, 'tx': 0})

    def test_restart_evicts_stale_peer_and_keeps_usage_and_rates_with_their_owners(self):
        self.call('peer.assign', dict(user_id=self.ci, public_key=fixture.KEY1, name='Still active'))
        addresses = self.retire()
        hosts = {str(ipaddress.ip_interface(value).ip) for value in addresses}
        self.archive_binding()
        self.enroll(self.other, NEW)
        self.assertEqual(self.driver.value['peers'][NEW]['allowed_ips'], addresses)
        self.engine.db.close()
        # Model startup with an old peer restored in place of its replacement.
        self.driver.remove_peer(NEW)
        self.driver.add_peer(OLD, addresses)
        self.start_controller()
        self.assert_permanently_retired()
        self.assertEqual(self.driver.value['peers'][NEW]['allowed_ips'], addresses)
        self.assertEqual(self.driver.allowed, hosts | {'10.250.0.2'})
        self.assertEqual([(r['user_id'], r['addresses']) for r in self.driver.rate_plan],
                         [(self.ci, ['10.250.0.2'])])
        self.driver.value['peers'][NEW].update(rx=30, tx=21)
        self.now += 5
        self.engine.tick()
        self.assertEqual(self.engine.used('user', self.ci), {'rx': 120, 'tx': 54})
        self.assertEqual(self.engine.used('peer', OLD), {'rx': 120, 'tx': 54})
        self.assertEqual(self.engine.used('user', self.other), {'rx': 30, 'tx': 21})
        self.assertEqual(self.engine.used('peer', NEW), {'rx': 30, 'tx': 21})
        self.assertIsNone(self.engine.error)


if __name__ == '__main__':
    unittest.main()

"""Exercise retirement in memory, with synthetic receipts and no host access."""
import ipaddress
import json
import sqlite3
import unittest
from unittest.mock import patch

import retired_pool as pool
import test_monitor_reservations as fixtures


class RetiredPoolTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.RetiredProbes()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.db, self.state = fixture.db, fixture.state
        self.db.executescript("""
            CREATE TABLE users(id TEXT PRIMARY KEY,name TEXT,enabled INTEGER,quota INTEGER,expires INTEGER);
            CREATE TABLE deleted_users(user_id TEXT PRIMARY KEY,deleted_at INTEGER);
            CREATE TABLE device_limits(user_id TEXT PRIMARY KEY,maximum INTEGER);
            CREATE TABLE usage(month TEXT,kind TEXT,key TEXT,rx INTEGER,tx INTEGER);
            INSERT INTO users VALUES('owner','current account',1,NULL,NULL);
            INSERT INTO device_limits VALUES('owner',3);
            INSERT INTO usage VALUES('2026-11','device','a',123,456);
            INSERT INTO devices VALUES('live','owner','personal phone','["10.77.0.4/32"]',1);
        """)
        self.now = pool.CUTOFF + 2 * 86400

    def review(self, *, refs=(), now=None):
        with patch('builtins.print'):
            return pool.review(self.db, self.state, set(refs), self.now if now is None else now)

    def selected(self, **kwargs):
        return [row['key'] for row in self.review(**kwargs)]

    def records(self, table):
        return [tuple(row) for row in self.db.execute('SELECT * FROM ' + table + ' ORDER BY rowid')]

    def test_both_tombstones_and_matching_creation_deletion_audit_required(self):
        self.assertEqual(self.selected(), ['a', 'b'])
        mark = pool.control.fingerprint('a')
        for sql, values in (
            ("DELETE FROM revoked_devices WHERE key='a'", ()),
            ("DELETE FROM deleted_devices WHERE key='a'", ()),
            ("UPDATE devices SET owned=0 WHERE key='a'", ()),
            ("UPDATE deleted_devices SET deleted_at=120 WHERE key='a'", ()),
            ("DELETE FROM audit WHERE resource=? AND action='peer.create'", (mark,)),
            ("DELETE FROM audit WHERE resource=? AND action='peer.delete'", (mark,)),
            ("UPDATE audit SET at=125 WHERE resource=? AND action='peer.create'", (mark,)),
            ("INSERT INTO audit SELECT NULL,at,actor,action,resource FROM audit "
             "WHERE resource=? AND action='peer.create'", (mark,)),
        ):
            with self.subTest(sql=sql):
                self.db.execute(sql, values)
                self.assertEqual(self.selected(), ['b'])
                self.db.rollback()
        # An active device without either tombstone is never considered.
        self.assertNotIn('live', self.selected())

    def test_device_age_and_configuration_age_are_independent(self):
        self.assertEqual(self.selected(now=121 + 86400 - 1), [])
        self.assertEqual(self.selected(now=121 + 86400), ['a', 'b'])
        self.state[1] = 107 - 60
        self.assertEqual(self.selected(), [])
        self.state[1] -= 1
        self.assertEqual(self.selected(), ['a', 'b'])
        self.db.execute('UPDATE deleted_devices SET deleted_at=?', (pool.CUTOFF + 1,))
        self.db.execute("UPDATE audit SET at=? WHERE action='peer.delete'", (pool.CUTOFF + 1,))
        self.assertEqual(self.selected(), [])

    def test_live_kernel_session_profile_and_address_references_hold_rows(self):
        self.assertEqual(self.selected(refs={'a'}), ['b'])
        self.assertEqual(self.selected(refs={'a', 'b'}), [])
        for index, values, expected in (
            (0, False, []),
            (3, {'a'}, ['b']),
            (4, [ipaddress.ip_network('10.77.0.2/32')], ['b']),
            (4, [ipaddress.ip_network('10.77.0.0/24')], []),
            (4, [pool.control.ULA], []),
            (5, {ipaddress.ip_address('10.77.0.2')}, ['b']),
            (5, {ipaddress.ip_address('fd42:6f70:78:77::a4d:3')}, ['a']),
        ):
            with self.subTest(field=index, values=values):
                old = self.state[index]
                self.state[index] = values
                self.assertEqual(self.selected(), expected)
                self.state[index] = old

    def test_ipv4_only_reservations_also_check_the_corresponding_ipv6(self):
        self.db.execute("""UPDATE devices SET addresses='["10.77.0.2/32"]' WHERE key='a'""")
        self.assertEqual(self.selected(), ['a', 'b'])
        v6 = 'fd42:6f70:78:77::a4d:2'
        self.state[5].add(ipaddress.ip_address(v6))
        self.assertEqual(self.selected(), ['b'])
        self.state[5].clear()
        self.state[4].append(ipaddress.ip_network(v6 + '/128'))
        self.assertEqual(self.selected(), ['b'])
        self.state[4].clear()
        self.db.execute("UPDATE devices SET addresses=? WHERE key='live'",
                        (json.dumps(['10.77.0.4/32', v6 + '/128']),))
        self.assertEqual(self.selected(), ['b'])

    def test_invalid_or_shared_addresses_do_not_release(self):
        for addresses in ([], ['10.77.0.0/32'], ['10.77.0.1/32'], ['10.77.0.255/32'],
                          ['10.78.0.2/32'], ['10.77.0.2/31'], ['10.77.0.4/32'],
                          ['10.77.0.2/32', 'fd42:6f70:78:77::ff/128'],
                          ['10.77.0.2/32', 'fd42:6f70:78:77::a4d:2/127']):
            with self.subTest(addresses=addresses):
                self.db.execute("UPDATE devices SET addresses=? WHERE key='a'", (json.dumps(addresses),))
                self.assertEqual(self.selected(), ['b'])
                self.db.rollback()
        self.db.execute("""UPDATE devices SET addresses='["10.77.0.3/32"]' WHERE key='a'""")
        self.assertEqual(self.selected(), [])

    def test_archive_is_lossless_and_preserves_live_devices_and_history(self):
        rows = self.review()
        self.assertEqual([r['disposition'] for r in rows], ['deleted-other', 'deleted-other'])
        before = self.records('devices')
        untouched = {table: self.records(table) for table in (
            'users', 'device_limits', 'deleted_users', 'revoked_devices',
            'deleted_devices', 'device_enrollments', 'usage',
        )}
        audit = self.records('audit')
        plan = 'c' * 64
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            pool.move(self.db, rows, plan, self.now)
        self.assertEqual(self.records('devices'), before[2:])
        self.assertEqual(self.records('archived_retired_devices_v1'),
                         [r + (self.now, plan, 'deleted-other') for r in before[:2]])
        self.assertEqual(self.records('audit')[:-1], audit)
        self.assertEqual(self.records('audit')[-1][1:],
                         (self.now, 'system:maintenance', 'deleted.bindings.archived', plan[:12]))
        for table, original in untouched.items():
            self.assertEqual(self.records(table), original)
        self.assertEqual(self.selected(), [])

    def test_last_reservation_mismatch_rolls_back_the_whole_archive(self):
        rows = self.review()
        for statement in ("UPDATE devices SET user_id='new' WHERE key='b'",
                          "UPDATE devices SET name='changed' WHERE key='b'",
                          "UPDATE devices SET addresses='[]' WHERE key='b'",
                          "UPDATE devices SET owned=0 WHERE key='b'",
                          "DELETE FROM revoked_devices WHERE key='b'",
                          "DELETE FROM deleted_devices WHERE key='b'",
                          "UPDATE deleted_devices SET deleted_at=222 WHERE key='b'"):
            with self.subTest(statement=statement):
                before = self.records('devices')
                audit = self.records('audit')
                with self.assertRaisesRegex(ValueError, 'RETIRED_BINDING_CHANGED'), self.db:
                    self.db.execute('BEGIN IMMEDIATE')
                    self.db.execute(statement)
                    pool.move(self.db, rows, 'd' * 64, self.now)
                self.assertEqual(self.records('devices'), before)
                self.assertEqual(self.records('audit'), audit)
                self.assertFalse(self.db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='archived_retired_devices_v1'").fetchone())
                self.assertEqual(self.selected(), ['a', 'b'])

    def test_transaction_unique_batch_and_trigger_guards(self):
        rows = self.review()
        with self.assertRaisesRegex(ValueError, 'INVALID_RETIRED_BATCH'):
            pool.move(self.db, rows, 'e' * 64, self.now)
        for invalid in ([], rows * 2):
            with self.assertRaisesRegex(ValueError, 'INVALID_RETIRED_BATCH'), self.db:
                self.db.execute('BEGIN IMMEDIATE')
                pool.move(self.db, invalid, 'e' * 64, self.now)
        self.db.execute('CREATE TRIGGER extra AFTER DELETE ON devices BEGIN SELECT 1; END')
        with self.assertRaisesRegex(ValueError, 'UNEXPECTED_DEVICE_TRIGGER'), self.db:
            self.db.execute('BEGIN IMMEDIATE')
            pool.move(self.db, rows, 'e' * 64, self.now)

    def test_new_web_reference_between_review_and_archive_aborts_under_lock(self):
        revision, salt = 'd' * 40, 'e' * 64
        plan = pool.control.digest(self.review(), revision, salt)
        snapshot = sqlite3.connect(':memory:')
        writer = sqlite3.connect(':memory:', isolation_level=None)
        self.addCleanup(snapshot.close)
        self.addCleanup(writer.close)
        self.db.backup(snapshot)
        self.db.backup(writer)
        with (
            patch.object(pool, 'HERE') as root,
            patch.object(pool.os, 'geteuid', return_value=0),
            patch.object(pool.sqlite3, 'connect', side_effect=[snapshot, writer]),
            patch.object(pool.control, 'checked'),
            patch.object(pool.control, 'backup') as backup,
            patch.object(pool.control, 'observation', return_value=self.state),
            patch.object(pool, 'web_refs', side_effect=[set(), {'a'}]),
            patch.object(pool, 'health', return_value=20),
            patch.object(pool.time, 'time', return_value=self.now),
            patch.object(pool, 'move') as move,
            patch('builtins.print'),
        ):
            (root / 'request.json').read_text.return_value = json.dumps(
                dict(operation='deploy', request_id='flclash-hysteria2-rollout'))
            with self.assertRaisesRegex(ValueError, 'RETIRED_REVIEW_CHANGED_UNDER_LOCK'):
                pool.run(revision, salt, plan)
            backup.assert_called_once()
            move.assert_not_called()


if __name__ == '__main__':
    unittest.main()

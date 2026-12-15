import io
import ipaddress
import sqlite3
import unittest
from unittest.mock import patch
import monitor_reservations as reservations
import project_operations as operations


class RetiredProbes(unittest.TestCase):
    def setUp(self):
        db = self.db = sqlite3.connect(':memory:')
        db.row_factory = sqlite3.Row
        self.addCleanup(db.close)
        db.executescript("""
            CREATE TABLE devices(key TEXT PRIMARY KEY,user_id TEXT,name TEXT,addresses TEXT,owned INTEGER);
            CREATE TABLE device_enrollments(key TEXT PRIMARY KEY,user_id TEXT,machine_name TEXT,client_version TEXT,confirmed_at INTEGER);
            CREATE TABLE revoked_devices(key TEXT PRIMARY KEY);
            CREATE TABLE deleted_devices(key TEXT PRIMARY KEY,deleted_at INTEGER);
            CREATE TABLE audit(id INTEGER PRIMARY KEY,at INTEGER,actor TEXT,action TEXT,resource TEXT);
        """)
        self.jobs = {'42':{'windows':[100,130],'android':[100,180]}}
        self.state = [True, 1, ipaddress.ip_interface('10.77.0.1/24'), set(), [], set()]
        self.device('a', 'Android port monitor', '0.2.2-android', 2)
        self.device('b', 'runnervm1243', reservations.WINDOWS, 3)

    def device(self, key, name, version, number):
        addresses = f'["10.77.0.{number}/32", "fd42:6f70:78:77::a4d:{number:x}/128"]'
        db = self.db
        db.execute('INSERT INTO devices VALUES (?,?,?,?,1)', (key,'owner',name,addresses))
        db.execute('INSERT INTO device_enrollments VALUES (?,?,?,?,108)', (key,'owner',name,version))
        db.execute('INSERT INTO revoked_devices VALUES (?)',(key,))
        db.execute('INSERT INTO deleted_devices VALUES (?,121)', (key,))
        for action, t in (('peer.create',107),('device.confirmed',108),('peer.delete',121)):
            db.execute('INSERT INTO audit VALUES(NULL,?,?,?,?)',
                       (t,reservations.NATIVE,action,reservations.fingerprint(key)))
        db.commit()

    def review(self, owner='owner', now=900000):
        def proof(user, rows):
            return {reservations.fingerprint(r['key']) for r in rows if r['user_id']==user}
        with patch('builtins.print'):
            return reservations.eligible(self.db, self.jobs, owner, self.state, now, proof)

    def test_pair_proof_and_owner_required(self):
        self.assertEqual(len(self.review()), 2)
        self.assertFalse(self.review('other'))
        self.assertFalse(self.review(now=160))
        self.device('c', 'runnervm123', reservations.WINDOWS, 4)
        self.assertFalse(self.review())

    def test_live_or_persistent_binding_never_released(self):
        for index, value in ((0,False), (1,105), (3, {'a'}), (4,[ipaddress.ip_network('10.77.0.0/24')]),
                             (4,[reservations.ULA]), (5,{ipaddress.ip_address('10.77.0.3')})):
            old = self.state[index]
            self.state[index] = value
            self.assertFalse(self.review())
            self.state[index] = old

    def test_incomplete_receipts_do_not_qualify(self):
        for statement in ("DELETE FROM deleted_devices WHERE key='a'",
                          "DELETE FROM revoked_devices WHERE key='b'",
                          "UPDATE devices SET owned=0 WHERE key='a'",
                          "UPDATE device_enrollments SET user_id='other' WHERE key='b'",
                          "UPDATE device_enrollments SET client_version='new' WHERE key='b'",
                          "UPDATE device_enrollments SET confirmed_at=1 WHERE key='a'",
                          "UPDATE devices SET name='Android port monitor' WHERE key='b'",
                          "UPDATE deleted_devices SET deleted_at=199 WHERE key='b'",
                          "UPDATE audit SET actor='local:1' WHERE id=1",
                          "UPDATE devices SET addresses='[\"10.77.0.3/32\"]' WHERE key='a'",
                          "INSERT INTO devices SELECT 'c','other','peer',addresses,1 FROM devices WHERE key='a'"):
            with self.subTest(statement=statement):
                self.db.execute(statement)
                self.assertFalse(self.review())
                self.db.rollback()

    def test_completed_maintenance_requests_are_no_longer_authorized(self):
        revision, salt, plan = 'a'*40, 'e'*64, 'b'*64
        for message in (f'ci-monitor-review-v1 {revision} {salt}',
                        f'ci-monitor-archive-v1 {revision} {salt} {plan}',
                        f'ci-retired-pool-v1 {revision} {salt}',
                        f'ci-retired-pool-v1 {revision} {salt} {plan}'):
            with (patch.object(operations.os,'geteuid',return_value=0),
                  patch.object(operations.sys,'stdin') as stdin,
                  patch.object(operations,'run') as run):
                stdin.buffer = io.BytesIO((message + '\n').encode())
                with self.assertRaises(ValueError):
                    operations.main(['configure',revision])
                run.assert_not_called()

    def batch(self):
        for index in range(4,30):
            self.device(f'probe{index}', 'Android port monitor', '0.2.2-android', index)
        return [dict(r) for r in self.db.execute('SELECT * FROM devices ORDER BY key')]

    def test_archive_preserves_exact_rows_and_all_revocations(self):
        rows = self.batch()
        self.db.execute("INSERT INTO devices VALUES ('live','other','my real device','[]',1)")
        self.db.commit()
        plan = reservations.digest(rows, 'a'*40, 'c'*64)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            reservations.archive_exact(self.db, rows, plan, 1000)
        self.assertEqual([r[0] for r in self.db.execute('SELECT key FROM devices')], ['live'])
        query = 'SELECT key,user_id,name,addresses,owned FROM archived_monitor_devices_v1 ORDER BY key'
        self.assertEqual([dict(r) for r in self.db.execute(query)], rows)
        for table in ('revoked_devices','deleted_devices','device_enrollments'):
            self.assertEqual(self.db.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0], 28)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM audit').fetchone()[0], 85)
        with self.assertRaises(sqlite3.OperationalError), self.db:
            self.db.execute('BEGIN IMMEDIATE')
            reservations.archive_exact(self.db, rows, plan, 1000)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM devices').fetchone()[0], 1)

    def test_archive_transaction_rolls_back_if_last_reservation_changed(self):
        rows = self.batch()
        self.db.execute('UPDATE devices SET owned=0 WHERE key=?', (rows[-1]['key'],))
        self.db.commit()
        with self.assertRaisesRegex(ValueError, 'RETIRED_BINDING_CHANGED'), self.db:
            self.db.execute('BEGIN IMMEDIATE')
            reservations.archive_exact(self.db, rows, 'c'*64, 1000)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM devices').fetchone()[0], 28)
        self.assertFalse(self.db.execute("SELECT 1 FROM sqlite_master WHERE name='archived_monitor_devices_v1'").fetchone())

    def test_backup_is_private_and_includes_committed_wal_entries(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            source = sqlite3.connect(directory/'control.sqlite3')
            self.addCleanup(source.close)
            source.execute('PRAGMA journal_mode=WAL')
            source.execute('CREATE TABLE evidence(a INTEGER)')
            source.execute('INSERT INTO evidence VALUES(17)')
            source.commit()
            with patch('builtins.print'):
                reservations.backup(source, directory)
            copied, = directory.glob('.before-monitor-archive-*.sqlite3')
            self.assertEqual(copied.stat().st_mode & 0o777, 0o600)
            restored = sqlite3.connect(copied)
            self.addCleanup(restored.close)
            self.assertEqual(restored.execute('SELECT a FROM evidence').fetchall(), [(17,)])

    def test_archive_cannot_proceed_with_changed_review(self):
        rows = self.batch()
        revision, salt = 'a'*40, 'b'*64
        digest = reservations.digest(rows, revision, salt)
        with (patch.object(reservations, 'inspect', return_value=rows),
              patch.object(reservations, 'health') as health, patch.object(reservations, 'backup') as backup):
            for different, changed in (('c'*40, salt), (revision, 'd'*64)):
                with self.assertRaisesRegex(ValueError, 'REVIEW_CHANGED'):
                    reservations.apply_archive(different, changed, digest)
            health.assert_not_called()
            backup.assert_not_called()

    def test_full_archive_uses_prechecked_rows_and_backup(self):
        import json
        import tempfile
        from pathlib import Path
        from contextlib import closing
        # Recreate one pair in each completed hosted run window.
        jobs = json.loads((reservations.HERE / 'retired-monitor-jobs.json').read_text())
        for table in ('audit','devices','device_enrollments','revoked_devices','deleted_devices'):
            self.db.execute(f'DELETE FROM {table}')
        i = 2
        for pair in jobs.values():
            for platform, (start, end) in pair.items():
                key = 'synthetic-' + str(i)
                if platform == 'android':
                    self.device(key, 'Android port monitor', '0.2.2-android', i)
                else:
                    self.device(key, 'runnervmtest', reservations.WINDOWS, i)
                self.db.execute('UPDATE device_enrollments SET confirmed_at=? WHERE key=?',(start+2,key))
                self.db.execute('UPDATE deleted_devices SET deleted_at=? WHERE key=?',(end-2,key))
                self.db.execute("""UPDATE audit SET at=CASE action WHEN 'peer.delete' THEN ? ELSE ? END
                                    WHERE resource=?""", (end-2,start+2,reservations.fingerprint(key)))
                i += 1
        self.db.commit()
        revision, salt = 'a'*40, 'b'*64
        def evidence(_, rows):
            return {reservations.fingerprint(r['key']) for r in rows}
        with (tempfile.TemporaryDirectory() as folder, patch('builtins.print'),
              patch.object(reservations,'LEDGER',Path(folder)/'ledger.sqlite3'),
              patch.object(reservations,'health') as health, patch.object(reservations.time,'sleep'),
              patch.object(reservations,'web_evidence',side_effect=evidence),
              patch.object(reservations,'observation',return_value=self.state)):
            rows = reservations.eligible(self.db,jobs,salt,self.state,1900000000,evidence)
            self.assertEqual(len(rows),28)
            with closing(sqlite3.connect(reservations.LEDGER)) as db:
                self.db.backup(db)
            with patch.object(reservations, 'inspect', return_value=rows):
                reservations.apply_archive(revision, salt, reservations.digest(rows, revision, salt))
            self.assertEqual([call.args[1] for call in health.call_args_list], [0,28])
            old, = Path(folder).glob('.before-monitor-archive-*.sqlite3')
            for path, expected in ((old,28),(reservations.LEDGER,0)):
                with closing(sqlite3.connect(path)) as db:
                    self.assertEqual(db.execute('SELECT COUNT(*) FROM devices').fetchone()[0], expected)
                    self.assertEqual(db.execute('SELECT COUNT(*) FROM revoked_devices').fetchone()[0],28)

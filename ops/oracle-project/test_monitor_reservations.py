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
        addresses = f'["10.77.0.{number}/32", "fd42:6f70:78:77::a4d:{number}/128"]'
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

    def test_review_is_bound_to_revision_and_does_not_configure(self):
        revision = 'a'*40
        for sha in (revision,'b'*40):
            data = f'ci-monitor-review-v1 {sha} {"e"*64}\n'.encode()
            with (patch.object(operations.os,'geteuid',return_value=0),
                  patch.object(operations.sys,'stdin') as stdin,
                  patch.object(operations,'run') as run):
                stdin.buffer = io.BytesIO(data)
                if sha == revision:
                    operations.main(['configure',revision])
                    self.assertEqual(run.call_args.kwargs['input'], b'e'*64)
                else:
                    with self.assertRaises(ValueError):
                        operations.main(['configure',revision])
                    run.assert_not_called()

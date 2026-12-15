"""No host services or network changes during the release transition tests."""
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import flclash_relay as relay


class RelayUpgrade(unittest.TestCase):
    def setUp(self):
        stage = tempfile.TemporaryDirectory()
        self.addCleanup(stage.cleanup)
        root = Path(stage.name)
        self.manifest = dict(revision='c61f9cde053f45c626fcbc5422c3c90dfbea72f9',
                             artifact=relay.unit_digest(b'old'), units={})
        self.old, self.new = root / self.manifest['revision'], root / ('b' * 40)
        self.current = root / 'current'
        self.restart = Mock()
        self.listener = Mock()
        for folder in (self.old, self.new):
            folder.mkdir()
            for name in ('billing.py', 'policy.py'):
                (folder / name).write_bytes(b'same')
        (self.old / 'relay').write_bytes(b'old')
        self.current.symlink_to(self.old)
        self.resolver = root / 'resolv.conf'
        self.resolver.write_bytes(b'nameserver 1.1.1.1\nnameserver 9.9.9.9\noptions timeout:2 attempts:2\n')
        self.receipt = root / 'receipt'
        def write(path, data, mode):
            path.write_bytes(data)
        mocks = patch.multiple(relay, CONFIG=root, UNIT_DIR=root, CURRENT=self.current, RELEASES=root,
                               MANIFEST=self.receipt, origin_control=Mock(), command=self.restart, verify_listener=self.listener,
                               verify_profile=Mock(), root_path=Mock(), scope=lambda: ('local', 'public'),
                               content=lambda p, *args: p.read_bytes(), unit_files=dict,
                               staged_release=lambda *args: (self.new, 'c' * 64), atomic=write,
                               active_manifest=lambda: self.manifest, grp=SimpleNamespace(
                                   getgrnam=lambda name: SimpleNamespace(gr_gid=1)))
        mocks.start()
        self.addCleanup(mocks.stop)

    def upgrade(self):
        relay.upgrade(self.manifest, self.new.name, io.BytesIO(), 'local', 'public')

    def test_switches_only_relay(self):
        self.upgrade()
        self.assertEqual(self.current.resolve(), self.new)
        self.assertEqual(json.loads(self.receipt.read_text())['revision'], self.new.name)
        self.assertIn('timeout:1', self.resolver.read_text())
        self.restart.assert_called_once_with('systemctl', 'restart', relay.RELAY, timeout=25)

    def test_session_recovery_upgrade_keeps_current_resolver(self):
        self.manifest['revision'] = '1738319ae087ebd4c947f4335388be5e98430c86'
        self.current.unlink()
        self.old = self.old.rename(self.old.parent / self.manifest['revision'])
        self.current.symlink_to(self.old)
        self.resolver.write_bytes(self.resolver.read_bytes().replace(b'timeout:2', b'timeout:1'))
        self.upgrade()
        self.assertEqual(self.current.resolve(), self.new)
        self.assertIn('timeout:1', self.resolver.read_text())
        relay.origin_control.assert_not_called()

    def test_restores_on_unhealthy_listener(self):
        self.listener.side_effect = [None, RuntimeError('offline'), None]
        with self.assertRaisesRegex(RuntimeError, 'offline'):
            self.upgrade()
        self.assertEqual(self.current.resolve(), self.old)
        self.assertEqual(json.loads(self.receipt.read_text()), self.manifest)
        self.assertIn('timeout:2', self.resolver.read_text())
        self.assertEqual(self.listener.call_args.args[-1], self.old)

    def test_policy_drift_blocks_restart(self):
        (self.new / 'policy.py').write_bytes(b'changed')
        with self.assertRaisesRegex(RuntimeError, 'POLICY_CHANGE'):
            self.upgrade()
        self.restart.assert_not_called()
        self.assertEqual(self.current.resolve(), self.old)

    def test_unknown_predecessor_is_refused(self):
        self.manifest['revision'] = 'a' * 40
        with self.assertRaisesRegex(RuntimeError, 'ROLLBACK_REQUIRED'):
            self.upgrade()
        self.restart.assert_not_called()

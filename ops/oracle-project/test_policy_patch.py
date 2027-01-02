"""Exercise controller activation in a temporary tree with no host operations."""
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import policy_patch as policy


class PolicyPatchTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        source = Path(__file__).resolve().parents[2] / 'server/admin-oracle'
        self.host = SimpleNamespace(SOURCE=root / 'source', UNIT_DIR=root / 'units',
                                    command=Mock(side_effect=self.command))
        self.host.UNIT_DIR.mkdir()
        self.current = root / 'current'
        self.agent = root / 'bin/control-agent.py'
        self.agent.parent.mkdir()
        self.previous = b'# previous controller\n'
        self.agent.write_bytes(self.previous)
        self.agent.chmod(0o644)
        (self.host.SOURCE / 'control').mkdir(parents=True)
        for name in ('agent.py', 'ingress.py', 'ipv6_addresses.py', 'billing.py', 'qos.py'):
            shutil.copyfile(source / 'control' / name, self.host.SOURCE / 'control' / name)
            if name != 'agent.py':
                shutil.copyfile(source / 'control' / name, self.agent.with_name(name))
        self.candidate = (self.host.SOURCE / 'control/agent.py').read_bytes()
        shutil.copyfile(source / 'deploy' / policy.UNIT, self.host.UNIT_DIR / policy.UNIT)
        (self.host.UNIT_DIR / policy.ROUTING).write_bytes(b'known routing unit')
        self.overrides = ''
        self.pid = 103
        self.clock = 1000
        self.restarts = []
        self.fail_once = False
        self.stick_once = False
        self.freeze = False

        def owned(path, kind):
            if not kind(path.lstat().st_mode):
                raise ValueError('UNTRUSTED_PATH')
            return path

        read = Path.read_bytes

        def read_bytes(path):
            if str(path).startswith('/proc/'):
                self.assertEqual(path, Path(f'/proc/{self.pid}/cmdline'))
                return b'/usr/bin/python3\0-I\0' + bytes(self.agent) + b'\0'
            return read(path)

        def state():
            stamp = self.clock - self.clock % 5
            if self.freeze and self.agent.read_bytes() == self.candidate:
                stamp = 1000
            return dict(observed_at=stamp, enforced_at=stamp, lease_seconds=20,
                        error=None, budget={'guard_blocked': False})

        self.snapshot = Mock(side_effect=state)
        for mock in (
            patch.multiple(policy, AGENT=self.agent, BEFORE=policy._digest(self.previous),
                           ROUTING_HASH=policy._digest(b'known routing unit'), _state=self.snapshot),
            patch.object(policy.os, 'geteuid', return_value=0),
            patch.object(policy.web, 'owned', side_effect=owned),
            patch.object(policy.web, 'ready', return_value=True),
            patch.object(policy, 'time', SimpleNamespace(time=lambda: self.clock, monotonic=lambda: self.clock,
                         sleep=lambda seconds: setattr(self, 'clock', self.clock + seconds))),
            patch.object(Path, 'read_bytes', read_bytes),
        ):
            mock.start()
            self.addCleanup(mock.stop)

    def command(self, args, **kwargs):
        if args[:2] == ['systemctl', 'show']:
            name = args[-1]
            self.assertIn(name, (policy.UNIT, policy.ROUTING))
            override = self.overrides if name == policy.UNIT else ''
            return SimpleNamespace(stdout=f'FragmentPath={self.host.UNIT_DIR / name}\nDropInPaths={override}\n'
                                          f'ActiveState=active\nNeedDaemonReload=no\nMainPID={self.pid}\n')
        self.assertEqual(args, ['systemctl', 'restart', policy.UNIT])
        self.restarts.append(self.agent.read_bytes())
        if self.fail_once:
            self.fail_once = False
            raise subprocess.CalledProcessError(1, args)
        if self.stick_once:
            self.stick_once = False
            return
        self.pid += 1

    def apply(self, operation='deploy'):
        with policy.applied(self.host, operation, self.current) as active:
            return active

    def test_preflight_and_repeated_deploy_only_restart_once(self):
        self.assertFalse(self.apply('preflight'))
        self.assertEqual(self.restarts, [])
        self.assertEqual(self.agent.read_bytes(), self.previous)
        self.assertTrue(self.apply())
        self.assertGreaterEqual(self.clock, 1005)
        self.assertTrue(self.apply('preflight'))
        self.assertTrue(self.apply())
        self.assertEqual(self.restarts, [self.candidate])
        self.assertEqual(stat.S_IMODE(self.agent.stat().st_mode), 0o644)

    def test_unknown_sources_dependencies_units_and_links_rejected(self):
        for path in (self.agent, self.host.SOURCE / 'control/agent.py', self.agent.with_name('ingress.py'),
                     self.host.UNIT_DIR / policy.UNIT, self.host.UNIT_DIR / policy.ROUTING):
            with self.subTest(path=path):
                original = path.read_bytes()
                path.write_bytes(b'unknown')
                with self.assertRaises(ValueError):
                    self.apply()
                path.write_bytes(original)
        self.agent.unlink()
        self.agent.symlink_to(self.host.SOURCE / 'control/agent.py')
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.restarts, [])

    def test_only_reviewed_tailnet_override_is_accepted(self):
        override = self.host.UNIT_DIR / (policy.UNIT + '.d') / 'oracle-proxy-tailnet.conf'
        override.parent.mkdir()
        override.write_bytes(policy.TAILNET)
        self.overrides = str(override)
        self.assertFalse(self.apply('preflight'))
        override.write_bytes(policy.TAILNET + b'changed')
        with self.assertRaisesRegex(ValueError, 'UNEXPECTED_OVERRIDE'):
            self.apply()
        self.assertEqual(self.restarts, [])

    def test_bad_snapshot_refuses_restart(self):
        sample = self.snapshot()
        self.snapshot.side_effect = None
        for change in ({'error': 'FAIL'}, {'enforced_at': None}, {'observed_at': 980},
                       {'enforced_at': 1001}, {'budget': {'guard_blocked': True}}):
            self.snapshot.return_value = dict(sample, **change)
            with self.assertRaisesRegex(ValueError, 'CONTROL_NOT_FRESH'):
                self.apply()
        self.assertEqual(self.restarts, [])

    def test_restart_failure_restores_predecessor_and_rechecks(self):
        self.fail_once = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.apply()
        self.assertEqual(self.restarts, [self.candidate, self.previous])
        self.assertEqual(self.agent.read_bytes(), self.previous)
        self.assertGreaterEqual(self.clock, 1005)

    def test_unchanged_pid_cannot_confirm_a_restart(self):
        self.stick_once = True
        with self.assertRaisesRegex(ValueError, 'RESTART_NOT_CONFIRMED'):
            self.apply()
        self.assertEqual(self.restarts, [self.candidate, self.previous])
        self.assertEqual(self.agent.read_bytes(), self.previous)

    def test_recovery_failure_is_reported_separately(self):
        with self.assertRaisesRegex(ValueError, 'RECOVERY_UNVERIFIED'):
            with policy.applied(self.host, 'deploy', self.current):
                self.fail_once = True
                raise RuntimeError('web activation failed')
        self.assertEqual(self.restarts, [self.candidate, self.previous])
        self.assertEqual(self.agent.read_bytes(), self.previous)

    def test_frozen_control_after_restart_rolls_back(self):
        self.freeze = True
        with self.assertRaisesRegex(ValueError, 'RENEWAL_NOT_CONFIRMED'):
            self.apply()
        self.assertEqual(self.restarts, [self.candidate, self.previous])
        self.assertEqual(self.agent.read_bytes(), self.previous)

    def test_web_failure_reverts_only_a_change_made_by_this_call(self):
        def fail_web():
            with policy.applied(self.host, 'deploy', self.current):
                self.assertEqual(self.agent.read_bytes(), self.candidate)
                raise RuntimeError('web activation failed')
        with self.assertRaisesRegex(RuntimeError, 'web activation failed'):
            fail_web()
        self.assertEqual(self.restarts, [self.candidate, self.previous])
        self.assertEqual(self.agent.read_bytes(), self.previous)
        self.apply()
        with self.assertRaisesRegex(RuntimeError, 'web activation failed'):
            fail_web()
        self.assertEqual(self.restarts, [self.candidate, self.previous, self.candidate])
        self.assertEqual(self.agent.read_bytes(), self.candidate)

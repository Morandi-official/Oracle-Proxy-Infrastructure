"""Exercise manifest checks, staging, and idempotency without touching a host."""
from contextlib import nullcontext
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import ci_request
import port_console as release


class StabilityRelease(unittest.TestCase):
    def test_scoped_request_and_pinned_sources(self):
        root = Path(__file__).resolve().parent
        request = json.loads((root/'request.json').read_text())
        self.assertEqual(request, ci_request.RELAY_REQUEST)
        self.assertTrue(ci_request.console_only('deploy', request))
        self.assertFalse(ci_request.console_only('preflight', request))
        manifest = json.loads((root/'flclash-relay-console-manifest.json').read_text())
        self.assertEqual({str(path): sha256((root.parents[1]/'server/admin-oracle'/path).read_bytes()).hexdigest()
                          for path in release.HYSTERIA2_FILES}, manifest['after'])
        self.assertEqual(set(manifest['before']), set(manifest['after']))

    def test_preflight_apply_and_replay_for_each_web_runtime(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy), TemporaryDirectory() as folder:
                self.check_upgrade(Path(folder), legacy)

    def check_upgrade(self, root, legacy):
        host = SimpleNamespace(ROOT=root, SOURCE=root/'source', APP_USER='test',
                               read_environment=lambda: {}, require_ingress_release=Mock(), as_user=Mock())
        revision = 'a'*40
        current = root/'releases'/('b'*40)
        target = current.parent/revision
        for name in ('.venv', 'staticfiles'):
            (current/name).mkdir(parents=True)
        for role, base in [('old', current), ('new', host.SOURCE)]:
            for path in release.HYSTERIA2_FILES:
                (base/path).parent.mkdir(exist_ok=True, parents=True)
                (base/path).write_text(role)
        view = current/'console/views.py'
        old_view = "compat = bool(data.get('observed_at') and not data.get('error'))"
        new_view = 'compat = control.policy_fresh(data, timezone.now().timestamp())'
        if legacy:
            view.write_text(old_view)
        def owned(path, kind):
            self.assertTrue(kind(path.lstat().st_mode))
            return path
        with (patch.object(release.web, 'active_release', return_value=current) as active,
              patch.object(release.web, 'owned', side_effect=owned),
              patch.object(release.web, 'ready', return_value=True),
              patch.object(release.web, 'verify_unit'),
              patch.object(release.web, 'activate') as activate,
              patch.object(release, 'controller', side_effect=lambda *args: nullcontext(True)) as policy):
            files = release.HYSTERIA2_FILES
            manifest = dict(before=release.digests(current, files), after=release.digests(host.SOURCE, files),
                            legacy_views={'before':sha256(old_view.encode()).hexdigest(),
                                          'after':sha256(new_view.encode()).hexdigest()})
            manifest['before']['console/views.py'] = sha256(b'old').hexdigest()
            path = root/'port_console.py'
            path.with_name('flclash-relay-console-manifest.json').write_text(json.dumps(manifest))
            def deploy(operation):
                with patch.object(release, '__file__', str(path)):
                    return release.dispatch(host, operation, ci_request.RELAY_REQUEST, revision)
            css = current/'static/console/style.css'
            css.write_text('unreviewed')
            with self.assertRaisesRegex(ValueError, 'PREDECESSOR'):
                deploy('deploy')
            policy.assert_not_called()
            css.write_text('old')
            self.assertTrue(deploy('preflight'))
            self.assertFalse(target.exists())
            activate.assert_not_called()
            host.as_user.side_effect = RuntimeError('invalid stage')
            with self.assertRaisesRegex(RuntimeError, 'invalid stage'):
                deploy('deploy')
            policy.assert_called_once_with(host, 'preflight', current)
            host.as_user.side_effect = None
            self.assertTrue(deploy('deploy'))
            self.assertEqual((target/'console/views.py').read_text(), new_view if legacy else 'new')
            self.assertEqual(view.read_text(), old_view if legacy else 'old')
            active.return_value = target
            self.assertTrue(deploy('deploy'))
            activate.assert_called_once_with(host, target, current)

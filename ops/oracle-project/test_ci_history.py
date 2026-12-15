"""Synthetic device receipts only. No network, databases or privileged imports."""
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import ci_history as history


KEY = 'synthetic-owner-key'
MARK = hashlib.sha256(KEY.encode()).hexdigest()[:12]
OWNER = 'ci-flclash-0123456789ab4def8123456789abcdef'
MACHINE = 'runnervmtest'


def events(row, actor=history.NATIVE):
    start, end = row['confirmed_at'], row['deleted_at']
    return [
        (actor, 'peer.create', start - 1),
        (actor, 'device.confirmed', start),
        (history.RETIRE_ACTOR, 'peer.revoke', start + 600)
        if end is None else (actor, 'peer.delete', end),
    ]


def device(job, name, machine):
    return dict(key=KEY, owned=1, name=name, machine_name=machine,
                client_version=job['version'], confirmed_at=job['start'],
                deleted_at=job['end'])


def job(kind):
    return next(j for j in history.JOBS['steps'] if j['kind'] == kind)


class HistoryClassificationTests(unittest.TestCase):
    def classify(self, row, actor=history.NATIVE):
        return history.classify(row, events(row, actor), row['confirmed_at'] + 7200)

    def test_legacy_receipts_match_source_and_pinned_versions(self):
        for proof in history.JOBS['legacy']:
            with self.subTest(source=proof['source'], start=proof['start']):
                source = Path(__file__).with_name(proof['source'] + '.py').read_text()
                self.assertIn(proof['version'], source)
                if 'fingerprint' in proof:
                    self.assertIn(proof['fingerprint'], source)
                if 'machine' in proof:
                    self.assertIn(proof['machine'], source)
                machine = proof.get('machine', MACHINE)
                row = device(proof, proof.get('label', machine), machine)
                row['deleted_at'] = None
                if 'fingerprint' in proof:
                    self.assertIsNone(self.classify(row))
                else:
                    self.assertEqual(self.classify(row), 'legacy-windows')
                self.assertIsNone(self.classify(dict(row, confirmed_at=proof['end'] + 1)))
                self.assertIsNone(self.classify(dict(row, machine_name='DESKTOP')))
                self.assertIsNone(self.classify(dict(row, client_version=proof['version'][:-1])))

    def test_legacy_audit_must_prove_revocation_by_cleanup(self):
        proof = next(j for j in history.JOBS['legacy'] if 'machine' in j)
        row = device(proof, proof['machine'], proof['machine'])
        row['deleted_at'] = None
        audit = events(row)
        now = row['confirmed_at'] + 7200
        for invalid in [audit[:-1], audit + audit[-1:],
                        audit[:-1] + [('local:1', 'peer.revoke', now)],
                        audit[:-1] + [(history.RETIRE_ACTOR, 'peer.delete', now)]]:
            self.assertIsNone(history.classify(row, invalid, now))

    def test_hosted_job_manifest_has_bounded_windows_and_no_duplicate_approvals(self):
        steps = history.JOBS['steps']
        retired = json.loads(Path(__file__).with_name('retired-monitor-jobs.json').read_text())
        self.assertEqual(len(steps), len({x['job'] for x in steps}))
        self.assertEqual(len(steps), len({(x['run'], x['start'], x['end']) for x in steps}))
        for x in steps:
            self.assertNotIn(str(x['run']), retired)
            self.assertLessEqual(x['start'], x['end'])
            self.assertLessEqual(x['end'] - x['start'], 3600)
            self.assertIn(x['kind'], {'android-acceptance', 'windows-acceptance',
                                       'windows-monitor', 'flclash-probe'})
            if 'fingerprint' in x:
                self.assertRegex(x['fingerprint'], r'^[a-f0-9]{12}$')
            if 'machine' in x:
                self.assertTrue(history.HOSTED.fullmatch(x['machine']))
            if x['kind'].startswith('windows'):
                self.assertRegex(x['version'], r'^[0-9a-z.-]+\+[0-9a-f]{40}$')

    def test_each_captured_step_matches_exactly_once(self):
        for proof in history.JOBS['steps']:
            kind = proof['kind']
            mark = proof.get('fingerprint', MARK)
            if kind == 'android-acceptance':
                row = device(proof, 'Android CI ' + str(proof['run']), 'sdk_gphone64_x86_64')
            else:
                label = 'CI FlClash UDP ' + mark if kind == 'flclash-probe' else proof.get('machine', MACHINE)
                row = device(proof, label, label)
            with self.subTest(job=proof['job']):
                self.assertEqual(history._native(row, mark), kind)
                if 'fingerprint' in proof:
                    self.assertIsNone(history._native(row, 'wrong'))

    def test_android_requires_matching_run_version_and_step(self):
        proof = job('android-acceptance')
        row = device(proof, 'Android CI ' + str(proof['run']), 'sdk_gphone64_x86_64')
        self.assertEqual(self.classify(row), 'android-acceptance')
        for changes in (dict(name='Android CI 1234'), dict(name='Android port monitor'),
                        dict(machine_name=row['name']), dict(name=row['name'] + 'x'),
                        dict(confirmed_at=proof['start'] - 15),
                        dict(deleted_at=proof['end'] + 15), dict(client_version='0.0.0-android')):
            self.assertIsNone(self.classify(dict(row, **changes)))

    def test_owning_runner_is_required_and_ambiguous_steps_rejected(self):
        proof = job('windows-monitor')
        row = device(proof, MACHINE, MACHINE)
        self.assertEqual(self.classify(row), 'windows-monitor')
        for label in ('Home PC', 'fv-az2-3.bad', 'runnervm', 'runnervmtest\n'):
            self.assertIsNone(self.classify(dict(row, machine_name=label, name=label)))
        self.assertIsNone(self.classify(dict(row, name='runnervmother')))
        with patch.dict(history.JOBS, steps=[proof, dict(proof, job=42)]):
            self.assertIsNone(self.classify(row))

    def test_independently_logged_windows_fingerprint_cannot_be_substituted(self):
        proof = dict(job('windows-acceptance'), fingerprint=MARK, machine=MACHINE)
        row = device(proof, MACHINE, MACHINE)
        with patch.dict(history.JOBS, steps=[proof]):
            self.assertEqual(self.classify(row), 'windows-acceptance')
            self.assertIsNone(self.classify(dict(row, key='other-key')))
            self.assertIsNone(self.classify(dict(row, name='fv-az2-3', machine_name='fv-az2-3')))
            # Logged identities from failed runs can be deleted by later CI cleanup.
            self.assertEqual(self.classify(dict(row, deleted_at=proof['end'] + 60)),
                             'windows-acceptance')

    def test_probe_label_binds_the_key_and_the_actual_job(self):
        proof = job('flclash-probe')
        name = 'CI FlClash UDP ' + MARK
        row = device(proof, name, name)
        self.assertEqual(self.classify(row), 'flclash-probe')
        self.assertIsNone(self.classify(dict(row, key='unrelated')))
        self.assertIsNone(self.classify(dict(row, deleted_at=proof['end'] + 10)))
        self.assertIsNone(self.classify(dict(row, machine_name='CI FlClash UDP ')))

    def test_temporary_account_requires_lifecycle_and_exact_policy(self):
        name = OWNER + '的第1个FlClash设备'
        row = dict(owned=1, key=KEY, name=name, machine_name=name,
                   client_version='FlClash-UDP-v1', confirmed_at=1000, deleted_at=1020,
                   user_name=OWNER, user_deleted_at=1023, enabled=0, maximum=1,
                   expires=4597, quota=10 * 2**20)
        self.assertEqual(self.classify(row, 'local:9'), 'flclash-temporary')
        self.assertIsNone(self.classify(row))
        for changes in (dict(user_name='ci-flclash-user'), dict(user_deleted_at=None),
                        dict(user_deleted_at=1018), dict(user_deleted_at=9001),
                        dict(enabled=1), dict(maximum=3), dict(quota=1), dict(expires=None),
                        dict(expires=8320), dict(owned=0), dict(name='personal FlClash'),
                        dict(machine_name='Android'), dict(client_version='FlClash-UDP-v2')):
            self.assertIsNone(self.classify(dict(row, **changes), 'local:9'))
        # A lookalike account with a non-v4 identifier is not CI evidence.
        invalid = OWNER.replace('4def', '3def')
        name = invalid + '的第1个FlClash设备'
        self.assertIsNone(self.classify(dict(row, user_name=invalid, name=name, machine_name=name), 'local:9'))

    def test_incomplete_or_conflicting_history_is_never_a_match(self):
        proof = job('windows-monitor')
        row = device(proof, MACHINE, MACHINE)
        audit = events(row)
        now = proof['end'] + 1
        for invalid in ([], audit[1:], audit[::-1], audit + audit[:1],
                        [audit[0], ('local:5', 'device.confirmed', proof['start']), audit[2]],
                        [audit[0], audit[1], ('local:5', 'peer.delete', proof['end'])],
                        [(history.NATIVE, 'peer.assign', proof['start']), *audit[1:]],
                        [(history.NATIVE, 'peer.create', proof['start'] - 60), *audit[1:]]):
            self.assertIsNone(history.classify(row, invalid, now))
        self.assertIsNone(history.classify(row, audit, proof['end'] - 1))
        self.assertIsNone(history.classify(dict(row, deleted_at=None), audit, now))
        self.assertIsNone(history.classify(dict(row, owned=0), audit, now))
        self.assertIsNone(history.classify({}, audit, now))


if __name__ == '__main__':
    unittest.main()

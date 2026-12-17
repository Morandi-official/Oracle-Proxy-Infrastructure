"""Check production readback and enrollment gating with synthetic data only."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import inspect_readiness as check

REPORT = """PROJECT_FLCLASH_HYSTERIA2_CONSOLE=ACTIVE
FLCLASH_RELAY_INSPECT=ACTIVE
FLCLASH_CONTROL_FRESH=1
FLCLASH_BUDGET_BLOCKED=0
FLCLASH_FREE_IPV4=0
FLCLASH_RESERVED_ROWS=253
FLCLASH_RETIRED_ROWS=245
FLCLASH_IPV4_PREFIXES=24
FLCLASH_POLICY_SAMPLE=7/7
FLCLASH_RELAY_RESTARTS=0
FLCLASH_POLICY_RESTARTS=0
FLCLASH_CERT_VALID_24H=PASS
FLCLASH_PUBLIC_PIN=""" + 'f' * 64


class OracleReadinessTests(unittest.TestCase):
    def test_maintenance_is_not_a_read_only_request(self):
        for raw in ('{"operation":"preflight","request_id":"retire-rc38-observed-ci-two-20261109"}',
                    '{"operation":"deploy","request_id":"flclash-hysteria2-rollout","extra":1}'):
            with patch.object(Path, 'read_text', return_value=raw), self.assertRaises(ValueError):
                check.check_request()

    def test_missing_or_duplicate_evidence_cannot_pass(self):
        for line in REPORT.splitlines():
            for report in (REPORT.replace(line, ''), REPORT + '\n' + line):
                with self.subTest(field=line.split('=')[0]), self.assertRaises(ValueError):
                    check.validate(report)

    def test_incomplete_or_stale_evidence_fails(self):
        for old, new in [('7/7', '6/7'), ('7/7','0/0'), ('FRESH=1','FRESH=0'),
                         ('BLOCKED=0','BLOCKED=1'), ('RETIRED_ROWS=245','RETIRED_ROWS=254'),
                         ('ACTIVE','AVAILABLE'), ('f'*64,'f'*63), ('PASS', 'EXPIRED')]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                check.validate(REPORT.replace(old, new))
        ready = REPORT.replace('CONSOLE=ACTIVE', 'CONSOLE=READY')
        with self.assertRaises(ValueError):
            check.validate(ready)
        self.assertEqual(check.validate(ready, require_active=False), ('f'*64, 0))

    def test_low_capacity_never_grants_enrollment(self):
        with tempfile.TemporaryDirectory() as directory:
            for free, needed, expected in ((0, 1, False), (8, 1, False), (9, 1, True),
                                            (9, 2, False), (10, 2, True)):
                output, summary = [Path(directory)/f'{free}-{needed}-{name}' for name in ('out', 'summary')]
                with patch.dict(os.environ, GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary),
                                NEEDED_ADDRESSES=str(needed)):
                    check.publish(REPORT.replace('FREE_IPV4=0', f'FREE_IPV4={free}'))
                self.assertIn('can_enroll='+str(expected).lower(), output.read_text().splitlines())
                self.assertEqual('Degraded enrollment' in summary.read_text(), not expected)

    def test_profile_review_is_explicit_allowlisted_and_manual_only(self):
        from flclash_readback import summarize
        line = summarize(dict(observed_at=123, budget={'guard_blocked':False}, users=[], peers=[]), 123)
        report = REPORT + '\nFLCLASH_RELAY_REVISION=' + 'c'*40 + '\n' + line
        for event, enabled in (('schedule','true'), ('push','true'), ('workflow_dispatch','false'),
                               ('workflow_dispatch','true')):
            with patch.dict(os.environ, GITHUB_EVENT_NAME=event, PROFILE_REVIEW=enabled), patch('builtins.print') as log:
                check.validate(report)
                expected = event == 'workflow_dispatch' and enabled == 'true'
                self.assertEqual(any(c.args[0]==line for c in log.call_args_list), expected)
                if expected:
                    for changed in (report+'\n'+line, report+' unsafe', report.replace('WG_1H=HIDDEN','WG_1H=identifier')):
                        with self.assertRaises(ValueError):
                            check.validate(changed)

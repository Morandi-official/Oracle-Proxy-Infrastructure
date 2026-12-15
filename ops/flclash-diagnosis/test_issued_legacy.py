"""Guard the legacy workflow alias and prevent disposable peer enrollment."""
import os
from pathlib import Path
import re
import unittest
from unittest.mock import Mock, patch

import giant
import issued_profile
import private_relay
import throughput


class LegacyEnrollmentTest(unittest.TestCase):
    def test_legacy_callers_stop_before_login_or_enrollment(self):
        with (patch.dict(os.environ, GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted",
                         GITHUB_REF="refs/heads/main"), patch.object(issued_profile, "Admin") as login):
            admin = Mock()
            for module in (giant, private_relay, throughput):
                with self.subTest(module=module.__name__):
                    with self.assertRaisesRegex(RuntimeError, "DISPOSABLE_FLCLASH_ENROLLMENT_RETIRED"):
                        module.main(module.measure, quota_bytes=100)
                    with self.assertRaisesRegex(RuntimeError, "DISPOSABLE_FLCLASH_ENROLLMENT_RETIRED"):
                        with module.issued_profile(admin, "account"):
                            self.fail("legacy enrollment succeeded")
            login.assert_not_called()
            admin.api.assert_not_called()

    def test_manual_alias_only_forwards_to_current_workflow(self):
        path = Path(__file__).resolve().parents[2] / ".github/workflows/flclash-throughput-check.yml"
        workflow = path.read_text()
        self.assertEqual(re.findall(r"^  (\w+):", workflow.split("permissions:")[0], re.M),
                         ["workflow_dispatch"])
        self.assertIn("github.ref == 'refs/heads/main'", workflow)
        self.assertIn("trial: ${{ inputs.trial }}", workflow)
        self.assertEqual(re.findall(r"^ +uses: (.+)$", workflow, re.M),
                         ["./.github/workflows/flclash-095-performance.yml"])
        self.assertNotIn("steps:", workflow)
        self.assertNotIn("inherit", workflow)
        for key in ("ORACLE_CI_OPS_KEY", "ORACLE_CI_KNOWN_HOSTS",
                    "ORACLE_ADMIN_LOCAL_USERNAME", "ORACLE_ADMIN_LOCAL_PASSWORD"):
            self.assertIn(key + ": ${{ secrets." + key + " }}", workflow)

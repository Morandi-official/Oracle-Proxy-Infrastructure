"""Exercise real shell entry points against disposable CLI fixtures."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from endpoint_catalog import ROOT


class OracleInspection(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.log = self.folder/'calls'
        self.env = {**os.environ, 'PATH': str(self.folder)+':'+os.environ['PATH'],
                    'CALLS': str(self.log), 'GITHUB_REF': 'refs/heads/main', 'GITHUB_SHA': 'a'*40,
                    'GITHUB_REPOSITORY': 'example/project', 'GITHUB_EVENT_NAME': 'push',
                    'GITHUB_OUTPUT': str(self.folder/'outputs'), 'CI_KEY': 'fixture',
                    'KNOWN_HOSTS': 'fixture', 'RUNNER_TEMP': str(self.folder)}
        self.fixture('git', 'echo "$GITHUB_SHA"')
        self.fixture('sleep', 'exit 0')
        self.fixture('gh', 'echo "$GITHUB_SHA"')
        self.fixture('ssh', 'echo "${@: -1}" >> "$CALLS"; exit 2')

    def fixture(self, name, body):
        binary = self.folder/name
        binary.write_text('#!/bin/bash\n'+body+'\n')
        binary.chmod(0o700)

    def test_retry_probes_only_logs_and_rejects_invalid_revision(self):
        prefix = 'source ops/network/select_ssh_endpoint.sh; select_project_endpoint '
        for revision in ('deploy', 'bad sha'):
            result = subprocess.run(['bash','-c',prefix+'"'+revision+'" ssh'], cwd=ROOT, env=self.env)
            self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.log.exists())
        self.fixture('ssh', 'echo "${@: -1}" >> "$CALLS"; test "$(wc -l < "$CALLS")" -ge 3')
        subprocess.run(['bash','-c',prefix+'"$GITHUB_SHA" ssh'], cwd=ROOT, env=self.env, check=True)
        self.assertEqual(self.log.read_text().splitlines(), ['logs '+'a'*40]*3)

    def test_persistent_failure_is_visible_and_stale_run_cannot_issue(self):
        # Fixed fixtures avoid relying on the standing request or endpoint count.
        self.fixture('python3', 'case "$1" in -B) exit 0;; *) echo 192.0.2.1;; esac')
        command = ['bash', 'ops/network/inspect_oracle.sh']
        result = subprocess.run(command, cwd=ROOT, env=self.env, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.log.read_text().splitlines(), ['preflight '+'a'*40]*4)
        self.fixture('gh', 'echo '+ 'b'*40)
        subprocess.run(command, cwd=ROOT, env=self.env, check=True)
        self.assertEqual(Path(self.env['GITHUB_OUTPUT']).read_text(), 'superseded=true\n')
        self.assertFalse(list(self.folder.glob('oracle-inspect-*')))

import copy
import json
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from publish_candidate import (PRODUCT, REPO, TAG, manifest_changed, read_archive, validate_run,
                               validate_path_run, validate_manifest, validate_dotnet_runtime)


class PublicationBoundaries(unittest.TestCase):
    def test_only_changes_to_the_active_manifest_start_publication(self):
        # Use temporary Git trees so the path filter is exercised without
        # requiring a full repository history or any commits.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / 'ops/distribution/candidate.json'
            manifest.parent.mkdir(parents=True)

            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, text=True).strip()

            def tree():
                git('add', '.')
                return git('write-tree')

            git('init', '--quiet')
            before = tree()
            manifest.write_text('{}')
            added = tree()
            self.assertTrue(manifest_changed(before, added, manifest))
            manifest.with_name('flclash_live_probe.py').write_text('# probe')
            self.assertFalse(manifest_changed(added, tree(), manifest))
            manifest.write_text('{"new": true}')
            updated = tree()
            self.assertTrue(manifest_changed(added, updated, manifest))
            self.assertFalse(manifest_changed(updated, before, manifest))
            self.assertFalse(manifest_changed('0' * 40, updated, manifest))
            with self.assertRaises(ValueError):
                manifest_changed('HEAD', updated, manifest)

    def runtime_metadata(self):
        sdk = json.loads((PRODUCT / 'global.json').read_text())['sdk']['version']
        runtime = ET.parse(PRODUCT / 'Directory.Build.props').findtext('.//RuntimeFrameworkVersion')
        return {'dotnet_sdk': sdk, 'dotnet_runtime': {
            'target_framework': 'net10.0', 'deployment': 'self-contained',
            'version': runtime, 'runtimeconfig_sha256': 'a'*64,
            'included_frameworks': [
                {'name': 'Microsoft.NETCore.App', 'version': runtime},
                {'name': 'Microsoft.WindowsDesktop.App', 'version': runtime}]}}

    def test_runtime_metadata_requires_actual_exact_sdk_and_runtime(self):
        metadata = self.runtime_metadata()
        validate_dotnet_runtime(metadata)
        reversed_frameworks = copy.deepcopy(metadata)
        reversed_frameworks['dotnet_runtime']['included_frameworks'].reverse()
        validate_dotnet_runtime(reversed_frameworks)
        for sdk in (None, '8.0.426', '10.0.403', '10.0.404', '10.0.999', '10.0.405-preview.1'):
            candidate = copy.deepcopy(metadata); candidate['dotnet_sdk'] = sdk
            with self.subTest(sdk=sdk), self.assertRaises(ValueError):
                validate_dotnet_runtime(candidate)
        for runtime in (None, {}, '10.0.14', {'target_framework': 'net10.0'}):
            candidate = copy.deepcopy(metadata); candidate['dotnet_runtime'] = runtime
            with self.subTest(runtime=runtime), self.assertRaises(ValueError):
                validate_dotnet_runtime(candidate)
        for field, value in [('target_framework', 'net8.0'), ('deployment', 'framework-dependent'),
                             ('version', '8.0.32'), ('version', '10.0.14'), ('version', '10.0.15'),
                             ('version', '10.0.999'),
                             ('runtimeconfig_sha256', 'A'*64), ('runtimeconfig_sha256', 'a'*63),
                             ('runtimeconfig_sha256', None)]:
            candidate = copy.deepcopy(metadata); candidate['dotnet_runtime'][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                validate_dotnet_runtime(candidate)
        candidate = copy.deepcopy(metadata)
        candidate['dotnet_runtime']['frameworks'] = candidate['dotnet_runtime']['included_frameworks']
        with self.assertRaises(ValueError): validate_dotnet_runtime(candidate)

    def test_runtime_metadata_rejects_missing_duplicate_wrong_or_shared_frameworks(self):
        valid = self.runtime_metadata()
        frameworks = valid['dotnet_runtime']['included_frameworks']
        runtime = valid['dotnet_runtime']['version']
        variants = [None, {}, [], frameworks[:1], frameworks*2, [frameworks[0], frameworks[0]],
                    [frameworks[0], {'name': 'Microsoft.AspNetCore.App', 'version': runtime}],
                    [frameworks[0], {'name': 'Microsoft.WindowsDesktop.App', 'version': '10.0.13'}],
                    [frameworks[0], {'name': 'Microsoft.WindowsDesktop.App', 'version': runtime, 'rollForward': 'LatestPatch'}],
                    [frameworks[0], 'Microsoft.WindowsDesktop.App/' + runtime],
                    [frameworks[0], {'name': ['Microsoft.WindowsDesktop.App'], 'version': runtime}]]
        for value in variants:
            candidate = copy.deepcopy(valid); candidate['dotnet_runtime']['included_frameworks'] = value
            with self.subTest(frameworks=value), self.assertRaises(ValueError):
                validate_dotnet_runtime(candidate)

    def test_manifest_requires_two_distinct_exact_artifacts_and_wireguard_source(self):
        self.assertEqual(TAG, 'wireguard-windows-v0.2.2')
        manifest={'version':'0.2.2','run_id':42,'uu_path_run_id':43,'source_revision':'a'*40,
                  'artifacts':[{'id':1,'sha256':'b'*64},{'id':2,'sha256':'c'*64}]}
        validate_manifest(manifest)
        variants=[dict(manifest,artifacts=[]),dict(manifest,artifacts=manifest['artifacts'][:1]),
                  dict(manifest,artifacts=manifest['artifacts']*2),dict(manifest,artifacts=[manifest['artifacts'][0]]*2),
                  dict(manifest,source_revision='main'),dict(manifest,run_id=True),dict(manifest,version='0.3.0-rc47'),
                  dict(manifest,uu_path_run_id=None),dict(manifest,uu_path_run_id=True),dict(manifest,uu_path_run_id=0),
                  dict(manifest,uu_path_run_id=42),dict(manifest,workflow_override='untrusted')]
        missing=copy.deepcopy(manifest);del missing['uu_path_run_id'];variants.append(missing)
        for field,value in [('id','1'),('id',0),('sha256','b'*63),('sha256','untrusted/path')]:
            candidate=copy.deepcopy(manifest);candidate['artifacts'][0][field]=value;variants.append(candidate)
        for candidate in variants:
            with self.subTest(candidate=candidate),self.assertRaises(ValueError):validate_manifest(candidate)
    def test_requires_exact_accepted_main_push_and_repository(self):
        manifest={'run_id':42,'source_revision':'a'*40}
        run={'id':42,'head_sha':'a'*40,'head_branch':'main','event':'push','status':'completed',
             'conclusion':'success','path':'.github/workflows/windows-product-candidate.yml',
             'head_repository':{'full_name':REPO}}
        validate_run(run,manifest)
        for field,value in [('id',43),('head_sha','b'*40),('head_branch','untrusted'),('event','pull_request'),
                            ('status','in_progress'),('conclusion','failure'),('path','.github/workflows/other.yml'),
                            ('head_repository',{'full_name':'attacker/repo'})]:
            candidate=copy.deepcopy(run);candidate[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError): validate_run(candidate,manifest)
    def test_requires_same_source_successful_main_native_path_protection_run(self):
        manifest={'uu_path_run_id':43,'source_revision':'a'*40}
        run={'id':43,'head_sha':'a'*40,'head_branch':'main','event':'push','status':'completed',
             'conclusion':'success','path':'.github/workflows/windows-uu-path-protection.yml',
             'head_repository':{'full_name':REPO}}
        validate_path_run(run,manifest)
        for field,value in [('id',42),('head_sha','b'*40),('head_branch','untrusted'),('event','pull_request'),
                            ('status','in_progress'),('conclusion','failure'),('conclusion','skipped'),
                            ('path','.github/workflows/windows-product-candidate.yml'),
                            ('head_repository',{'full_name':'attacker/repo'})]:
            candidate=copy.deepcopy(run);candidate[field]=value
            with self.subTest(field=field,value=value),self.assertRaises(ValueError): validate_path_run(candidate,manifest)
    def test_flat_allowlist_rejects_executable_traversal_and_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);out=root/'out';out.mkdir();archive=root/'outer.zip'
            for name in ('../outside','payload.exe','sub/BUILD.json'):
                with zipfile.ZipFile(archive,'w') as bundle: bundle.writestr(name,b'untrusted')
                with self.subTest(name=name),self.assertRaises(ValueError):read_archive(archive,out,'candidate')
            with zipfile.ZipFile(archive,'w') as bundle:
                entry=zipfile.ZipInfo('BUILD.json');entry.external_attr=(0o120777<<16);bundle.writestr(entry,'/etc/passwd')
            with self.assertRaises(ValueError):read_archive(archive,out,'candidate')
    def test_exact_setup_is_allowed_but_unrelated_executables_are_not(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);out=root/'out';out.mkdir();archive=root/'outer.zip'
            with zipfile.ZipFile(archive,'w') as bundle:bundle.writestr('candidate-setup.exe',b'MZfixture')
            read_archive(archive,out,'candidate')
            self.assertEqual((out/'candidate-setup.exe').read_bytes(),b'MZfixture')
            with zipfile.ZipFile(archive,'w') as bundle:bundle.writestr('other-setup.exe',b'MZfixture')
            with self.assertRaises(ValueError):read_archive(archive,out,'candidate')

    def test_source_and_payload_metadata_must_match(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);out=root/'out';out.mkdir();archive=root/'outer.zip'
            with zipfile.ZipFile(archive,'w') as bundle:bundle.writestr('BUILD.json','{"version":"rc6"}')
            read_archive(archive,out,'candidate')
            read_archive(archive,out,'candidate')
            with zipfile.ZipFile(archive,'w') as bundle:bundle.writestr('BUILD.json','{"version":"untrusted"}')
            with self.assertRaises(ValueError):read_archive(archive,out,'candidate')


if __name__=='__main__':unittest.main()


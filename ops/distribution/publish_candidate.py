"""Promote only pinned, accepted native WireGuard artifacts to a draft-first prerelease.

Runs downloaded archives through hashing/metadata checks, never executes them.
No Oracle credentials are needed. Publishing is restricted to this repo's main.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

REPO = 'Morandi-official/Oracle-Proxy-Infrastructure'
VERSION = '0.2.2'
TAG = 'wireguard-windows-v' + VERSION
MANIFEST = Path(__file__).with_name('windows-wireguard-' + VERSION + '.json')
PRODUCT = Path(__file__).resolve().parents[2] / 'clients/windows/product'


def manifest_changed(before, after, manifest=MANIFEST):
    """Compare the entire push or PR, including multi-commit changes."""
    if not all(re.fullmatch(r'[a-f0-9]{40}', sha) for sha in (before, after)):
        raise ValueError('EXACT_MANIFEST_COMPARISON_COMMITS_REQUIRED')
    if before == '0' * 40:
        return False  # A new branch has no trusted base for publication.
    changed = subprocess.check_output(
        ['git', 'diff', '--name-only', '--relative', '--diff-filter=AM', '--no-renames',
         before, after, '--', manifest.name], cwd=manifest.parent, text=True)
    return changed.strip() == manifest.name


def gh(*args, output=None):
    return subprocess.run(['gh', *map(str,args)], check=True, stdout=output or subprocess.PIPE,
                          stderr=subprocess.DEVNULL).stdout


def api(path): return json.loads(gh('api',f'repos/{REPO}/{path}'))


def validate_manifest(manifest):
    artifacts=manifest.get('artifacts')
    if (set(manifest)!={'version','run_id','uu_path_run_id','source_revision','artifacts'} or
        manifest.get('version')!=VERSION or
        type(manifest.get('run_id')) is not int or manifest['run_id']<=0 or
        type(manifest.get('uu_path_run_id')) is not int or manifest['uu_path_run_id']<=0 or
        manifest['uu_path_run_id']==manifest['run_id'] or
        not re.fullmatch(r'[a-f0-9]{40}',str(manifest.get('source_revision',''))) or
        not isinstance(artifacts,list) or len(artifacts)!=2):
        raise ValueError('COMPLETE_PINNED_WIREGUARD_MANIFEST_REQUIRED')
    ids=[]
    for item in artifacts:
        if (not isinstance(item,dict) or type(item.get('id')) is not int or item['id']<=0 or
            not re.fullmatch(r'[a-f0-9]{64}',str(item.get('sha256','')))):
            raise ValueError('EXACT_ARTIFACT_ID_AND_DIGEST_REQUIRED')
        ids.append(item['id'])
    if len(set(ids))!=2: raise ValueError('DISTINCT_SOURCE_AND_CLIENT_ARTIFACTS_REQUIRED')


def validate_run(run, manifest):
    if not (run.get('id')==manifest['run_id'] and run.get('head_sha')==manifest['source_revision'] and
            run.get('head_branch')=='main' and run.get('event')=='push' and
            run.get('status')=='completed' and run.get('conclusion')=='success' and
            run.get('path')=='.github/workflows/windows-product-candidate.yml' and
            run.get('head_repository',{}).get('full_name')==REPO):
        raise ValueError('ACCEPTED_MAIN_WORKFLOW_REQUIRED')


def validate_path_run(run, manifest):
    if not (run.get('id')==manifest['uu_path_run_id'] and run.get('head_sha')==manifest['source_revision'] and
            run.get('head_branch')=='main' and run.get('event')=='push' and
            run.get('status')=='completed' and run.get('conclusion')=='success' and
            run.get('path')=='.github/workflows/windows-uu-path-protection.yml' and
            run.get('head_repository',{}).get('full_name')==REPO):
        raise ValueError('ACCEPTED_MAIN_NATIVE_PATH_PROTECTION_WORKFLOW_REQUIRED')


def release_pins():
    # Read only data from the checked-out repository. Never take expected
    # versions or execute version-checking code from a downloaded artifact.
    sdk = json.loads((PRODUCT / 'global.json').read_text(encoding='utf-8'))['sdk']
    props = ET.parse(PRODUCT / 'Directory.Build.props').getroot()
    pins = {}
    for name in ('RuntimeFrameworkVersion', 'OracleDotNetPackageVersion', 'TargetLatestRuntimePatch'):
        values = list(props.iter(name))
        if len(values) != 1 or values[0].attrib:
            raise ValueError('UNCONDITIONAL_RELEASE_RUNTIME_PINS_REQUIRED')
        pins[name] = values[0].text
    runtime = pins['RuntimeFrameworkVersion']
    if (sdk.get('rollForward') != 'disable' or sdk.get('allowPrerelease') is not False or
            not re.fullmatch(r'10\.0\.[0-9]{3}', sdk.get('version') or '') or
            not re.fullmatch(r'10\.0\.[0-9]+', runtime or '') or
            pins['OracleDotNetPackageVersion'] != runtime or pins['TargetLatestRuntimePatch'] != 'false'):
        raise ValueError('EXACT_STABLE_DOTNET_RELEASE_PINS_REQUIRED')
    return sdk['version'], runtime


def validate_dotnet_runtime(metadata):
    """Require the actual published self-contained runtime attestation.

    package-candidate.py creates this section from the MSBuild-selected runtime
    config after exact SDK verification. The outer accepted-artifact digest binds
    it to the tested payload; a requested TargetFramework alone is not evidence.
    """
    expected_sdk, expected_runtime = release_pins()
    runtime = metadata.get('dotnet_runtime')
    expected_keys = {'target_framework', 'deployment', 'version',
                     'included_frameworks', 'runtimeconfig_sha256'}
    if (metadata.get('dotnet_sdk') != expected_sdk or
            not isinstance(runtime, dict) or set(runtime) != expected_keys or
            runtime.get('target_framework') != 'net10.0' or
            runtime.get('deployment') != 'self-contained' or
            runtime.get('version') != expected_runtime or
            not isinstance(runtime.get('runtimeconfig_sha256'), str) or
            not re.fullmatch(r'[a-f0-9]{64}', runtime['runtimeconfig_sha256'])):
        raise ValueError('ACCEPTED_RC22_DOTNET_RUNTIME_METADATA_REQUIRED')
    frameworks = runtime.get('included_frameworks')
    if (not isinstance(frameworks, list) or len(frameworks) != 2 or
            any(not isinstance(item, dict) or set(item) != {'name', 'version'} or
                not isinstance(item.get('name'), str) or
                item.get('version') != expected_runtime for item in frameworks) or
            {item.get('name') for item in frameworks} !=
            {'Microsoft.NETCore.App', 'Microsoft.WindowsDesktop.App'}):
        raise ValueError('EXACT_SELF_CONTAINED_CORE_AND_DESKTOP_RUNTIME_REQUIRED')


def digest(path):
    with path.open('rb') as stream: return hashlib.file_digest(stream,'sha256').hexdigest()


def read_archive(archive, output, expected_prefix):
    with zipfile.ZipFile(archive) as bundle:
        names=bundle.namelist()
        allowed={expected_prefix+'.zip',expected_prefix+'-source.zip',expected_prefix+'-setup.exe','SHA256SUMS.txt','BUILD.json'}
        if len(set(names))!=len(names) or not set(names)<=allowed: raise ValueError('ARTIFACT_CONTENTS_REJECTED')
        for entry in bundle.infolist():
            if entry.file_size>512*1024*1024 or entry.is_dir() or (entry.external_attr>>16)&0o170000==0o120000:
                raise ValueError('ARTIFACT_ENTRY_REJECTED')
            # All entries are exact flat allowlisted names. Never extract paths.
            destination=output/entry.filename
            if destination.exists():
                if entry.file_size>32768 or destination.read_bytes()!=bundle.read(entry):
                    raise ValueError('ARTIFACT_METADATA_MISMATCH')
                continue
            with bundle.open(entry) as source, destination.open('xb') as target:
                import shutil
                shutil.copyfileobj(source,target,1024*1024)


def main():
    if sys.argv[1:] == ['--manifest-change']:
        changed = manifest_changed(os.environ['BASE_SHA'], os.environ['GITHUB_SHA'])
        print('changed=' + str(changed).lower())
        return
    if sys.argv[1:] not in (['--check'],['--publish']): raise ValueError('INVALID_ARGUMENTS')
    manifest=json.loads(MANIFEST.read_text())
    validate_manifest(manifest)
    validate_run(api(f"actions/runs/{manifest['run_id']}"),manifest)
    validate_path_run(api(f"actions/runs/{manifest['uu_path_run_id']}"),manifest)
    for artifact in manifest['artifacts']:
        value=api(f"actions/artifacts/{artifact['id']}")
        if (value.get('expired') is not False or value.get('digest')!='sha256:'+artifact['sha256'] or
            value.get('workflow_run',{}).get('id')!=manifest['run_id'] or
            value.get('workflow_run',{}).get('head_sha')!=manifest['source_revision']):
            raise ValueError('PINNED_ARTIFACT_REQUIRED')
    if sys.argv[1]=='--check': print('PINNED_ACCEPTED_MAIN_ARTIFACTS=PASS');return
    if (os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('GITHUB_REF')!='refs/heads/main' or
        os.environ.get('GITHUB_REPOSITORY')!=REPO): raise ValueError('MAIN_PUBLICATION_REQUIRED')
    prefix='Proxy-'+manifest['version']+'-win-x64-'+manifest['source_revision'][:12]
    with tempfile.TemporaryDirectory(prefix='oracle-candidate-release-') as temporary:
        root=Path(temporary);assets=root/'assets';assets.mkdir()
        for index,artifact in enumerate(manifest['artifacts']):
            archive=root/f'artifact-{index}.zip'
            with archive.open('xb') as stream:
                gh('api',f"repos/{REPO}/actions/artifacts/{artifact['id']}/zip",output=stream)
            if digest(archive)!=artifact['sha256']: raise ValueError('ARTIFACT_DIGEST_MISMATCH')
            read_archive(archive,assets,prefix)
        expected={prefix+'.zip',prefix+'-source.zip',prefix+'-setup.exe','SHA256SUMS.txt','BUILD.json'}
        if {p.name for p in assets.iterdir()}!=expected: raise ValueError('COMPLETE_SOURCE_AND_PAYLOAD_REQUIRED')
        metadata=json.loads((assets/'BUILD.json').read_text())
        if not (metadata.get('version')==manifest['version'] and metadata.get('source_revision')==manifest['source_revision'] and
                metadata.get('real_oracle_acceptance_passed') is True and metadata.get('publisher_signed') is False and
                metadata.get('channel')=='unsigned-acceptance-candidate' and str(metadata.get('workflow_run'))==str(manifest['run_id'])):
            raise ValueError('CANDIDATE_ATTESTATION_REJECTED')
        validate_dotnet_runtime(metadata)
        sums={line.split('  ',1)[1]:line.split('  ',1)[0] for line in (assets/'SHA256SUMS.txt').read_text().splitlines()}
        if set(sums)!={prefix+'.zip',prefix+'-source.zip',prefix+'-setup.exe'}: raise ValueError('CHECKSUM_SET_REJECTED')
        for name,value in sums.items():
            if digest(assets/name)!=value: raise ValueError('PAYLOAD_OR_SOURCE_DIGEST_MISMATCH')
        installer=metadata.get('installer',{})
        if (installer.get('filename')!=prefix+'-setup.exe' or installer.get('publisher_signed') is not False or
                installer.get('sha256')!=digest(assets/(prefix+'-setup.exe')) or
                not re.fullmatch(r'[a-f0-9]{64}',str(installer.get('compiler_sha256','')))):
            raise ValueError('ACCEPTED_INSTALLER_METADATA_REQUIRED')
        notes=root/'notes.md'
        notes.write_text(MANIFEST.with_name(MANIFEST.stem+'-notes.md').read_text(encoding='utf-8')+
                         f"\n构建提交：`{manifest['source_revision']}`；[完整云端验收记录](https://github.com/{REPO}/actions/runs/{manifest['run_id']})。配套源码、SHA256SUMS.txt 和 BUILD.json 随包发布。\n",encoding='utf-8')
        tag=TAG
        if api('git/matching-refs/tags/'+tag): raise ValueError('EXISTING_WIREGUARD_TAG_REQUIRES_REVIEW')
        request=root/'draft.json'
        request.write_text(json.dumps({'tag_name':tag,'target_commitish':manifest['source_revision'],
            'name':'Proxy '+manifest['version']+' · WireGuard · Windows x64','draft':True,
            'prerelease':True,'body':notes.read_text()}))
        release=json.loads(gh('api','--method','POST',f'repos/{REPO}/releases','--input',request))
        release_id=release['id']
        gh('release','upload',tag,'--repo',REPO,*[assets/name for name in sorted(expected)])
        release=api(f'releases/{release_id}')
        actual={asset['name']:asset for asset in release['assets']}
        if set(actual)!=expected or release.get('draft') is not True or release.get('prerelease') is not True:
            raise ValueError('DRAFT_ASSETS_REJECTED')
        for name in expected:
            if actual[name].get('digest')!='sha256:'+digest(assets/name) or actual[name]['size']!=(assets/name).stat().st_size:
                raise ValueError('UPLOADED_ASSET_DIGEST_MISMATCH')
        request.write_text(json.dumps({'draft':False,'prerelease':True}))
        gh('api','--method','PATCH',f'repos/{REPO}/releases/{release_id}','--input',request)
        print('CANDIDATE_PRERELEASE=https://github.com/'+REPO+'/releases/tag/'+tag)


if __name__=='__main__': main()


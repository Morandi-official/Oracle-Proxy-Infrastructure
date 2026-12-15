"""Build the FlClash v0.9.5 proxy core for headless, disposable runners only.

Flutter normally starts these two listeners itself. The test binary reads
their settings from the issued profile instead. No transport code changes.
"""
import hashlib
import os
from pathlib import Path
import subprocess


REVISION = 'fea29264f541cba170bb8b7dda84697aa1dbcc3b'
EXECUTOR_HASH = 'e69d551ea4bb90abb64637fa0d5a6890b59f65c03d9b002e7b28e8b40b10758f'


def enable_listeners(source):
    source = source.replace(b'\r\n', b'\n')
    if hashlib.sha256(source).hexdigest() != EXECUTOR_HASH:
        raise ValueError('UNEXPECTED_FLCLASH_EXECUTOR')
    for call in (b'updateListeners(cfg.General, cfg.Listeners, force)', b'updateTun(cfg.General)'):
        marker = b'\t//' + call
        if source.count(marker) != 1:
            raise ValueError('UNEXPECTED_FLCLASH_LISTENER')
        source = source.replace(marker, b'\t' + call)
    return source


def build():
    root = Path('stock-core').absolute()
    if root.is_symlink() or not (root / '.git').is_dir():
        raise ValueError('EXPECTED_PINNED_CORE_CHECKOUT')
    actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
    if actual != REVISION:
        raise ValueError('UNREVIEWED_FLCLASH_CORE')
    subprocess.run(['git', 'diff', '--exit-code', '--quiet', 'HEAD'], cwd=root, check=True)
    executor = root / 'hub/executor/executor.go'
    original = executor.read_bytes()
    target = Path(os.environ['RUNNER_TEMP']) / ('core-095.exe' if os.name == 'nt' else 'core-095')
    try:
        executor.write_bytes(enable_listeners(original))
        subprocess.run(['go', 'build', '-buildvcs=false', '-mod=readonly', '-trimpath',
                        '-ldflags=-w -s -X github.com/metacubex/mihomo/constant.Version=v1.19.34',
                        '-tags', 'with_gvisor', '-o', str(target), '.'],
                       env=dict(os.environ, CGO_ENABLED='0', GOTOOLCHAIN='local'), cwd=root, check=True)
    finally:
        executor.write_bytes(original)
    version = subprocess.check_output([str(target), '-v'], text=True)
    if 'v1.19.34' not in version or 'with_gvisor' not in version:
        raise ValueError('FLCLASH_BUILD_FLAGS_MISMATCH')
    print('FLCLASH_095_HEADLESS_CORE=' + actual, flush=True)


if __name__ == '__main__':
    build()

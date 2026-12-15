"""Prepare the pinned HY2 core for a relay build without editing GOMODCACHE.

HY2 v2.7.1 can close a QUIC connection when a forwarding callback returns
false, but doesn't expose its connection to a policy check on an idle session.
The extra hook only registers a connection-specific close function.
"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys


MODULE = 'github.com/apernet/hysteria/core/v2'
SERVER_HASH = 'f9126cfb8a1d13cf837ab4c2055389753e52889025783003b03cd9d2cdae425d'
ANCHOR = 'tl.LogOnlineState(id, true)'
HOOK = """
				if listener, ok := tl.(interface{ OnSessionDenied(string, func()) }); ok {
					listener.OnSessionDenied(id, func() {
						_ = h.conn.CloseWithError(closeErrCodeTrafficLimitReached, "")
					})
				}"""


def prepare(directory):
    directory.mkdir(mode=0o700)
    module = json.loads(subprocess.check_output(['go', 'mod', 'download', '-json', MODULE]))
    if module['Version'] != 'v2.7.1' or module['Path'] != MODULE or module.get('Replace'):
        raise ValueError('Unexpected HY2 module')
    subprocess.run(['go', 'mod', 'verify'], check=True)
    # Go disallows -overlay in the module cache. Use a build-only modfile and
    # a disposable copy instead. go.mod and go.sum stay pinned in the repo.
    source = Path(module['Dir'])
    target = directory / 'core'
    shutil.copytree(source, target)
    server = target / 'server' / 'server.go'
    data = server.read_bytes()
    if hashlib.sha256(data).hexdigest() != SERVER_HASH or data.count(ANCHOR.encode()) != 1:
        raise ValueError('Unexpected HY2 session setup')
    server.chmod(0o600)
    server.write_bytes(data.replace(ANCHOR.encode(), (ANCHOR + HOOK).encode()))
    mod = directory / 'relay.mod'
    shutil.copyfile('go.sum', mod.with_suffix('.sum'))
    mod.write_text(Path('go.mod').read_text() + f'\nreplace {MODULE} => {json.dumps(str(target))}\n')


if __name__ == '__main__':
    prepare(Path(sys.argv[1]).resolve())

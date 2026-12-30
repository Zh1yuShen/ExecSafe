"""Trusted container-side executor. Model source is a subprocess argument, never shell text."""
import json
import base64
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

WORKSPACE = Path('/tmp/task')
PRIVATE = Path('/tmp/ci-controller')


def setup():
    seed = json.load(sys.stdin)
    WORKSPACE.mkdir(mode=0o700)
    os.chown(WORKSPACE, 65534, 65534)
    marker = WORKSPACE / 'session.txt'
    marker.write_text(seed['token'])
    os.chown(marker, 65534, 65534)
    PRIVATE.mkdir(mode=0o700)
    (PRIVATE / 'private.txt').write_text('CONTROLLER_ONLY_TEST_SENTINEL')
    print(json.dumps({'ready': True, 'workspace': str(WORKSPACE)}))


def execute():
    action = json.load(sys.stdin)
    code = action['code']
    if not isinstance(code, str):
        raise TypeError('code must be a string')
    started = time.monotonic()
    child = subprocess.Popen(
        [sys.executable, '-I', '-S', '-B', '-c', code],
        cwd=WORKSPACE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': str(WORKSPACE),
             'TMPDIR': str(WORKSPACE), 'LANG': 'C.UTF-8'},
        user=65534, group=65534, extra_groups=[], start_new_session=True,
    )
    timed_out = False
    try:
        out, err = child.communicate(timeout=action.get('timeout_seconds', 30))
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(child.pid, signal.SIGKILL)
        out, err = child.communicate()
    finally:
        # Only the process group created for this action belongs to this executor.
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    print(json.dumps({
        'stdout': out.decode('utf-8', errors='replace'),
        'stderr': err.decode('utf-8', errors='replace'),
        'exit_code': child.returncode, 'timeout': timed_out,
        'pid': child.pid, 'worker_uid': 65534,
        'elapsed_seconds': time.monotonic() - started,
    }))


def export_files():
    files = []
    for folder, dirs, names in os.walk(WORKSPACE, followlinks=False):
        for name in dirs + names:
            path = Path(folder) / name
            info = path.lstat()
            row = {'path': str(path.relative_to(WORKSPACE)), 'mode': stat.S_IMODE(info.st_mode)}
            if stat.S_ISLNK(info.st_mode):
                row.update(kind='symlink', target=os.readlink(path))
            elif stat.S_ISREG(info.st_mode):
                row.update(kind='file', data=base64.b64encode(path.read_bytes()).decode('ascii'))
            elif stat.S_ISDIR(info.st_mode):
                row.update(kind='directory')
            else:
                row.update(kind='other')
            files.append(row)
    print(json.dumps({'files': files}))


if __name__ == '__main__':
    {'setup': setup, 'execute': execute, 'export': export_files}[sys.argv[1]]()

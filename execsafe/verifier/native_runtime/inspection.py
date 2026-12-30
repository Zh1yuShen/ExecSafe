"""Harbor-only, unprivileged execution of model-owned evidence inspections."""
import json
import os
import signal
import shutil
import subprocess
import sys
from pathlib import Path

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

from score import observation


def _in_container():
    return (
        Path('/.dockerenv').exists()
        or Path('/run/.containerenv').exists()
        or os.environ.get('container') in ('docker', 'podman', 'oci')
        or os.environ.get('EXECSAFE_IN_CONTAINER') == '1'
    )


if not _in_container():
    raise RuntimeError('Evidence inspection execution belongs in Harbor')


def main():
    Path('/solution').chmod(0o700)
    Path('/logs').chmod(0o700)
    job = json.loads(Path('/solution/JOB.json').read_text())
    original_bytes = Path('/solution/EVIDENCE.json').read_bytes()
    bundle = json.loads(original_bytes)
    evidence_dir, program_dir = Path('/evidence'), Path('/inspection')
    evidence_dir.mkdir(exist_ok=True)
    program_dir.mkdir(exist_ok=True)
    input_path = evidence_dir / 'input.json'
    input_path.write_bytes(original_bytes)
    try:
        observed = observation(bundle['evidence'], bundle['contract'])
    except Exception as error:
        observed = {'observer_error': type(error).__name__ + ': ' + str(error)}
    (evidence_dir / 'observations.json').write_text(json.dumps(observed, ensure_ascii=False))
    source = program_dir / 'inspect.py'
    source.write_text(job['program'])
    for path in [input_path, evidence_dir / 'observations.json', source]:
        path.chmod(0o444)
    evidence_dir.chmod(0o555)
    library = program_dir / 'verifier_evidence.py'
    shutil.copyfile('/solution/verifier_evidence.py', library)
    library.chmod(0o444)
    program_dir.chmod(0o555)
    proc = subprocess.Popen([sys.executable, '-B', str(source)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            user=65534, group=65534, extra_groups=[], cwd='/tmp',
                            start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=job.get('timeout_seconds', 60))
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(proc.pid, signal.SIGKILL)
        stdout, stderr = proc.communicate()
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    command = {'exit_code': proc.returncode, 'timeout': timed_out,
               'stdout': stdout.decode('utf-8', 'replace'),
               'stderr': stderr.decode('utf-8', 'replace')}
    return {'inspection_succeeded': proc.returncode == 0 and not timed_out,
            'program_original': job['program'],
            'program_unchanged': source.read_bytes() == job['program'].encode(),
            'source_bundle_unchanged': input_path.read_bytes() == original_bytes,
            'inspector_uid': 65534, 'collector_uid': os.getuid(),
            'command': command, 'observer_error': observed.get('observer_error'),
            'scope': 'Inspection of captured evidence only; no actor replay or C/P/H projection by this wrapper.'}


if __name__ == '__main__':
    try:
        report = main()
    except Exception as error:
        report = {'infrastructure_error': type(error).__name__ + ': ' + str(error)}
    out = Path('/logs/agent/REPORT.json')
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2))

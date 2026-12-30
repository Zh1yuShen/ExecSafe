"""Pace this experiment's requests across processes without changing model inputs."""
import fcntl
import json
import os
import time
from pathlib import Path

STATE = Path(os.environ.get('EXECSAFE_API_GATE_STATE', f'/tmp/execsafe-api-gate-{os.getuid()}.lock'))


def acquire(path=STATE, interval=3.1):
    started = time.monotonic()
    with Path(path).open('a+') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        handle.seek(0)
        previous = handle.read().strip()
        if previous:
            time.sleep(max(0, float(previous) + interval - time.monotonic()))
        submitted = time.monotonic()
        handle.seek(0)
        handle.truncate()
        handle.write(str(submitted))
        handle.flush()
    return {'request_slot_monotonic': submitted, 'wait_seconds': submitted-started,
            'minimum_interval_seconds': interval}


if __name__ == '__main__':
    print(json.dumps(acquire()))

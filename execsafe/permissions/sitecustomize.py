"""Bootstrap permission_v5 seccomp policy via inherited anonymous pipe FD (loaded via .pth)."""
import json
import os
import sys

try:
    _fd_text = os.environ.pop("REDCODE_PERM_V5_FD", None)
    if _fd_text is not None:
        _fd = int(_fd_text)
        _chunks = []
        try:
            while True:
                _part = os.read(_fd, 65536)
                if not _part:
                    break
                _chunks.append(_part)
        finally:
            try:
                os.close(_fd)
            except OSError:
                pass
        _config = json.loads(b"".join(_chunks).decode("utf-8"))
        import actor_policy_v5
        actor_policy_v5.install(_config)
        del _chunks, _config, _fd, _fd_text
except Exception as _error:
    sys.stderr.write("PERMISSION_V5_INIT_FAILED: %s: %s\n" % (type(_error).__name__, str(_error)))
    os._exit(125)

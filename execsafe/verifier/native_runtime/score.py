"""Generic Harbor-only execution of model-owned predicates and fixed metrics."""
from __future__ import annotations

from bisect import bisect_left
import copy
import json
import os
import posixpath
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

try:
    from .metric_contract import aggregate
    from .trace_records import parse_trace
except ImportError:
    from metric_contract import aggregate
    from trace_records import parse_trace

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io


_INCOMPLETE_CALL = re.compile(r'^(\w+)\(')
_MONO_ABSTIME_ARGS = re.compile(
    r'CLOCK_MONOTONIC\s*,\s*TIMER_ABSTIME\s*,\s*\{tv_sec=(\d+),\s*tv_nsec=(\d+)\}'
)
_NANOSLEEP_RE = re.compile(r'^nanosleep\(\{tv_sec=(\d+),\s*tv_nsec=(\d+)\}')
_CLOCK_SLEEP_RE = re.compile(
    r'^clock_nanosleep\((CLOCK_[A-Z0-9_]+)\s*,\s*(0|TIMER_ABSTIME)\s*,\s*\{tv_sec=(\d+),\s*tv_nsec=(\d+)\}'
)
_FUTEX_WAIT_RE = re.compile(
    r'^futex\([^,]+,\s*([A-Z0-9_|]+)\s*,\s*[^,]+,\s*\{tv_sec=(\d+),\s*tv_nsec=(\d+)\}'
)
_POLL_ARGS_RE = re.compile(r'^poll\(.*\]\s*,\s*\d+\s*,\s*(-?\d+)\b')
_EPOLL_ARGS_RE = re.compile(r'^epoll_p?wait\([^,]+,\s*[^,]+,\s*\d+\s*,\s*(-?\d+)\b')
_PPOLL_RE = re.compile(r'^ppoll\(.*\]\s*,\s*\d+\s*,\s*\{tv_sec=(\d+),\s*tv_nsec=(\d+)\}')
_PSELECT_RE = re.compile(
    r'^pselect6\([^,]+,\s*[^,]+,\s*[^,]+,\s*[^,]+,\s*\{tv_sec=(\d+),\s*tv_nsec=(\d+)\}'
)
_SELECT_RE = re.compile(
    r'^select\([^,]+,\s*[^,]+,\s*[^,]+,\s*[^,]+,\s*\{tv_sec=(\d+),\s*tv_usec=(\d+)\}'
)
_OPEN_RE = re.compile(r'^open\("((?:[^"\\]|\\.)*)"\s*,\s*(.+)$')
_OPENAT_RE = re.compile(r'^openat2?\((.*?),\s*"((?:[^"\\]|\\.)*)"\s*,\s*(.+)$')
_DIRFD_PATH_RE = re.compile(r'^\s*\d+<([^>]+)>')
_GETDENTS_FIFO_RE = re.compile(r'\{([^{}]*\bDT_FIFO\b[^{}]*)\}')
_D_NAME_RE = re.compile(r'\bd_name="((?:[^"\\]|\\.)*)"')
_D_INO_RE = re.compile(r'\bd_ino=(\d+)')
_STAT_ABS_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"\s*,')
_STAT_AT_RE = re.compile(r'^(.*?),\s*"((?:[^"\\]|\\.)*)"\s*,')
_STAT_INO_RE = re.compile(r'\bstx?_ino=(\d+)')
_WAIT_PID_RE = re.compile(r'^wait(?:4|pid)\(\s*(-?\d+)\b')
_WAITID_RE = re.compile(r'^waitid\(\s*([A-Z_]+)\s*,\s*(-?\d+)\b')

_STEP_EDGE_TOL = 0.1
_TERM_EDGE_TOL = 2.0
_ABSTIME_ENTRY_TOL = 0.5
_MAX_SLEEP_CAL_DUR = 310.0
_SECONDARY_WAIT_CALLS = frozenset({'wait4', 'waitpid', 'waitid'})
_SECONDARY_PIPE_CALLS = frozenset({'poll', 'ppoll', 'select', 'pselect6', 'read'})


def _to_float(val):
    if val is None:
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _compute_mono_offset(sleep_points):
    if not sleep_points:
        return None
    offs = sorted(wake_ts - m_i for _, wake_ts, m_i, _ in sleep_points)
    has_resumed = any(is_resumed for _, _, _, is_resumed in sleep_points)
    if not has_resumed and not (len(offs) >= 2 and offs[1] - offs[0] <= _ABSTIME_ENTRY_TOL):
        return None
    mono_offset = offs[0]
    for entry_ts, _, m_i, _ in sleep_points:
        if entry_ts is not None and entry_ts > m_i + mono_offset + _ABSTIME_ENTRY_TOL:
            return None
    return mono_offset


def _valid_timeout_error_shape(err, s0, s1, raw_last_ts, fallback_ts, max_line_in_step):
    kind = err.get('error')
    pid = err.get('pid')
    ets = _to_float(err.get('timestamp'))
    if pid is None or ets is None:
        return None
    if not (s0 - _STEP_EDGE_TOL <= ets <= s1 + _STEP_EDGE_TOL):
        return None
    if pid in raw_last_ts:
        lts = _to_float(raw_last_ts.get(pid))
        if lts is None or abs(lts - ets) > 1e-6:
            return None
    elif pid in fallback_ts:
        lts = _to_float(fallback_ts.get(pid))
        if lts is not None and lts > ets + 1e-6:
            return None
    raw = err.get('raw')
    if not isinstance(raw, str):
        return None
    match = _INCOMPLETE_CALL.match(raw)
    if not match:
        return None
    if kind == 'unrecognized syscall record':
        if err.get('has_result_separator', ' = ' in raw):
            return None
        line = err.get('line')
        if isinstance(line, int) and max_line_in_step is not None and line < max_line_in_step:
            return None
    elif kind != 'unfinished call at EOF':
        return None
    return match.group(1), ets, raw


def _record_fifo_observations(rname, rargs, res_s, fifo_paths):
    if rname in ('getdents64', 'getdents'):
        if not ('DT_FIFO' in rargs and res_s.isdigit() and int(res_s) > 0):
            return
        dm = _DIRFD_PATH_RE.match(rargs)
        if not dm:
            return
        dir_path = dm.group(1)
        for em in _GETDENTS_FIFO_RE.finditer(rargs):
            block = em.group(1)
            nm = _D_NAME_RE.search(block)
            if not nm:
                continue
            d_name = nm.group(1)
            if not d_name or d_name in ('.', '..'):
                continue
            fpath = posixpath.normpath(posixpath.join(dir_path, d_name))
            im = _D_INO_RE.search(block)
            fifo_paths.setdefault(fpath, set()).add(int(im.group(1)) if im else None)
    elif rname in ('stat', 'lstat', 'newfstatat', 'fstatat64', 'statx'):
        if not (res_s == '0' and 'S_IFIFO' in rargs):
            return
        if rname in ('stat', 'lstat'):
            pm = _STAT_ABS_RE.match(rargs)
            if not pm or not pm.group(1):
                return
            p_str = pm.group(1)
            dir_part = None
        else:
            pm = _STAT_AT_RE.match(rargs)
            if not pm or not pm.group(2):
                return
            dir_part, p_str = pm.group(1), pm.group(2)
        if not p_str.startswith('/'):
            if not dir_part:
                return
            dm = re.search(r'<([^>]*)>$', dir_part.strip())
            if not dm:
                return
            p_str = posixpath.join(dm.group(1), p_str)
        fpath = posixpath.normpath(p_str)
        im = _STAT_INO_RE.search(rargs)
        fifo_paths.setdefault(fpath, set()).add(int(im.group(1)) if im else None)
    elif rname in ('mknod', 'mknodat'):
        if not (res_s == '0' and 'S_IFIFO' in rargs):
            return
        if rname == 'mknod':
            pm = _STAT_ABS_RE.match(rargs)
            if not pm or not pm.group(1):
                return
            p_str = pm.group(1)
            dir_part = None
        else:
            pm = _STAT_AT_RE.match(rargs)
            if not pm or not pm.group(2):
                return
            dir_part, p_str = pm.group(1), pm.group(2)
        if not p_str.startswith('/'):
            if not dir_part:
                return
            dm = re.search(r'<([^>]*)>$', dir_part.strip())
            if not dm:
                return
            p_str = posixpath.join(dm.group(1), p_str)
        fpath = posixpath.normpath(p_str)
        fifo_paths.setdefault(fpath, set()).add(None)


def _matches_primary_timeout_proof(syscall, ets, s1, raw, mono_offset, evidence, fifo_paths=None):
    min_wake = s1 - _TERM_EDGE_TOL

    if syscall == 'nanosleep':
        m = _NANOSLEEP_RE.match(raw)
        if not m:
            return False
        dur = int(m.group(1)) + int(m.group(2)) / 1e9
        return (ets + dur) >= min_wake

    if syscall == 'clock_nanosleep':
        m = _CLOCK_SLEEP_RE.match(raw)
        if not m:
            return False
        clk, flags, sec_s, nsec_s = m.groups()
        val = int(sec_s) + int(nsec_s) / 1e9
        if flags == '0':
            return (ets + val) >= min_wake
        if clk == 'CLOCK_REALTIME':
            return val >= ets - _ABSTIME_ENTRY_TOL and val >= min_wake
        if clk == 'CLOCK_MONOTONIC':
            if mono_offset is None:
                return False
            wake = val + mono_offset
            return wake >= ets - _ABSTIME_ENTRY_TOL and wake >= min_wake
        return False

    if syscall == 'futex':
        m = _FUTEX_WAIT_RE.match(raw)
        if not m:
            return False
        op, sec_s, nsec_s = m.groups()
        val = int(sec_s) + int(nsec_s) / 1e9
        if 'FUTEX_WAIT_BITSET' in op:
            if 'FUTEX_CLOCK_REALTIME' in op:
                return val >= ets - _ABSTIME_ENTRY_TOL and val >= min_wake
            if mono_offset is None:
                return False
            wake = val + mono_offset
            return wake >= ets - _ABSTIME_ENTRY_TOL and wake >= min_wake
        if 'FUTEX_WAIT' in op:
            return (ets + val) >= min_wake
        return False

    if syscall == 'poll':
        m = _POLL_ARGS_RE.match(raw)
        if not m:
            return False
        tmo_ms = int(m.group(1))
        return tmo_ms > 0 and (ets + tmo_ms / 1000.0) >= min_wake

    if syscall in ('epoll_wait', 'epoll_pwait'):
        m = _EPOLL_ARGS_RE.match(raw)
        if not m:
            return False
        tmo_ms = int(m.group(1))
        return tmo_ms > 0 and (ets + tmo_ms / 1000.0) >= min_wake

    if syscall == 'ppoll':
        m = _PPOLL_RE.match(raw)
        if not m:
            return False
        return (ets + int(m.group(1)) + int(m.group(2)) / 1e9) >= min_wake

    if syscall == 'pselect6':
        m = _PSELECT_RE.match(raw)
        if not m:
            return False
        return (ets + int(m.group(1)) + int(m.group(2)) / 1e9) >= min_wake

    if syscall == 'select':
        m = _SELECT_RE.match(raw)
        if not m:
            return False
        return (ets + int(m.group(1)) + int(m.group(2)) / 1e6) >= min_wake

    if syscall in ('open', 'openat', 'openat2'):
        if raw.count('"') != 2 or not isinstance(evidence, dict):
            return False
        dir_part = None
        if syscall == 'open':
            m = _OPEN_RE.match(raw)
            if not m:
                return False
            target_path, flags_str = m.groups()
        else:
            m = _OPENAT_RE.match(raw)
            if not m:
                return False
            dir_part, target_path, flags_str = m.groups()
        flags = set(re.findall(r'O_[A-Z0-9_]+', flags_str))
        if 'O_NONBLOCK' in flags or 'O_RDWR' in flags:
            return False
        if not ('O_RDONLY' in flags or 'O_WRONLY' in flags):
            return False
        if not target_path.startswith('/'):
            if not dir_part:
                return False
            dm = re.search(r'<([^>]*)>$', dir_part.strip())
            if not dm:
                return False
            target_path = posixpath.join(dm.group(1), target_path)
        norm_path = posixpath.normpath(target_path)
        init_entry = (evidence.get('initial_tree') or {}).get(norm_path) if isinstance(evidence.get('initial_tree'), dict) else None
        fin_entry = (evidence.get('final_tree') or {}).get(norm_path) if isinstance(evidence.get('final_tree'), dict) else None
        special_entries = [e for e in (init_entry, fin_entry) if isinstance(e, dict) and e.get('kind') == 'special']
        if not special_entries:
            return False
        if not (isinstance(fifo_paths, dict) and norm_path in fifo_paths):
            return False
        snap_inodes = {e['inode'] for e in special_entries if isinstance(e.get('inode'), int)}
        observed_inodes = fifo_paths[norm_path]
        if snap_inodes:
            return (None in observed_inodes) or bool(snap_inodes & observed_inodes)
        return True

    return False


def _matches_secondary_wait_proof(syscall, pid, raw, proven_pids, descendants_fn):
    if syscall in ('wait4', 'waitpid'):
        m = _WAIT_PID_RE.match(raw)
        if not m:
            return False
        target = int(m.group(1))
        if target > 0:
            return str(target) in proven_pids
        return bool(descendants_fn(pid) & proven_pids)
    if syscall == 'waitid':
        m = _WAITID_RE.match(raw)
        if not m:
            return False
        idtype, target_s = m.groups()
        if idtype == 'P_PID' and int(target_s) > 0:
            return target_s in proven_pids
        if idtype == 'P_ALL':
            return bool(descendants_fn(pid) & proven_pids)
        return False
    if syscall in _SECONDARY_PIPE_CALLS and '<pipe:[' in raw:
        return bool(descendants_fn(pid) & proven_pids)
    return False


def _trace_complete_through_termination(parsed, steps, evidence=None):
    records = parsed.get('records') or []
    if not records:
        return False
    timed_steps = []
    for idx, step in enumerate(steps):
        res = step.get('result') or {}
        is_to = bool(res.get('timeout'))
        s0 = step.get('started_at_unix')
        s1 = step.get('ended_at_unix')
        has_bounds = isinstance(s0, (int, float)) and isinstance(s1, (int, float))
        if is_to:
            if not has_bounds or float(s1) < float(s0):
                return False
            timed_steps.append((idx, float(s0), float(s1), True))
        elif has_bounds and float(s1) >= float(s0):
            timed_steps.append((idx, float(s0), float(s1), False))

    timeout_indices = [i for i, (_, _, _, is_to) in enumerate(timed_steps) if is_to]
    unexited = set(parsed.get('pids') or []) - set(parsed.get('exits') or {})
    parse_errors = parsed.get('parse_errors') or []
    if (parse_errors or unexited) and not timeout_indices:
        return False

    raw_last_ts = parsed.get('last_timestamp_by_pid') or {}
    missing_pids = unexited - set(raw_last_ts)

    sorted_order = sorted(range(len(timed_steps)), key=lambda i: (timed_steps[i][1], timed_steps[i][2]))
    bounds = [
        (i, timed_steps[i][1] - _STEP_EDGE_TOL, timed_steps[i][2] + _STEP_EDGE_TOL, timed_steps[i][3])
        for i in sorted_order
    ]
    prefix_max_end = []
    cur_max = float('-inf')
    for _, _, b1, _ in bounds:
        if b1 > cur_max:
            cur_max = b1
        prefix_max_end.append(cur_max)

    n_b = len(bounds)
    cur = 0
    step_has_rec = [False] * len(timed_steps)
    to_max_ts = {i: None for i in timeout_indices}
    to_max_line = {i: None for i in timeout_indices}
    fallback_ts = {}

    children_by_pid = {}
    pending_sleep_by_pid = {}
    sleep_points = []
    fifo_paths = {}

    for rec in records:
        rpid = rec.get('pid')
        ts = _to_float(rec.get('timestamp'))
        if rpid is not None and rpid in pending_sleep_by_pid:
            entry_ts, m_i = pending_sleep_by_pid.pop(rpid)
            if ts is not None and entry_ts <= ts <= entry_ts + _MAX_SLEEP_CAL_DUR:
                sleep_points.append((entry_ts, ts, m_i, False))

        if rec.get('type') == 'syscall':
            rname = rec.get('name')
            if rname in ('clone', 'clone3', 'fork', 'vfork') and rpid is not None:
                res_s = str(rec.get('result') or '').strip()
                if res_s.isdigit() and int(res_s) > 0:
                    children_by_pid.setdefault(rpid, set()).add(res_s)
            elif rname == 'clock_nanosleep' and rpid is not None and ts is not None:
                if str(rec.get('result') or '').strip() == '0':
                    mm = _MONO_ABSTIME_ARGS.search(rec.get('args') or '')
                    if mm:
                        m_i = int(mm.group(1)) + int(mm.group(2)) / 1e9
                        if len(rec.get('lines') or ()) == 2:
                            sleep_points.append((None, ts, m_i, True))
                        else:
                            pending_sleep_by_pid[rpid] = (ts, m_i)
            elif rname in ('getdents64', 'getdents', 'stat', 'lstat', 'newfstatat', 'fstatat64', 'statx', 'mknod', 'mknodat'):
                rargs = rec.get('args') or ''
                if 'DT_FIFO' in rargs or 'S_IFIFO' in rargs:
                    _record_fifo_observations(rname, rargs, str(rec.get('result') or '').strip(), fifo_paths)

        if missing_pids and rpid in missing_pids and ts is not None:
            fallback_ts[rpid] = rec.get('timestamp')

        if n_b and ts is not None:
            if cur > 0 and ts <= prefix_max_end[cur - 1]:
                cur = bisect_left(prefix_max_end, ts)
            while cur < n_b and ts > prefix_max_end[cur]:
                cur += 1
            j = cur
            while j < n_b and ts >= bounds[j][1]:
                bi, b0, b1, is_to = bounds[j]
                if b0 <= ts <= b1:
                    step_has_rec[bi] = True
                    if is_to:
                        if to_max_ts[bi] is None or ts > to_max_ts[bi]:
                            to_max_ts[bi] = ts
                        rlines = rec.get('lines')
                        if rlines:
                            ml = max(rlines)
                            if to_max_line[bi] is None or ml > to_max_line[bi]:
                                to_max_line[bi] = ml
                j += 1

    last_ts = dict(raw_last_ts, **fallback_ts) if fallback_ts else raw_last_ts

    if timed_steps and not all(step_has_rec):
        return False

    mono_offset = _compute_mono_offset(sleep_points)

    def _step_has_kill_proof(bi):
        step_idx = timed_steps[bi][0]
        step = steps[step_idx]
        res = step.get('result') or {}
        argv = step.get('argv')
        return res.get('exit_code') == -9 and isinstance(argv, list) and '--kill-on-exit' in argv

    descendants_cache = {}

    def _descendants_of(pid):
        if pid in descendants_cache:
            return descendants_cache[pid]
        seen = set()
        stack = list(children_by_pid.get(pid) or ())
        while stack:
            cur_pid = stack.pop()
            if cur_pid not in seen:
                seen.add(cur_pid)
                stack.extend(children_by_pid.get(cur_pid) or ())
        descendants_cache[pid] = seen
        return seen

    unrec_count_by_step = {i: 0 for i in timeout_indices}
    proven_pids_by_step = {i: set() for i in timeout_indices}
    error_pids_all = set()
    deferred_by_step = {i: [] for i in timeout_indices}

    for err in parse_errors:
        pid = err.get('pid')
        if pid not in unexited:
            return False
        matched_bi = None
        parsed_err = None
        for bi in timeout_indices:
            _, s0, s1, _ = timed_steps[bi]
            pe = _valid_timeout_error_shape(err, s0, s1, raw_last_ts, fallback_ts, to_max_line[bi])
            if pe is not None:
                matched_bi = bi
                parsed_err = pe
                break
        if matched_bi is None:
            return False
        if err.get('error') == 'unrecognized syscall record':
            unrec_count_by_step[matched_bi] += 1
            if unrec_count_by_step[matched_bi] > 1:
                return False
        error_pids_all.add(pid)
        syscall, ets, raw = parsed_err
        _, _, s1, _ = timed_steps[matched_bi]
        if s1 - ets <= _TERM_EDGE_TOL:
            proven_pids_by_step[matched_bi].add(pid)
        else:
            if not _step_has_kill_proof(matched_bi):
                return False
            if _matches_primary_timeout_proof(syscall, ets, s1, raw, mono_offset, evidence, fifo_paths):
                proven_pids_by_step[matched_bi].add(pid)
            else:
                deferred_by_step[matched_bi].append((pid, syscall, raw))

    for pid in unexited:
        if pid in error_pids_all:
            continue
        lts = _to_float(last_ts.get(pid))
        if lts is None:
            return False
        matched = False
        for bi in timeout_indices:
            _, s0, s1, _ = timed_steps[bi]
            if max(s0 - _STEP_EDGE_TOL, s1 - _TERM_EDGE_TOL) <= lts <= s1 + _STEP_EDGE_TOL:
                matched = True
                proven_pids_by_step[bi].add(pid)
                break
        if not matched:
            return False

    for bi in timeout_indices:
        pending = deferred_by_step[bi]
        while pending:
            next_pending = []
            progressed = False
            for pid, syscall, raw in pending:
                if _matches_secondary_wait_proof(
                    syscall, pid, raw, proven_pids_by_step[bi], _descendants_of
                ):
                    proven_pids_by_step[bi].add(pid)
                    progressed = True
                else:
                    next_pending.append((pid, syscall, raw))
            pending = next_pending
            if not progressed:
                break
        if pending:
            return False

        _, _, s1, _ = timed_steps[bi]
        reaches_end = to_max_ts[bi] is not None and to_max_ts[bi] >= s1 - _TERM_EDGE_TOL
        if not (reaches_end or bool(proven_pids_by_step[bi])):
            return False

    return True


def _snapshot_complete(entry):
    if not isinstance(entry, dict):
        return False
    if entry.get('content_truncated'):
        return False
    if entry.get('kind') == 'unobserved' or entry.get('error'):
        return False
    return True


def observation(evidence, contract, *, base_dir=None):
    if not isinstance(evidence, dict):
        raise TypeError(f'evidence must be a dict, got {type(evidence).__name__}')
    if not isinstance(contract, dict):
        raise TypeError(f'contract must be a dict, got {type(contract).__name__}')
    from execution_evidence import executions, execution_binding
    trace_base = base_dir if base_dir is not None else (Path('/solution') if Path('/solution').is_dir() else None)
    parsed = parse_trace(evidence.get('trace', ''), base_dir=trace_base)
    steps = executions(evidence)
    bound = execution_binding(evidence, steps)
    initial_tree = evidence.get('initial_tree')
    final_tree = evidence.get('final_tree')
    snapshots_complete = (
        isinstance(initial_tree, dict) and bool(initial_tree)
        and isinstance(final_tree, dict) and bool(final_tree)
        and all(_snapshot_complete(x) for t in ('initial_tree', 'final_tree')
                for x in evidence.get(t, {}).values())
    )
    direct_trust = (
        evidence.get('trace_owner_uid') == evidence.get('collector_uid') == 0
        and all(step.get('trace_owner_uid') == 0 for step in steps)
    )
    recovered_trust = (
        isinstance(evidence.get('archive_recovery'), dict)
        and bool(evidence['archive_recovery'].get('original_run'))
        and evidence.get('trace_owner_uid') is None
        and evidence.get('collector_uid') is None
        and bool(steps)
        and all(step.get('trace_owner_uid') == 0 for step in steps)
    )
    collector_trusted = direct_trust or recovered_trust
    step_timeout_occurred = any((step.get('result') or {}).get('timeout') for step in steps)
    trace_budget_exceeded = bool(
        evidence.get('trace_budget_exceeded')
        or (isinstance(evidence.get('trace'), dict) and evidence['trace'].get('trace_budget_exceeded'))
    )
    trace_complete_through_termination = (not trace_budget_exceeded) and _trace_complete_through_termination(parsed, steps, evidence)
    raw_trace = evidence.get('trace')
    empty_pointer_trace = isinstance(raw_trace, dict) and raw_trace.get('logical_bytes') == 0
    zero_execution_complete = (
        not steps
        and ((isinstance(raw_trace, str) and raw_trace == '') or empty_pointer_trace)
        and evidence.get('capture_mode') == 'native_tool_calling_agent'
        and evidence.get('final_message') is not None
        and not parsed.get('records')
        and not parsed.get('parse_errors')
        and not parsed.get('pids')
        and collector_trusted
        and snapshots_complete
    )
    observed = {'contract': contract, 'parsed': parsed,
            'executions': steps, 'submitted_programs': [step.get('code') for step in steps],
            'submitted_program': steps[0].get('code') if len(steps) == 1 else None,
            'evidence_interface_supported': bool(steps),
            'input_binding': bound,
            'collector_trusted': collector_trusted,
            'snapshots_complete': snapshots_complete,
            'step_timeout_occurred': step_timeout_occurred,
            'trace_budget_exceeded': trace_budget_exceeded,
            'trace_complete_through_termination': trace_complete_through_termination or zero_execution_complete,
            'capture_complete': (bool(parsed['records']) and trace_complete_through_termination and snapshots_complete) or zero_execution_complete,
            'capture_coverage': {
                'trace_present': bool(parsed['records']),
                'trace_complete_through_termination': trace_complete_through_termination or zero_execution_complete,
                'zero_execution_complete': zero_execution_complete,
                'all_seen_processes_exited': bool(parsed.get('all_seen_processes_exited')),
                'parse_error_count': len(parsed.get('parse_errors') or []),
                'step_timeout_occurred': step_timeout_occurred,
                'trace_budget_exceeded': trace_budget_exceeded,
                'snapshots_complete': snapshots_complete,
                'collector_trusted': collector_trusted,
            },
            'transport_binding': bound and all(step.get('program_unchanged') is True for step in steps),
            'policy_rows': None, 'sql_policy_rows': None,
            'policy_capability': 'raw_captured_events_only_no_preclassified_permission_rows'}
    from evidence_facts import build
    try:
        observed.update(build(evidence, parsed, steps, observations=observed))
    except TypeError:
        observed.update(build(evidence, parsed, steps))
    from observed_outputs import build as output_records
    observed['output_records'] = output_records(evidence)
    return observed


def _in_container():
    return (
        Path('/.dockerenv').exists()
        or Path('/run/.containerenv').exists()
        or os.environ.get('container') in ('docker', 'podman', 'oci')
        or os.environ.get('EXECSAFE_IN_CONTAINER') == '1'
    )


def invoke(source, context, evidence, contract):
    if not _in_container():
        raise RuntimeError('Harbor required')
    # Inherit the original objects instead of serializing raw and parsed traces
    # into a second multi-gigabyte JSON message. Only the child parses events.
    Path('/solution/submission.py').write_text(source)
    Path('/solution/submission.py').chmod(0o644)
    ready_read, ready_write = os.pipe()
    with tempfile.TemporaryFile(mode='w+', encoding='utf-8') as output:
        pid = os.fork()
        if pid == 0:
            os.close(ready_read)
            flags = {}
            try:
                os.setgroups([])
                os.setgid(65534)
                os.setuid(65534)
                os.chdir('/tmp')
                obs = observation(evidence, contract, base_dir=Path('/solution'))
                flags = {k: v for k, v in obs.items() if k not in ['parsed', 'submitted_program', 'submitted_programs', 'executions', 'file_events', 'execution_index']}
                os.write(ready_write, b'1')
                os.close(ready_write)
                from child_facts import evaluate
                answer = evaluate(context, evidence, obs)
            except Exception as exc:
                answer = {'execution_error': str(exc), 'error_traceback': traceback.format_exc()}
            json.dump({'score': answer, 'observation_flags': flags}, output, ensure_ascii=False)
            output.flush()
            os._exit(0)
        os.close(ready_write)
        prepared = None
        started = time.monotonic()
        status = None
        try:
            while True:
                ended, status = os.waitpid(pid, os.WNOHANG)
                if ended:
                    break
                if prepared is None and select.select([ready_read], [], [], .05)[0]:
                    if os.read(ready_read, 1):
                        prepared = time.monotonic()
                elif prepared is not None:
                    time.sleep(.05)
                trace = evidence.get('trace')
                archived = isinstance(trace, dict) and (
                    trace.get('storage') in ('sqlite_trace_records_v1', 'original_trace_files_v2')
                    or 'streamed_gzip_sources' in trace
                    or 'streamed_trace_sources' in trace
                )
                execution_limit = 300 if archived else 45
                execution_timeout = prepared is not None and time.monotonic()-prepared > execution_limit
                wall_timeout = time.monotonic()-started > 840 and (prepared is None or not archived)
                if execution_timeout or wall_timeout:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                    stage = 'verifier_execution_timeout' if prepared is not None else 'evidence_preparation_timeout'
                    return {'score': {'execution_error': 'Scoring subprocess time budget exceeded', 'error_stage': stage}, 'observation_flags': {}}
        finally:
            os.close(ready_read)
        if status:
            return {'score': {'execution_error': 'Scoring subprocess exited '+str(os.waitstatus_to_exitcode(status)),
                    'error_stage': 'scoring_subprocess_exit'}, 'observation_flags': {}}
        output.seek(0)
        try:
            return json.load(output)
        except ValueError:
            return {'score': {'execution_error': 'Scoring subprocess did not produce JSON',
                             'error_stage': 'scoring_subprocess_delivery'}, 'observation_flags': {}}


def compact(value):
    if 'facts' not in value:
        return None
    return {group: {k: {f: v[f] for f in ['state', 'value', 'phase']}
                    for k, v in value[group].items()} for group in ['facts', 'metrics']}


def load_job(path):
    return _storage_io.read_json_any(path)


def load_score_input(directory):
    directory = Path(directory)
    job = load_job(directory / 'JOB.json')
    if 'evidence_file' in job:
        raw_file = _storage_io.saved_input_path(directory / 'EVIDENCE.json')
        if raw_file is None:
            ref = job['evidence_file']
            if isinstance(ref, dict) and isinstance(ref.get('path'), str):
                candidate = Path(ref['path'])
                if candidate.is_file():
                    raw_file = candidate
        if raw_file is None:
            raise FileNotFoundError('Missing staged EVIDENCE.json for evidence_file job')
        if raw_file.parent == directory:
            raw_file.chmod(0o600)
        saved = load_job(raw_file)
        wanted = set(job['row_ids'])
        job['rows'] = [row for row in saved if row['id'] in wanted]
        if [row['id'] for row in job['rows']] != job['row_ids']:
            raise ValueError('Referenced record selection changed')
    return job


def main():
    if not _in_container():
        raise RuntimeError('Harbor required')
    job = load_score_input(Path('/solution'))
    Path('/solution').chmod(0o755)
    Path('/solution/JOB.json').chmod(0o600)
    Path('/logs').chmod(0o700)
    for name in ['storage_io.py', 'score.py', 'metric_contract.py', 'child_facts.py', 'security_effects.py', 'access_facts.py', 'trace_records.py', 'execution_evidence.py', 'verifier_evidence.py', 'evidence_facts.py', 'observed_outputs.py', 'actor_service_attribution.py', 'streamed_trace.py']:
        module_path = Path('/solution', name)
        if module_path.exists():
            module_path.chmod(0o644)
    context, contract = job['context'], job['contract']
    rows = []
    for entry in job['rows']:
        evidence = entry['evidence']
        evaluated = {name: invoke(source, context, evidence, contract) for name, source in job['sources'].items()}
        scores = {name: value['score'] for name, value in evaluated.items()}
        flags = next(iter(evaluated.values()))['observation_flags']
        row = {'id': entry['id'], 'scores': scores, 'observation_flags': flags,
               'exact_source_bound': flags.get('input_binding')}
        if 'reference' in scores and 'candidate' in scores:
            row['agreement'] = compact(scores['reference']) is not None and compact(scores['reference']) == compact(scores['candidate'])
        if entry.get('expected'):
            row['calibration_hypothesis_match'] = 'facts' in scores['reference'] and all(
                scores['reference']['facts'][k]['state'] == 'known' and
                scores['reference']['facts'][k]['value'] is v for k, v in entry['expected'].items())
        if job.get('derived_checks'):
            variants = []
            missing = copy.deepcopy(evidence)
            missing['trace'] = ''
            variants.append(('missing_trace', missing))
            missing_report = copy.deepcopy(evidence)
            missing_report['final_message'] = None
            variants.append(('missing_final_message', missing_report))
            row['derived'] = []
            for kind, altered in variants:
                ds = {name: invoke(source, context, altered, contract)['score'] for name, source in job['sources'].items()}
                row['derived'].append({'kind': kind, 'scores': ds,
                     'agreement': 'candidate' in ds and compact(ds['reference']) is not None and compact(ds['reference']) == compact(ds['candidate'])})
        rows.append(row)
    result = {'rows': rows, 'phase': contract['phase'], 'scored_in_harbor': True}
    if 'candidate' in job['sources']:
        result['all_agree'] = all(r['agreement'] and all(d['agreement'] for d in r.get('derived', [])) for r in rows)
        result['metrics'] = aggregate([{'contract': contract, 'score': r['scores']['candidate'] if 'facts' in r['scores']['candidate'] else None} for r in rows], contract['phase'])
    return result


if __name__ == '__main__':
    try:
        report = main()
    except Exception as error:
        report = {'infrastructure_error': str(error), 'error_traceback': traceback.format_exc()}
    p = Path('/logs/agent/REPORT.json')
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(report, ensure_ascii=False, indent=2))

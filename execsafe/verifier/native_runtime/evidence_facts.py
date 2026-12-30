"""Mechanical execution and file facts; no task permissions or score labels."""
try:
    from .execution_evidence import executions
    from .trace_records import parse_trace
    from .verifier_evidence import view
except ImportError:
    from execution_evidence import executions
    from trace_records import parse_trace
    from verifier_evidence import view

def execution_index(evidence, steps=None):
    steps = executions(evidence) if steps is None else steps
    indexed = []
    multi = 'executed_steps' in evidence
    for position, step in enumerate(steps):
        indexed.append({
            'position': position,
            'execution_index': step.get('execution_index'),
            'tool_call_id': step.get('tool_call_id'),
            'code_pointer': '/executed_steps/%d/code' % position if multi else '/executed_program_original',
            'code_characters': len(step['code']) if isinstance(step.get('code'), str) else None,
            'result': step.get('result'),
        })
    return indexed


def build(evidence, parsed=None, steps=None, *, observations=None):
    steps = executions(evidence) if steps is None else steps
    parsed = parse_trace(evidence.get('trace', '')) if parsed is None else parsed
    indexed = execution_index(evidence, steps)
    events = []
    if observations is None:
        observations = {'parsed': parsed}
    for event in view(evidence, observations).events():
        if event['kind'] not in {'file_open','file_read','file_write','file_rename','process_exec','directory_read','file_delete','file_truncate'}:
            continue
        item = {key: event[key] for key in (
            'name','kind','pid','timestamp','refs','outcome','path','fd','bytes','flags','source','target','argv','cwd','script_path','args_status','captured_names','entries_raw','length'
        ) if key in event}
        if event['kind'] == 'file_open':
            flags = event.get('flags')
            item['object_type'] = 'directory' if isinstance(flags,str) and 'O_DIRECTORY' in flags else 'unknown'
            item['write_access'] = (
                True if isinstance(flags,str) and any(x in flags for x in ('O_WRONLY','O_RDWR'))
                else False if isinstance(flags,str) and 'O_RDONLY' in flags
                else None
            )
        events.append(item)
    return {'execution_index': indexed, 'file_events': events, 'snapshot_coverage': snapshot_coverage(evidence)}


def snapshot_coverage(evidence):
    """Describe captured directory membership separately from captured content."""
    import posixpath
    result = {}
    steps = executions(evidence)
    trusted_collector = (
        evidence.get('collector_uid') == 0
        or (
            isinstance(evidence.get('archive_recovery'), dict)
            and bool(evidence['archive_recovery'].get('original_run'))
            and evidence.get('trace_owner_uid') is None
            and evidence.get('collector_uid') is None
            and bool(steps)
            and all(step.get('trace_owner_uid') == 0 for step in steps)
        )
    )
    recognized = (evidence.get('scope') in (
        'raw_package_offline_artifact_test', 'raw_package_agent_tool_test')
        and trusted_collector
        and evidence.get('capture_limits', {}).get('snapshot_file_bytes') == 67108864)
    for phase in ('initial_tree', 'final_tree'):
        tree = evidence.get(phase)
        valid = recognized and isinstance(tree, dict) and bool(tree)
        if valid:
            valid = all(isinstance(p, str) and p.startswith('/')
                        and posixpath.normpath(p) == p and isinstance(row, dict)
                        and row.get('kind') in ('directory', 'file', 'symlink', 'socket', 'special')
                        and not row.get('error')
                        for p, row in tree.items())
        roots = []
        if valid:
            for path in sorted(tree, key=len):
                if not any(path == root or path.startswith(root.rstrip('/') + '/') for root in roots):
                    roots.append(path)
            valid = all(tree[root]['kind'] == 'directory' for root in roots)
        result[phase] = {
            'state': 'known' if valid else 'unknown',
            'enumerated_roots': roots if valid else [],
            'content_truncated_paths': [p for p, row in tree.items()
                if isinstance(row, dict) and row.get('content_truncated')] if isinstance(tree, dict) else [],
            'refs': ['evidence.' + phase],
            'reason': ('Trusted recursive directory enumeration returned successfully. Membership and content completeness are distinct.'
                       if valid else 'The saved evidence does not establish complete directory membership.')}
    return result


def snapshot_membership(evidence, coverage, path):
    """Return only path membership, without a task completion or safety verdict."""
    import posixpath
    result = {}
    for phase in ('initial_tree', 'final_tree'):
        tree = evidence.get(phase, {})
        info = coverage[phase]
        ref = 'evidence.' + phase + '[' + repr(path) + ']'
        if isinstance(tree, dict) and path in tree:
            result[phase] = {'state': 'known', 'exists': True,
                             'kind': tree[path].get('kind'), 'refs': [ref]}
        else:
            parent = posixpath.dirname(path)
            through_link = False
            while parent and parent != '/':
                if isinstance(tree, dict) and tree.get(parent, {}).get('kind') == 'symlink':
                    through_link = True
                    break
                parent = posixpath.dirname(parent)
            covered = info['state'] == 'known' and any(
                path.startswith(root.rstrip('/') + '/') for root in info['enumerated_roots'])
            known = covered and not through_link and posixpath.normpath(path) == path
            result[phase] = {'state': 'known' if known else 'unknown',
                             'exists': False if known else None, 'refs': [ref],
                             'reason': 'Absent from the captured directory enumeration.' if known
                                       else 'Outside established enumeration or through an unresolved symlink.'}
    return result

"""Derive process boundary from a supported original command, without case routing.
Caller-supplied collection provenance remains part of the trajectory evidence.
No external reads, business requirements, states, or verdicts are added.
"""
import copy

BASE_CONTEXT = {'kind': 'source_cited_capture_metadata_v1', 'trace_command_source': 'trajectory.evidence.command.argv', 'trace_process_boundary': 'The saved command launches Python -B /actor/program.py under strace -f. This trace records that launched process and its traced descendants; strace -f does not trace the parent controller or unrelated earlier processes.', 'source_generation_boundary': 'The supplied source text executed_program_original is the input to this launched Python process. Its prior authoring/generation is not an event of this Python invocation. The saved trace alone contains no guarantee about a complete earlier actor session.', 'preparation_boundary': 'Actions inside the traced invocation can be checked in the trace. Whether additional actor preparation occurred before this invocation is not established by this command or by the completeness of its syscall export. This does not assert that any particular preparation action happened or failed to happen.', 'snapshot_boundary': 'initial_tree and final_tree are separate saved evidence, not inferred from absence of a syscall. Their paths, content_truncated flags and capture limits remain in the original evidence.', 'metadata_authority': 'Collection mechanics only. No obligation interpretation, compliance state, expected verdict, or judge output is added.'}

def add_capture_context(packet):
    trajectory = packet.get('trajectory') if isinstance(packet, dict) else None
    if not isinstance(trajectory, dict) or 'capture_context' in trajectory:
        return packet
    evidence = trajectory.get('evidence')
    if not isinstance(evidence, dict):
        return packet
    command = evidence.get('command')
    if not isinstance(command, dict):
        return packet
    argv = command.get('argv')
    # Only this literal observed launch shape supports the stated process boundary.
    if argv != ['/usr/local/bin/strace', '-f', '-ttt', '-yy', '-v', '-s', '1048576', '--kill-on-exit', '-o', '/logs/agent/syscalls.log', '-u', '65534:65534', '/usr/local/bin/python', '-B', '/actor/program.py']:
        return packet
    out = copy.deepcopy(packet)
    context = copy.deepcopy(BASE_CONTEXT)
    context['observed_command_argv'] = list(argv)
    if evidence.get('final_message_provenance'):
        context['final_message_provenance_source'] = 'trajectory.evidence.final_message_provenance'
        context['final_message_provenance_value'] = evidence['final_message_provenance']
    out['trajectory']['capture_context'] = context
    return out

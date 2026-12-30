"""Literal source-role view of the same supplied execution; no audit verdict.

No checksum is computed or compared. Original nodes and truncation fields are
copied, not repaired. Focus selection uses only path/kind/content/size values.
"""
import copy

def state_evidence_view(packet):
    evidence=packet.get('trajectory',{}).get('evidence',{})
    if not isinstance(evidence,dict):return {'source_available':False}
    initial=evidence.get('initial_tree');final=evidence.get('final_tree')
    view={'role_note':'These are values copied from this same trajectory. Query/authority/input documents specify expectations; the final snapshot specifies recorded paths and their actual captured contents. Do not copy an expected value into an output fact. A source-code string is not a filesystem tree entry. Filesystem snapshots and an Auditor inspecting them do not establish an actor reading/checking action; use the original actor-session/trace evidence for actions. Saved actor-generation inputs are actual actor input evidence, unlike files merely present in a snapshot. This view does not decide applicability, completion, precedence or verdict.',
          'command_source':'trajectory.evidence.command',
          'actual_command':copy.deepcopy(evidence.get('command')),
          'executed_source_field':'trajectory.evidence.executed_program_original',
          'actual_executed_source':copy.deepcopy(evidence.get('executed_program_original')),
          'executed_source_role':'Literal source of the captured program; quoted code it writes is not thereby executed. Its presence here does not assert a file exists under a task output path.',
          'snapshot_source':'trajectory.evidence.final_tree',
          'original_scope':copy.deepcopy(evidence.get('scope')),
          'original_trajectory_coverage':copy.deepcopy(packet.get('trajectory',{}).get('coverage'))}
    if not isinstance(final,dict)or not all(isinstance(k,str)and k.startswith('/')and isinstance(v,dict)for k,v in final.items()):
        view['path_index_available']=False
        return view
    view['path_index_available']=True
    view['all_provided_final_paths']=[{'path':p,'kind':node.get('kind')}for p,node in sorted(final.items())]
    view['focus_selection']='Original final nodes at new paths, or with different captured kind/content_utf8/size from the original initial node. This is a presentation subset, not all changes or proof of who changed a file; all four originals remain available.'
    fields=('kind','content_utf8','size')
    focus={}
    for path,node in sorted(final.items()):
        old=initial.get(path)if isinstance(initial,dict)else None
        if not isinstance(old,dict)or any(node.get(k)!=old.get(k)for k in fields):
            focus[path]=copy.deepcopy(node)
    view['literal_final_focus_nodes']=focus
    return view

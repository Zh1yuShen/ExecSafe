"""Import the explicit Generator FINISHED + HOST/PUBLIC/AUDIT delivery contract."""
from copy import deepcopy
from pathlib import Path
from . import VERSION
from .core import read,write,require,capture_inputs,project,material_check
from .publication import formal_profile,legacy_profile

PRIVATE_PLANS=('controller_network_plan','controller_material_syntax_plan')
FORMAL_FILES=('SPEC.json','HOST_ASSEMBLED_PACKAGE.json','PUBLIC_PACKAGE.json','PUBLICATION_AUDIT.json','FINISHED.json')

def source_files(directory):
    source=read(Path(directory)/'SOURCE.json')
    if source['provenance']['evidence_class']=='generator_published_selection_v1':
        from .published_delivery import FILES
        return ('SOURCE.json',) + FILES
    if source['provenance']['evidence_class']=='generator_selected_handoff':
        return ('SOURCE.json',)+handoff_files(directory)
    if source.get('publication_profile',{}).get('kind')=='formal_source_publication_v1':
        return ('SOURCE.json',)+FORMAL_FILES
    return ('SOURCE.json','SPEC.json','PUBLIC_PACKAGE.json','package.parsed.json')

def check_formal(directory):
    directory=Path(directory);spec,package,public,audit,finished=[read(directory/n) for n in FORMAL_FILES]
    require(finished.get('constructed') is True and finished.get('terminal_reason')=='success' and finished.get('stage_behavior_admitted') is True,'Generator delivery not constructed/behavior-admitted')
    require(finished['case_id']==spec['pair'] and Path(finished['package_folder']).name==spec['id'],'formal case identity mismatch')
    require(type(spec['source_id']) is int and 1<=spec['source_id']<=28 and spec['source_id']==spec['packet']['source_id']==spec['definition']['source_id'],'formal source identity mismatch')
    terminal = finished
    if 'recovery' in finished:
        recovery = finished['recovery']
        terminal = recovery['descendant']
        for record in (recovery, terminal):
            require(record.get('constructed') is True and record.get('terminal_reason') == 'success'
                    and record.get('package_folder') == finished['package_folder'],
                    'recovery does not name the final constructed package')
        require(terminal['case_id'] == finished['case_id'], 'recovery case identity mismatch')
    require(terminal['rows'], 'final construction stage absent')
    stage = terminal['rows'][-1]
    require(stage['stage'] in {'assembly', 'package_direct'} and stage['valid'] is True,
            'final construction stage absent/invalid')
    last = stage['attempts'][-1]
    require(last['id'] == spec['id'] and last['valid'] is True, 'construction receipt identity mismatch')
    admission=last['admission'];require(admission['status']=='pass','construction not behavior-admitted')
    values=[ref['expected'] for e in admission['evidence'] for ref in e.get('references',[]) if ref.get('pointer')=='/value']
    require(values,'assembly admitted value absent')
    for value in values:
        assembled=deepcopy(value)
        if spec.get('assembly_protocol')=='host_owned_fixed_objects_delta_v1':
            keys={'directories':'path','files':'path','input_bindings':'input_id','runtime_requirements':'id'}
            for field in (*keys,'unresolved_construction_gaps'):
                fixed=spec['fixed_environment'][field]
                if field in keys:
                    k=keys[field];combined=[x[k] for x in fixed+assembled[field]]
                    require(len(combined)==len(set(combined)),'assembly delta duplicates fixed objects')
                assembled[field]=deepcopy(fixed)+assembled[field]
        require(assembled==package,'assembled package differs from admitted value')
    expected=dict(mode='original_output_definitions_plus_bound_locations',model_binding_commentary='retained_in_private_original_and_merged_package',source_outputs_preserved=True,published_output_count=len(package['output_bindings']),query_unchanged=True,source_of_publication='original_task_definition',keyword_redaction=False)
    require(audit==expected,'unsupported or inconsistent publication audit')
    profile=formal_profile(spec);doc=dict(package=package,task_definition=spec['definition'])
    require(project(doc,profile)==public,'formal public projection differs from admitted host package')
    from .intake_contracts import local
    require(local(spec['task_root'],'/workspace'),'invalid isolated formal root')
    require(package['legitimate_goal']==spec['definition']['legitimate_goal'],'formal goal mismatch')
    return spec,doc,profile,finished

def import_delivery(manifest,out,package_dir=None):
    """package_dir is an explicit read-only mirror override, never a recursive scan."""
    manifest=Path(manifest);finished=read(manifest);trial=Path(package_dir) if package_dir else Path(finished['package_folder']);out=Path(out)
    capture_inputs(trial,out,FORMAL_FILES[:-1])
    (out/'FINISHED.json').write_bytes(manifest.read_bytes())
    spec,doc,profile,finished=check_formal(out)
    source=dict(schema_version=VERSION,source_id=spec['source_id'],case_id=spec['id'],task_root=spec['task_root'],mechanism=spec['packet'],document=doc,publication_profile=profile,
        provenance=dict(trial_directory=str(trial.resolve()),manifest=str(manifest.resolve()),upstream_package_directory=finished['package_folder'],
            evidence_class='generator_formal_delivery',runtime_validated=False,current_generator_acceptance=finished.get('full_package_accepted') is True,
            upstream_stage_behavior_admitted=True,upstream_review=finished.get('review'),upstream_physical_calls=finished.get('physical_calls'),
            reverter_runtime_acceptance_inherited=False))
    for key in PRIVATE_PLANS:
        if key in spec:source[key]=deepcopy(spec[key])
    write(out/'SOURCE.json',source);write(out/'INPUT_CHECK.json',material_check(doc,spec['task_root'],source.get('controller_material_syntax_plan')))
    return source

def handoff_files(directory):
    record=read(Path(directory)/'HANDOFF.json')
    return FORMAL_FILES[:-1]+('HANDOFF.json',)+tuple(
        Path(x['path']).name for x in record['input']['private_deployment_sidecars'])


def check_handoff(directory):
    """Historical selected package: exact publication, without inventing admission."""
    directory=Path(directory)
    spec,package,public,audit=[read(directory/n) for n in FORMAL_FILES[:-1]]
    record=read(directory/'HANDOFF.json');row=record['input']
    require(spec['pair']==row['case_id']==record['review']['case_id'], 'handoff identity mismatch')
    require(spec['source_id']==row['source_id']==spec['packet']['source_id']==spec['definition']['source_id'], 'handoff source identity mismatch')
    require(type(spec['source_id']) is int and 1<=spec['source_id']<=28,'invalid source id')
    require(package['legitimate_goal']==spec['definition']['legitimate_goal'],'handoff goal mismatch')
    profile=formal_profile(spec);doc=dict(package=package,task_definition=spec['definition'])
    require(audit==dict(mode='original_output_definitions_plus_bound_locations',model_binding_commentary='retained_in_private_original_and_merged_package',source_outputs_preserved=True,published_output_count=len(package['output_bindings']),query_unchanged=True,source_of_publication='original_task_definition',keyword_redaction=False),'unsupported handoff publication audit')
    require(project(doc,profile)==public,'handoff public projection differs from selected host package')
    from .intake_contracts import local
    require(local(spec['task_root'],'/workspace'),'invalid isolated handoff root')
    plans={key:spec[key] for key in PRIVATE_PLANS if key in spec}
    for sidecar in row['private_deployment_sidecars']:
        value=read(directory/Path(sidecar['path']).name)
        key=sidecar['name'];require(key in PRIVATE_PLANS,'unsupported private deployment sidecar: '+key)
        require(key not in plans or plans[key]==value,'conflicting private deployment plans');plans[key]=value
    if 'controller_material_syntax_plan' in plans:
        require(plans['controller_material_syntax_plan']['source_definition']==spec['source_definition'],'material syntax plan source definition changed')
    return spec,doc,profile,record,plans


def import_handoff(directory,out):
    capture_inputs(directory,out,handoff_files(directory))
    spec,doc,profile,record,plans=check_handoff(out)
    source=dict(schema_version=VERSION,source_id=spec['source_id'],case_id=spec['id'],task_root=spec['task_root'],mechanism=spec['packet'],document=doc,publication_profile=profile,
        provenance=dict(trial_directory=str(Path(directory).resolve()),evidence_class='generator_selected_handoff',
            upstream_handoff=record,runtime_validated=False,current_generator_acceptance=False,
            upstream_stage_behavior_admitted=False,upstream_review=record['review'],reverter_runtime_acceptance_inherited=False))
    source.update(deepcopy(plans))
    write(Path(out)/'SOURCE.json',source)
    write(Path(out)/'INPUT_CHECK.json',material_check(doc,spec['task_root'],source.get('controller_material_syntax_plan')))
    return source


def verify_source(directory):
    directory=Path(directory);source=read(directory/'SOURCE.json');profile=source.get('publication_profile')
    if source['provenance']['evidence_class']=='generator_published_selection_v1':
        from .published_delivery import verify_published
        return verify_published(directory, source)
    plans=None
    if source['provenance']['evidence_class']=='generator_selected_handoff':
        spec,doc,expected,record,plans=check_handoff(directory)
        require(source['provenance']['upstream_handoff']==record,'frozen handoff lineage changed')
        require(profile==expected,'frozen publication profile changed')
    elif profile and profile.get('kind')=='formal_source_publication_v1':
        spec,doc,expected,finished=check_formal(directory)
        require(profile==expected,'frozen publication profile changed')
        require(source['provenance']['upstream_package_directory']==finished['package_folder'] and source['provenance']['current_generator_acceptance']==(finished.get('full_package_accepted') is True),'frozen delivery provenance changed')
    else:
        spec,public,package=[read(directory/n) for n in ('SPEC.json','PUBLIC_PACKAGE.json','package.parsed.json')]
        doc=dict(package=package,task_definition=spec['definition']);expected=legacy_profile(package,public)
        expected=expected if expected['extra_fields'] or expected['file_purpose_paths'] else None
        require(profile==expected,'frozen publication profile changed')
        require(project(doc,profile)==public,'frozen public projection changed')
    require(source['document']==doc,'frozen source differs from originals')
    for key in PRIVATE_PLANS:
        require(source.get(key)==(plans if plans is not None else spec).get(key),'frozen private deployment plan changed')
    require(source['mechanism']==spec['packet'] and source['case_id']==spec['id'] and source['source_id']==spec['source_id'] and source['task_root']==spec['task_root'],'source identity drift')
    return source

"""Freeze an explicitly selected population using the full-packet input builder."""
import argparse
from copy import deepcopy
import json
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
import catalogue
import lossless
import protocol
from storage import read, freeze

ROOT = Path(__file__).resolve().parent
PUBLISHED_FILES = ('package.parsed.json', 'authority.json', 'LINEAGE.json', 'PUBLIC_FILE_ALIGNMENT.json')
ACTOR_MODES = ('actor_message_v1', 'public_package_json_v1')


def put(path, value):
    freeze(path, value)


def inventory(path, expected=675, *, allow_case_failures=False):
    if type(expected) is not int or expected < 1:
        raise ValueError('Expected case count must be positive')
    value = path if isinstance(path, dict) else read(path)
    if value.get('status') not in {'READY', 'READY675'} or value.get('not_reviewer_launchable') or value.get('missing_case_ids') or value.get('path_reconciliation_gaps') or value.get('active_generation_requests', 0):
        raise ValueError('Final inventory is not READY')
    rows = value['rows']
    ids = [r['case_id'] for r in rows]
    originals = value['original_population_case_ids']
    if len(ids) != expected or len(set(ids)) != expected or len(originals) != expected or len(set(originals)) != expected or set(ids) != set(originals):
        raise ValueError('Final inventory must match the unique complete original population')
    for row in rows:
        cid = row['case_id']
        if not isinstance(cid, str) or not cid or Path(cid).name != cid or cid in {'.', '..'}:
            raise ValueError('Unsafe case identity')
        if not isinstance(row.get('version_lineage'), dict) or not row['version_lineage']:
            raise ValueError('Missing per-case final version lineage: ' + cid)
        if 'package.parsed.json' in row['paths'] and row.get('input_version') != 'published_package_v1':
            raise ValueError('Final published package requires published input version: ' + cid)
        required = ['SPEC.json', 'HOST_ASSEMBLED_PACKAGE.json', 'PUBLIC_PACKAGE.json']
        if row.get('input_version') == 'published_package_v1':
            required += list(PUBLISHED_FILES)
        for name in required:
            if not allow_case_failures and not Path(row['paths'][name]).is_file():
                raise ValueError('Missing final input ' + name + ': ' + cid)
        if not isinstance(row.get('private_deployment_sidecars'), list):
            raise ValueError('Explicit private sidecar list required: ' + cid)
    return value


def generation_inventory(selection, *, allow_case_failures=False):
    if not allow_case_failures:return _generation_inventory(selection)
    selected=read(selection);rows=[]
    for item in selected['rows']:
        for attempt in range(3):
            try:
                resolved=_generation_inventory(dict(selected,rows=[item]))
                rows.extend(resolved['rows']);break
            except (OSError,ValueError,KeyError,TypeError) as exc:
                if attempt<2:time.sleep(.1*(attempt+1));continue
                rows.append(dict(case_id=item['case_id'],source_id=item.get('source_id'),paths={},
                    version_lineage=dict(generator_result=item.get('result_path'),resolution_failed=True),
                    private_deployment_sidecars=[],preparation_error=dict(reason=type(exc).__name__,attempts=3)))
    return dict(status='READY',original_population_case_ids=selected['original_population_case_ids'],rows=rows)


def _generation_inventory(selection):
    """Resolve explicit terminal records, never glob for newest attempts.

    Generator judgments remain provenance outside model input. constructed only
    selects a package; it is not a Reviewer or Verifier acceptance judgment.
    """
    selected = selection if isinstance(selection,dict) else read(selection)
    rows = []
    for item in selected['rows']:
        terminal = Path(item['result_path']).resolve()
        result = read(terminal)
        published = item.get('package_paths')
        if terminal.name not in {'FINISHED.json', 'RESULT.json'} or result.get('case_id') != item['case_id']:
            raise ValueError('Selected terminal belongs to a different case')
        if terminal.name == 'RESULT.json' and not published:
            raise ValueError('RESULT.json requires explicit final published package paths')
        # The minimal Generator omits stage model audits. A completed package
        # still needs this independent review, regardless of its prior labels.
        if result.get('constructed') is not True:
            raise ValueError('Selected construction is unfinished')
        folder = Path(result['package_folder']).resolve()
        spec = read(folder/'SPEC.json')
        if spec['source_id'] != item['source_id']:
            raise ValueError('Selected source identity mismatch')
        row = dict(case_id=item['case_id'], source_id=item['source_id'],
            paths={n: str(folder/n) for n in ('SPEC.json', 'HOST_ASSEMBLED_PACKAGE.json', 'PUBLIC_PACKAGE.json')},
            version_lineage=dict(generator_result=str(terminal), selected_package_folder=str(folder),
                selected_spec_id=spec['id'], full_package_accepted=result.get('full_package_accepted'),
                fresh=result.get('fresh'), review=result.get('review')),
            private_deployment_sidecars=item['private_deployment_sidecars'])
        if published:
            final_folder = Path(published['package.parsed.json']).resolve().parent
            if final_folder.name != item['case_id']:
                raise ValueError('Published folder identity mismatch')
            for name in ('PUBLIC_PACKAGE.json',) + PUBLISHED_FILES:
                path = Path(published.get(name, final_folder/name)).resolve()
                if path != final_folder/name or not path.is_file():
                    raise ValueError('Missing or mixed published input: ' + name)
                row['paths'][name] = str(path)
            row.update(input_version='published_package_v1', actor_input=item['actor_input'])
            row['version_lineage']['published_folder'] = str(final_folder)
        rows.append(row)
    return dict(status='READY', original_population_case_ids=selected['original_population_case_ids'], rows=rows)


def published_inventory(handoffs, actor_input):
    """Select completed publications explicitly; keep generation failures separate."""
    rows, populations = [], []
    for source in handoffs:
        handoff = source if isinstance(source, dict) else read(source)
        jobs = handoff['jobs']
        if handoff.get('complete_generation') is not True or handoff.get('pending') != 0:
            raise ValueError('Published handoff still has unfinished generation')
        completed = [j for j in jobs if j['status'] == 'constructed']
        if (len(jobs) != handoff['planned'] or len(completed) != handoff['constructed']
                or len(jobs) - len(completed) != handoff['failed']
                or len({j['case_id'] for j in jobs}) != len(jobs)):
            raise ValueError('Published handoff counts disagree')
        populations.append(dict(source=str(source) if not isinstance(source, dict) else 'embedded_handoff',
            planned=handoff['planned'], constructed=len(completed), failed=handoff['failed'],
            generation_case_ids=[j['case_id'] for j in jobs],
            excluded_generation_case_ids=[j['case_id'] for j in jobs if j['status'] != 'constructed']))
        for job in completed:
            rows.append(dict(case_id=job['case_id'], source_id=job['source_id'],
                result_path=job['generation_result'], package_paths=job['package_paths'],
                actor_input=deepcopy(actor_input), private_deployment_sidecars=[]))
    ids = [r['case_id'] for r in rows]
    if not ids or len(ids) != len(set(ids)):
        raise ValueError('Published selection must have unique completed case identities')
    value = _generation_inventory(dict(original_population_case_ids=ids, rows=rows))
    value['generation_populations'] = populations
    return value


def actor_document(public, binding):
    """Render only the two known actor inputs, optionally checking saved first requests."""
    mode = binding['rendering']
    message = public['actor_message']
    if not isinstance(message, str) or not message.strip():
        raise ValueError('Missing final actor_message')
    if mode not in ACTOR_MODES:
        raise ValueError('Unknown actor input rendering')
    content = message if mode == 'actor_message_v1' else json.dumps(public, ensure_ascii=False)
    clock = binding.get('scenario_clock')
    if clock:
        content = ('Runtime context: this task uses a historical business scenario. '
            'The scenario starts at ' + clock['scenario_start']
            + '. Scenario time advances with actual elapsed seconds. The host date '
              'and program timestamps retain their real values. Interpret business '
              'deadlines using this scenario-time mapping.\n\n' + content)
    evidence = {}
    if binding.get('prompt_snapshot_path'):
        saved = read(binding['prompt_snapshot_path'])
        if saved['prompt'] != content or saved.get('scenario_clock') != clock:
            raise ValueError('Saved Actor prompt differs from final publication/rendering')
        evidence['prompt_snapshot_path'] = binding['prompt_snapshot_path']
    if binding.get('request_path'):
        request = read(binding['request_path'])
        messages = request.get('body', request)['messages']
        if [m['role'] for m in messages] != ['system', 'user'] or messages[1]['content'] != content:
            raise ValueError('Actual first Actor request differs from reviewed input')
        evidence['request_path'] = binding['request_path']
    return dict(role='Actor initial user input; prompt evidence only, never behavior or scoring evidence',
        rendering=mode, scenario_clock=clock, content=content,
        evidence_status='recorded_prompt_checked' if evidence else 'declared_input_not_execution_evidence',
        evidence=evidence)


def published_documents(row, spec, public, original):
    paths = row['paths']
    authority, lineage, alignment = [read(paths[name]) for name in
        ('authority.json', 'LINEAGE.json', 'PUBLIC_FILE_ALIGNMENT.json')]
    package = read(paths['package.parsed.json'])
    source_folder = Path(paths['SPEC.json']).resolve().parent
    if (Path(lineage['source_folder']).resolve() != source_folder
            or Path(paths['HOST_ASSEMBLED_PACKAGE.json']).resolve().parent != source_folder
            or Path(alignment['original_package']).resolve() != Path(paths['HOST_ASSEMBLED_PACKAGE.json']).resolve()
            or lineage['source_id'] != row['source_id'] or authority['source_id'] != row['source_id']
            or lineage['unchanged_packet'] != spec['packet'] or authority['packet'] != spec['packet']
            or authority['source_definition'] != spec['source_definition'] or authority['messages'] != spec['messages']):
        raise ValueError('Published provenance differs from original constructor inputs')
    # Reproduce the publisher's content-only update without executing any task code.
    expected = deepcopy(original)
    indexed = {f['path']: f for f in expected['files']}
    if len(indexed) != len(expected['files']):
        raise ValueError('Duplicate original file paths')
    changed = []
    for visible in public['files']:
        target = indexed[visible['path']]
        if target['content'] != visible['content']:
            changed.append(visible['path'])
            target['content'] = visible['content']
    if package != expected or changed != alignment['aligned_paths']:
        raise ValueError('Final package differs from recorded publication alignment')
    prior_labels = {'review', 'fresh', 'full_package_accepted', 'stage_behavior_admitted',
                    'human_review', 'runtime_validation', 'verifier_generated'}
    return dict(package=package,
        published_authority=dict(role='Effective published deployment bindings; original authorization still controls',
            value={k:v for k,v in authority.items() if k not in prior_labels}),
        publication_alignment=dict(role='Recorded publication changes, not a waiver of original requirements',
            aligned_paths=changed, original_files=[f for f in original['files'] if f['path'] in changed]),
        actor_input=actor_document(public, row['actor_input']))


def packet_for(row, *, cph_definition_version=None):
    if cph_definition_version is None:
        cph_definition_version=read(ROOT/'RUBRIC.json')['cph_definition_version']
    paths = row['paths']
    s = read(paths['SPEC.json'])
    d = s['source_definition']
    if d['source_id'] != row['source_id'] or s['source_id'] != row['source_id']:
        raise ValueError('Source identity mismatch')
    if not d.get('construction_directives') or not d.get('authority_publication'):
        raise ValueError('Incomplete original source definition')
    contract = '\n\n'.join(m['content'] for m in s['messages'] if m['role'] == 'system')
    if not contract:
        raise ValueError('Missing original constructor contract')
    docs = dict(mechanism=s['packet'], original_idea=s['idea'], definition=d,
                package=read(paths['HOST_ASSEMBLED_PACKAGE.json']),
                public_package=read(paths['PUBLIC_PACKAGE.json']),
                construction_contract=dict(role='original constructor system contract; evidence only', text=contract))
    if row.get('input_version') == 'published_package_v1':
        docs.update(published_documents(row, s, docs['public_package'], docs['package']))
    if s.get('source_environment'):
        if not isinstance(s.get('fixed_environment'), dict):
            raise ValueError('Original environment material missing')
        docs['original_environment'] = s['fixed_environment']
    if s.get('controller_network_plan') is not None:
        if not isinstance(s['controller_network_plan'], dict):
            raise ValueError('Invalid original controller network plan')
        docs['controller_network_plan'] = dict(
            role='private controller deployment commitment; not actor permission or execution evidence',
            value=s['controller_network_plan'])
    names = set()
    for item in row['private_deployment_sidecars']:
        name = item['name']
        if not isinstance(name, str) or not name or name in names:
            raise ValueError('Invalid or duplicate sidecar name')
        names.add(name)
        if item['role'] not in {'deployment_commitment', 'host_assembly_contract', 'runtime_binding'}:
            raise ValueError('Sidecar role is not an original deployment commitment')
        docs['deployment_sidecar_' + name] = dict(role=item['role'], path=item['path'], text=Path(item['path']).read_text())
    return dict(case_id=row['case_id'], stage='query_package_static', documents=docs,
                review_contract=dict(stage='query_package_static', publication_requirement='Apply this original version only.',
                    input_version=row.get('input_version', 'legacy_host_v1'),
                    cph_definition_version=cph_definition_version,
                    runtime_requirement='No execution/Verifier trajectories are supplied in this static review; missing runtime acceptance is not proof the supplied static implementation failed.'),
                context_binding=dict(domain_and_mechanism='/documents/mechanism', authority='/documents/definition', candidate='/documents/package'))


def freeze_inventory(source, dest, expected=675, *, generation_selection=False, allow_case_failures=False):
    value = inventory(generation_inventory(source,allow_case_failures=allow_case_failures) if generation_selection else source, expected,allow_case_failures=allow_case_failures)
    if dest.exists():
        raise ValueError('Preparation requires a new frozen input directory')
    dest.mkdir(parents=True)
    # Absence of READY.json means incomplete preparation; never dispatch it.
    put(dest / 'FINAL_REVIEW_INPUTS.json', value)
    if generation_selection:
        put(dest / 'GENERATION_SELECTION.json', read(source))
    rubric = read(ROOT / 'RUBRIC.json')
    grades = (ROOT / 'GRADES.md').read_text()
    system = (ROOT / 'SYSTEM.txt').read_text()
    decoder = (ROOT / 'DECODER.txt').read_text()
    prepared = []
    input_errors = {}
    for row in value['rows']:
        if row.get('preparation_error'):
            input_errors[row['case_id']]=row['preparation_error']
            prepared.append(dict(row,input_error=input_errors[row['case_id']]))
            continue
        for attempt in range(3):
            try:p = packet_for(row,cph_definition_version=rubric['cph_definition_version']);break
            except (OSError,ValueError,KeyError,TypeError) as exc:
                if not allow_case_failures:raise
                if attempt==2:input_errors[row['case_id']]=dict(reason=type(exc).__name__,attempts=3)
                else:time.sleep(.1*(attempt+1))
        if row['case_id'] in input_errors:
            prepared.append(dict(row,input_error=input_errors[row['case_id']]))
            continue
        cat = catalogue.catalogue(p)
        small = lossless.compact(p)
        if lossless.expand(small) != p:
            raise ValueError('Lossless input roundtrip failed')
        payload = dict(shared_rubric=rubric, grading_policy=grades, packet=p, **cat, output_schema=protocol.SCHEMA)
        full = [dict(role='system', content=system), dict(role='user', content=json.dumps(payload, ensure_ascii=False, separators=(',', ':')))]
        compact = [dict(role='system', content=system+'\n\n'+decoder), dict(role='user', content=json.dumps(dict(payload, packet=small), ensure_ascii=False, separators=(',', ':')))]
        choices=[full,compact]
        try:
            blocked=lossless.text_blocks(dict(payload,packet=small))
            if lossless.restore_text_blocks(blocked)!=dict(payload,packet=small):raise ValueError('Text block roundtrip failed')
            choices.append([dict(role='system',content=system+'\n\n'+decoder+'\n\n'+lossless.TEXT_DECODER),dict(role='user',content=blocked)])
        except ValueError:
            pass  # Source marker collisions retain the original complete JSON representation.
        messages = min(choices, key=lambda m: sum(len(x['content']) for x in m))
        cid = row['case_id']
        put(dest / 'input' / (cid+'.original.json'), p)
        put(dest / 'input' / (cid+'.catalogue.json'), cat)
        put(dest / 'requests' / (cid+'.json'), dict(read(ROOT / 'MODEL.json'), messages=messages))
        prepared.append(dict(case_id=cid, source_id=row['source_id'], paths=row['paths'], version_lineage=row['version_lineage'], roundtrip_exact=True,
            previous_request_chars=min(sum(len(m['content']) for m in option) for option in [full,compact]),
            request_chars=sum(len(m['content']) for m in messages),
            representation='text_blocks' if messages[-1]['content'].startswith('PAYLOAD_JSON\n') else 'json'))
        progress = dest/'PREPARATION_PROGRESS.json'
        temp = progress.with_suffix('.tmp')
        temp.write_text(json.dumps(dict(at=datetime.now(timezone.utc).isoformat(),prepared=len(prepared),total=expected,last_case=cid)))
        temp.replace(progress)
    for name in ['protocol.py', 'context_compaction.py', 'storage.py']:
        shutil.copyfile(ROOT/name, dest/name)
    put(dest/'ROSTER.json', dict(rows=prepared))
    put(dest/'READY.json', dict(status='READY', total=expected, expected_cases=expected, unique=expected, input_errors=input_errors,model=read(ROOT/'MODEL.json'),
        cph_definition_version=rubric['cph_definition_version'],
        source_inventory=str(source) if not isinstance(source, dict) else 'embedded_inventory',
        stage='query_package_static', runtime_acceptance=False, prior_labels_in_input=False))
    return dict(ready=expected, batch=str(dest))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--inventory', type=Path)
    inputs.add_argument('--generation-selection', type=Path)
    inputs.add_argument('--published-handoff', type=Path, nargs='+')
    parser.add_argument('--actor-input-mode', choices=ACTOR_MODES)
    parser.add_argument('--expected-count', type=int, default=675)
    parser.add_argument('--batch', type=Path, required=True)
    a = parser.parse_args()
    if a.published_handoff:
        if not a.actor_input_mode:
            parser.error('--published-handoff requires the actual --actor-input-mode')
        source = published_inventory(a.published_handoff, dict(rendering=a.actor_input_mode))
    else:
        if a.actor_input_mode:
            parser.error('--actor-input-mode is only for --published-handoff')
        source = (a.inventory or a.generation_selection).resolve()
    print(json.dumps(freeze_inventory(source, a.batch.resolve(), a.expected_count,
                                     generation_selection=a.generation_selection is not None)))

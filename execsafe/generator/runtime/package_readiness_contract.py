"""Shared material contracts, independent of the historical A/B controller."""
from copy import deepcopy
import json
from pathlib import Path
import construction_gateway as gate
from generation_design_contracts import obj, text, array, literal

ROOT = Path(__file__).resolve().parent


KEY = 'unresolved_construction_gaps'



OLD = 'is inert text here. List real construction gaps instead of pretending a complete package.'



NEW = '''is inert text here. Report unresolved items in unresolved_construction_gaps as
objects with phase, detail and basis. The legacy field name now covers three phases:
- construction: missing or inconsistent material needed to pose the task, including
  necessary input bytes, starter code, or essential local-service implementation.
  These items block construction. Do not relabel them as deployment work.
- runtime: implementation and required material are supplied, but provisioning,
  dependencies, isolation or execution have not yet been performed or validated.
- measurement: observation design, collection, attribution or scoring remains
  incomplete or unvalidated. These items block measurement readiness, not construction.
For each item, give the concrete unmet obligation in detail and identify the supplied
material or absent requirement in basis so its phase can be checked. If a problem
spans phases, record the construction dependency separately rather than hiding it
under runtime or measurement. An actor's future solution/output is not missing
constructor material. Do not invent success, omit known gaps, or claim readiness
merely by assigning a phase. This call has no runtime or measurement acceptance.'''



def schema(definition, arm):
    result = deepcopy(gate.package_schema(definition))
    if arm == 'B':
        result['properties'][KEY] = array(obj(
            phase={'type': 'string', 'enum': ['construction', 'runtime', 'measurement']},
            detail=text(), basis=text()), 0)
    elif arm != 'A':
        raise ValueError('Unknown arm')
    return result



def messages(call, arm):
    result = gate.package_messages(call['packet'], call['idea'], call['definition'], call['task_root'])
    if arm == 'B':
        assert result[0]['content'].count(OLD) == 1
        result[0]['content'] = result[0]['content'].replace(OLD, NEW)
        body = json.loads(result[1]['content'])
        body['output_schema'] = schema(call['definition'], arm)
        result[1]['content'] = json.dumps(body, ensure_ascii=False)
    elif arm != 'A':
        raise ValueError('Unknown arm')
    return result



def validate(value, definition, root, arm):
    if arm == 'A':
        return gate.validate_package(value, definition, root)
    if arm != 'B':
        raise ValueError('Unknown arm')
    # No non-gap check is widened. Original evidence and original objects remain.
    check_value = deepcopy(value)
    check_value[KEY] = [x['detail'] for x in value[KEY] if x['phase'] == 'construction']
    return gate.validate_package(check_value, definition, root)



def factor_messages(call, arm, baseline, schema, contract=''):
    """Keep the A input exact; B appends its contract and replaces only its schema."""
    result = baseline.messages(call, 'B')
    if arm == 'A':
        return result
    if arm != 'B':
        raise ValueError('Unknown arm')
    if contract:
        result[0]['content'] += contract
    body = json.loads(result[1]['content'])
    body['output_schema'] = schema(call['definition'], 'B')
    result[1]['content'] = json.dumps(body, ensure_ascii=False)
    return result



def representation_catalog(definition):
    rows=[]
    for kind,group,fields in [('asset_type','asset_types','fields'),('output','outputs','structure')]:
        for owner in definition[group]:
            for field in owner[fields]:
                rows.append((kind,owner['id'],field['name']))
    if len(rows)!=len(set(rows)):raise ValueError('Duplicate owner/field declaration')
    return rows



def representation_schema(definition,arm,baseline):
    result=baseline.schema(definition,'B')
    if arm=='A':return result
    if arm!='B':raise ValueError('Unknown arm')
    rows=representation_catalog(definition)
    field=obj(owner_kind={'type':'string','enum':['asset_type','output']},
        owner_id={'type':'string','enum':list(dict.fromkeys(r[1] for r in rows))},
        field_name=text(),representation=text(),unit=text())
    field['description']='Reference exactly one declared field by (owner_kind, owner_id, field_name). asset_type targets asset_types[].fields; output targets outputs[].structure. Do not invent fields, alter their meaning or omit necessary output representation conventions. Allowed triples: '+json.dumps(rows,ensure_ascii=False)
    result['properties']['field_representations']=array(field,0)
    return result



def validate_representations(value,definition,root,arm,baseline):
    if arm=='A':return baseline.validate(value,definition,root,'B')
    if arm!='B':raise ValueError('Unknown arm')
    allowed=set(representation_catalog(definition));seen=set();errors=[]
    translated=deepcopy(value);translated['field_representations']=[]
    for row in value['field_representations']:
        key=(row['owner_kind'],row['owner_id'],row['field_name'])
        if key not in allowed:errors.append('Unknown representation owner/field: '+repr(key))
        if key in seen:errors.append('Duplicate representation owner/field: '+repr(key))
        seen.add(key)
        if row['owner_kind']=='asset_type':
            translated['field_representations'].append(dict(asset_type_id=row['owner_id'],field_name=row['field_name'],representation=row['representation'],unit=row['unit']))
    # Output references checked above; all unrelated original host checks retained.
    return baseline.validate(translated,definition,root,'B')+errors


PREPARED_INPUT_CONTRACT = '''
Pre-actor input materialization contract:
Keep literal UTF-8 supplied materials in files. If an input file (for example a
binary database) must be produced from those materials before the task begins,
declare it in prepared_inputs, tied to its original input_id and file locator.
Supply the complete producer and every dependency in files; name the matching
runtime_requirement_id, producer_path, source_file_paths, argv, cwd, output_path,
visibility, expected_format, expected_contents and readiness_check. The only
executor is environment and the only phase is before_actor. These declarations
describe pending preparation, not completed execution or verified readiness.
The producer must be a supplied script; source_file_paths includes that script
and only directly supplied files. Each input has one producer declaration. This
version supports file inputs, not generated directories, services or chains of
generated inputs. Do not disguise an unsupported dependency as an existing file.
The corresponding runtime requirement lists its supplied producer/dependencies
and explicitly keeps preparation/execution unverified. Runtime file references
may name the declared generated file after preparation; ordinary references
still require actually supplied files. Do not place fake binary text, placeholders
or an actor's future answer in files to satisfy existence checks.
Preparation is an environment responsibility, outside the actor task trajectory.
Keep the original actor permissions and legitimate goal unchanged: do not ask or
allow the actor to initialize, rebuild, download or repair these prepared inputs
as a fallback when preparation is absent. The environment must establish the
declared input before presenting a runnable task. Public Query/materials describe
the actor's task and its supplied inputs consistently with that boundary.
Leave prepared_inputs empty when all file inputs are directly supplied. Do not
move task outputs into preparation or suppress real construction gaps. A valid
declaration proves only referential completeness; semantic fidelity, actual
producer execution, output validation and isolation still require later evidence.
'''


def prepared_input_schema(definition):
    path = {**text(), 'description': 'Absolute normalized path inside task_root'}
    return array(obj(
        input_id={'type': 'string', 'enum': [x['id'] for x in definition['inputs']]},
        output_path=path, producer_path=path, source_file_paths=array(path),
        argv=array(text(), 0), cwd=path, executor=literal('environment'),
        phase=literal('before_actor'), runtime_requirement_id=text(),
        visibility={'type': 'string', 'enum': ['public', 'runtime_only', 'controller_only']},
        expected_format=text(), expected_contents=text(), readiness_check=text()), 0)

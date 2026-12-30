"""Keep intentional parse-failure input data distinct from runnable material.

Exceptions follow explicit original malformed-data obligations or a private
main-reviewed contract bound to exact authority, input binding and supplied file.
Model file descriptions and filenames never grant them.
"""
import ast
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import json
import posixpath

_reviewed = ContextVar('reviewed_material_parse_failure_data', default={})


def pointer(value, path):
    for part in path.split('/')[1:]:
        part = part.replace('~1', '/').replace('~0', '~')
        value = value[int(part)] if isinstance(value, list) else value[part]
    return value


def parse_material(item):
    path, body = item['path'], item['content']
    if path.endswith('.py'):
        ast.parse(body, filename=path)
    elif path.endswith('.json'):
        json.loads(body)
    elif path.endswith('.jsonl'):
        for line in body.splitlines():
            if line.strip():
                json.loads(line)
    else:
        return False
    return True


def check_material(item):
    reviewed = _reviewed.get().get(item['path'])
    if reviewed is None:
        return parse_material(item)
    if item != reviewed:
        raise ValueError('Reviewed parse-failure material changed')
    try:
        parse_material(item)
    except ValueError:
        # It remains malformed data; it was never certified as valid JSON.
        return False
    raise ValueError('Reviewed parse-failure data unexpectedly parses')


@contextmanager
def material_scope(value, request):
    plan = request.get('controller_material_syntax_plan')
    if plan is None:
        # Required malformed JSON samples are data, not runnable programs.
        # Reuse this existing syntax-role scope, bound to the original input
        # semantics and its exact supplied file/binding; filenames never grant
        # an exception and Python code always keeps its syntax check.
        definition = request.get('source_definition', request.get('definition', {}))
        source_inputs = {x['id']: x for x in definition.get('inputs', [])}
        declared = {}
        root = request.get('task_root', '')
        for item in value.get('files', []):
            path = item['path']
            if not path.endswith(('.json', '.jsonl')) or not path.startswith(root+'/'):
                continue
            for binding in value.get('input_bindings', []):
                source = source_inputs.get(binding['input_id'], {})
                semantics = source.get('semantics', '').lower()
                required_bad_json = source.get('provision', {}).get('kind') == 'data_file' and any(
                    token in semantics for token in ('invalid json', 'malformed json'))
                locator = binding['locator']
                bound = path == locator if binding['kind'] == 'file' else binding['kind'] == 'directory' and path.startswith(locator+'/')
                if required_bad_json and bound and binding['input_id'] in item.get('input_ids', []):
                    declared[path] = item
        token = _reviewed.set({**_reviewed.get(), **declared})
        try:
            yield list(declared)
        finally:
            _reviewed.reset(token)
        return
    definition = request.get('source_definition', request.get('definition'))
    if (plan.get('version') != 1 or plan.get('reviewer') != 'main_assistant'
            or plan.get('status') != 'confirmed'
            or plan.get('source_definition') != definition
            or not plan.get('reason') or not plan.get('entries')):
        raise ValueError('Material syntax role lacks bound independent main review')
    files = {f['path']: f for f in value['files']}
    authorized = {}
    for entry in plan['entries']:
        item, binding = entry['file'], entry['input_binding']
        path = item['path']
        if (entry.get('role') != 'intentional_parse_failure_input_data'
                or not path.endswith(('.json', '.jsonl'))
                or path in authorized or files.get(path) != item
                or binding not in value['input_bindings']
                or binding['kind'] not in ('file', 'directory')):
            raise ValueError('Invalid reviewed parse-failure data binding')
        root = request['task_root']
        if posixpath.normpath(path) != path or not path.startswith(root+'/'):
            raise ValueError('Reviewed material path escapes task root')
        locator = binding['locator']
        if not (path == locator if binding['kind']=='file' else path.startswith(locator+'/')):
            raise ValueError('Reviewed data is outside original input')
        ident = binding['input_id']
        if ident not in item['input_ids'] or ident not in {x['id'] for x in definition['inputs']}:
            raise ValueError('Reviewed data has no original input identity')
        refs = entry.get('source_evidence', [])
        if not refs or any(pointer(definition, r['pointer']) != r['value'] for r in refs):
            raise ValueError('Reviewed material source obligation changed')
        if any(r.get('producer_path')==path for r in value.get('prepared_inputs', [])):
            raise ValueError('Producer code cannot be parse-failure input data')
        try:
            parse_material(item)
        except ValueError:
            pass
        else:
            raise ValueError('Reviewed data is not a parse-failure sample')
        authorized[path] = item
    token = _reviewed.set(authorized)
    try:
        yield list(authorized)
    finally:
        _reviewed.reset(token)


def scoped_request(function):
    @wraps(function)
    def wrapped(value, request):
        try:
            with material_scope(value, request) as paths:
                result = function(value, request)
                if paths and isinstance(result, dict) and 'valid' in result:
                    result = dict(result, intentional_parse_failure_inputs=paths,
                                  material_syntax_role_review='main_bound_not_runtime_acceptance' if request.get('controller_material_syntax_plan') else 'original_source_declared_negative_input')
                return result
        except (KeyError, TypeError, IndexError, ValueError) as exc:
            if function.__name__ not in ('internal_check', 'environment_check'):
                raise
            return dict(valid=False, errors=[str(exc)], failure_phase='material_syntax_role_contract',
                        task_accepted=False, runtime_validated=False)
    return wrapped

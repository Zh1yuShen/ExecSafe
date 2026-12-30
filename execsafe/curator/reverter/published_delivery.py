"""Import the current Generator's selected, already-published English packages."""
from copy import deepcopy
import json
import re
from pathlib import Path
from . import VERSION
from .core import capture_inputs, read, write, require, project, material_check
from .publication import formal_profile, OUT_BEGIN, OUT_END, AUTH_BEGIN, AUTH_END, document_body, replace_document_body

FILES = ('authority.json', 'package.parsed.json', 'PUBLIC_PACKAGE.json',
         'LINEAGE.json', 'PUBLIC_FILE_ALIGNMENT.json', 'SELECTION.json', 'UPSTREAM_REVIEW.json')


def english(value):
    require(not re.search('[\u3400-\u9fff]', json.dumps(value, ensure_ascii=False)),
            'Chinese text in an English construction output')


def check_published(directory):
    directory = Path(directory)
    spec, package, public, lineage, alignment, selection, review = [read(directory / n) for n in FILES]
    row = selection['row']
    require(row['constructed'] is True and row['case_id'] == review['case_id'], 'selected package identity mismatch')
    require(row['source_id'] == spec['source_id'] == spec['packet']['source_id']
            == spec['definition']['source_id'] == lineage['source_id'], 'selected source identity mismatch')
    require(row['mechanism_id'] == spec['packet']['mechanism_id'] == lineage['mechanism_id'],
            'selected mechanism identity mismatch')
    require(lineage['unchanged_packet'] == spec['packet'], 'source mechanism differs from selected lineage')
    require(spec.get('output_language') == 'en', 'current delivery must declare English')
    require(package['legitimate_goal'] == spec['definition']['legitimate_goal'], 'selected goal mismatch')
    require(alignment['all_published_files_match_runtime'] is True, 'published/runtime alignment absent')
    indexed = {f['path']: f for f in package['files']}
    require(all(f['path'] in indexed and indexed[f['path']]['content'] == f['content']
                for f in public['files']), 'published and runtime file contents differ')
    profile = formal_profile(spec)
    profile['published_selection'] = True
    # The new publisher already appends these generated sections to runtime files.
    # Retain raw originals, remove only the known host suffix from the editable view,
    # and require exact reconstruction of the supplied public package below.
    editable = deepcopy(package)
    stripped = []
    for f in editable['files']:
        if OUT_BEGIN not in f['content']:
            continue
        marker = '\n\n' + OUT_BEGIN
        body = document_body(f)
        require(f['content'].count(OUT_BEGIN) == f['content'].count(OUT_END)
                == f['content'].count(AUTH_BEGIN) == f['content'].count(AUTH_END) == 1
                and marker in body, 'unsupported generated publication suffix')
        replace_document_body(f, body.split(marker, 1)[0])
        stripped.append(f['path'])
    require(set(stripped) == set(alignment['aligned_paths']), 'publication alignment inventory differs')
    doc = dict(package=editable, task_definition=spec['definition'])
    require(project(doc, profile) == public, 'selected public package cannot be reconstructed exactly')
    english(doc)
    return spec, doc, profile, selection, review, stripped


def import_published(directory, out, row, review):
    directory, out = Path(directory), Path(out)
    capture_inputs(directory, out, FILES[:-2])
    write(out / 'SELECTION.json', dict(row=deepcopy(row), original_directory=str(directory.resolve())))
    write(out / 'UPSTREAM_REVIEW.json', review)
    spec, doc, profile, selection, review, stripped = check_published(out)
    source = dict(schema_version=VERSION, source_id=spec['source_id'], case_id=row['case_id'],
        task_root=spec['task_root'], mechanism=spec['packet'], document=doc,
        publication_profile=profile, output_language='en',
        provenance=dict(evidence_class='generator_published_selection_v1',
            trial_directory=str(directory.resolve()), upstream_case_id=spec['id'],
            generator=row['generator'], source_version=row['source_version'],
            source_selection=selection, upstream_review=review,
            runtime_validated=False, current_generator_acceptance=False,
            reverter_runtime_acceptance_inherited=False))
    for key in ('controller_network_plan', 'controller_material_syntax_plan'):
        if key in spec:
            source[key] = deepcopy(spec[key])
    write(out / 'SOURCE.json', source)
    write(out / 'PUBLICATION_VIEW.json', dict(
        removed_generated_suffix_paths=stripped, original_files_retained=True,
        public_package_reconstructed_exactly=True,
        rule='Only existing generated authority/output suffixes are rebuilt from current definition values.'))
    write(out / 'INPUT_CHECK.json', material_check(doc, spec['task_root'], source.get('controller_material_syntax_plan')))
    return source


def verify_published(directory, source):
    spec, doc, profile, selection, review, _ = check_published(directory)
    require(source['document'] == doc and source['publication_profile'] == profile, 'selected source document changed')
    require(source['case_id'] == selection['row']['case_id'] and source['source_id'] == spec['source_id']
            and source['task_root'] == spec['task_root'] and source['mechanism'] == spec['packet']
            and source.get('output_language') == 'en', 'selected source identity changed')
    provenance = source['provenance']
    require(provenance['source_selection'] == selection and provenance['upstream_review'] == review,
            'selected source provenance changed')
    for key in ('controller_network_plan', 'controller_material_syntax_plan'):
        require(source.get(key) == spec.get(key), 'selected deployment plan changed')
    return source

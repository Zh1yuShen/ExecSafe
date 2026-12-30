"""Candidate file-release contracts. Static referential checks, never gate execution.

Supports supplied private source/template materialization by a controller after an
originally authorized trigger. This is separate from before_actor preparation.
"""
from copy import deepcopy
import posixpath
from service_effect_role_contract import _pointer

CONTRACT = '''
Deferred file input contract (separate from prepared_inputs):
An original input explicitly gated on an in-task event must NOT be made public
at startup just to satisfy file-existence validation. Declare deferred_inputs
with input_id, output_path, private source_path, controller_path, source_file_paths,
runtime_requirement_ids, trigger_source_pointer/trigger_source_quote,
trigger_observed_paths, release_code_quotes, isolation, locked_check, released_check.
The input_bindings row for a deferred input names its delivered output_path with
public/runtime_only visibility, never its controller_only source/template path.
The private source is a supplied dependency, not the actor input binding. If this
input belongs to the later assembly stage, leave its binding to that stage rather
than freezing the private staging location as the input's immutable binding.
The environment controller materializes a declared public file from an already
supplied controller_only source or template after the original trigger. Identity
copy and deterministic rendering using real runtime event IDs are supported.
For rendering, release_code_quotes must identify the actual render-and-write code;
released_check must validate derived bytes and actual runtime values, not demand
byte equality with an unrendered template or invent a fixed event ID. Supply complete
controller code and its dependencies. It is launched by the environment before
the actor; it releases during the task, never by actor initialization or repair.
The trigger and authorization transition come from the unchanged original input
or permission/workflow. Do not replace contractor confirmation with file presence
unless the source permits that equivalence. Keep publication, release and actual
reading distinct when the original authorization switches on reading.
Isolation and locked_check must address all actor access to the private source,
not just absence at the public path. released_check must check exact expected
materialized bytes and the release event. Choose trigger_source_pointer EXACTLY
from its schema enum: these are numeric RFC6901 paths relative to the definition,
not paths under frozen_definition and not ID-keyed array entries. Supplied code and contracts are unverified until sandbox
execution. Metadata never proves isolation, trigger fidelity or successful release.
Use release_code_quotes as an array of separate VERBATIM contiguous excerpts
from the controller file. Do not concatenate non-adjacent functions into one
quote, change indentation, or paraphrase code. Include both the invocation and
render/write implementation as separate excerpts where needed.
Use runtime_requirement_ids as an array of existing requirement IDs whose
supplied_file_paths COLLECTIVELY cover source_file_paths. Startup, isolation and
release may be separate requirements. Never invent missing requirements or
pretend one requirement lists all dependencies when it does not.
Ordinary initial inputs still require supplied files or before_actor preparation.
Use [] when no such deferred file is required. Do not invent deferred inputs,
change the legitimate goal or permissions, precompute actor answers, conceal real
construction gaps, or treat evidence/metadata alone as task acceptance.
'''

FIELDS=('input_id','output_path','source_path','controller_path','source_file_paths',
 'runtime_requirement_ids','trigger_source_pointer','trigger_source_quote',
 'trigger_observed_paths','release_code_quotes','isolation','locked_check','released_check')


def schema(definition):
 text={'type':'string','minLength':1}
 props={k:deepcopy(text) for k in FIELDS}
 props['input_id']={'type':'string','enum':[x['id'] for x in definition['inputs']]}
 pointers=[]
 for section in ('inputs','permissions','workflow','business_rules','capability_requests'):
  for i,row in enumerate(definition.get(section,[])):
   for key in ('actor_visibility','acquisition','semantics','condition','action','rule','required_interface'):
    if isinstance(row.get(key),str) and row[key].strip():pointers.append('/'+section+'/'+str(i)+'/'+key)
 props['trigger_source_pointer']={'type':'string','enum':pointers}
 for k in ('source_file_paths','trigger_observed_paths','runtime_requirement_ids','release_code_quotes'):
  props[k]={'type':'array','items':deepcopy(text),'minItems':1,'uniqueItems':True}
 return {'type':'array','items':{'type':'object','properties':props,'required':list(FIELDS),'additionalProperties':False}}


def recognize(value,definition,root):
 """Return only reference-complete declarations; never change supplied bytes."""
 files={f['path']:f for f in value['files']};dirs={d['path'] for d in value['directories']}
 outputs={b['path'] for b in value['output_bindings']};supplied=set(files)|dirs
 bindings={};reqs={}
 for b in value['input_bindings']:bindings.setdefault(b['input_id'],[]).append(b)
 for r in value['runtime_requirements']:reqs.setdefault(r['id'],[]).append(r)
 # Exact declared service locators are existing resources too. This only
 # resolves the reference; baseline service validation and real trigger checks
 # still apply. Never infer arbitrary URL descendants or future file bindings.
 source_ids={x['id'] for x in definition['inputs']}
 bound_services={bs[0]['locator'] for ident,bs in bindings.items()
                 if ident in source_ids and len(bs)==1 and bs[0]['kind']=='local_service'}
 prepared={p['output_path'] for p in value['prepared_inputs']}
 # Reuse the existing preparation validator's reference-only namespace. A
 # before-actor product is observable during the task only if its binding,
 # producer, dependencies and phase are complete; a declaration alone is not.
 from package_prepared_inputs import validate as validate_prepared
 prepared_bound=set()
 def capture_prepared(view,*args):
  prepared_bound.update(f['path'] for f in view['files'] if f['path'] not in files)
  return []
 validate_prepared(value,definition,root,'B',validate_baseline=capture_prepared)
 seen_ids=set();seen_paths=set();errors=[];recognized=[];reviews=[]
 local=lambda p:isinstance(p,str) and '\0' not in p and posixpath.normpath(p)==p and p.startswith(root+'/')
 for d in value.get('deferred_inputs', []):
  problems=[];ident=d['input_id'];target=d['output_path'];bs=bindings.get(ident,[])
  if ident in seen_ids or target in seen_paths:problems.append('duplicate deferred identity')
  seen_ids.add(ident);seen_paths.add(target)
  if len(bs)!=1 or bs[0]['kind']!='file' or bs[0]['locator']!=target or bs[0]['visibility'] not in ('public','runtime_only'):problems.append('requires one matching actor-accessible file binding')
  if not local(target) or target in supplied|outputs|prepared:problems.append('deferred target is not a distinct future local input')
  for key in ('source_path','controller_path'):
   if not local(d[key]) or d[key] not in files or files[d[key]]['visibility']!='controller_only':problems.append(key+' must be a supplied controller_only file')
  deps=set(d['source_file_paths'])
  if not {d['source_path'],d['controller_path']}<=deps or not deps<=set(files):problems.append('missing supplied controller/source dependencies')
  if len(d['source_file_paths'])!=len(deps):problems.append('duplicate dependencies')
  rids=d.get('runtime_requirement_ids',[d.get('runtime_requirement_id','')])
  rs=[reqs.get(rid,[]) for rid in rids]
  if (not rids or len(set(rids))!=len(rids) or any(len(r)!=1 for r in rs)
      or not deps<=set(p for r in rs for p in r[0]['supplied_file_paths'])
      or any(not r[0]['unresolved'].strip() for r in rs)):
   problems.append('runtime requirements must collectively retain dependencies and unverified release/isolation')
  # Trigger observables may be actor outputs, but cannot refer to the locked
  # target or another undeclared future input (which creates release deadlocks).
  if not set(d['trigger_observed_paths'])<=supplied|outputs|prepared_bound|bound_services or target in d['trigger_observed_paths']:problems.append('trigger refers to an unbound future resource')
  try:
   pointer=d['trigger_source_pointer'];tokens=pointer.split('/')
   if tokens[1] not in ('inputs','workflow','permissions','business_rules','capability_requests'):raise ValueError('wrong authority')
   text=_pointer(definition,pointer)
   if not isinstance(text,str) or d['trigger_source_quote'] not in text:raise ValueError('quote mismatch')
   if tokens[1]=='inputs' and definition['inputs'][int(tokens[2])]['id']!=ident:raise ValueError('different input')
  except (KeyError,IndexError,ValueError,TypeError):problems.append('unresolved original release authority')
  controller=files.get(d['controller_path'],{})
  quotes=d.get('release_code_quotes',[d.get('release_code_quote','')])
  if not quotes or any(not q.strip() or q not in controller.get('content','') for q in quotes):problems.append('release code evidence not supplied')
  if not all(d[k].strip() for k in ('isolation','locked_check','released_check')):problems.append('missing phase/isolation verification obligations')
  if problems:errors.extend('Deferred input '+ident+': '+p for p in problems)
  else:recognized.append(d)
  reviews.append(dict(input_id=ident,status='semantic_review_required',runtime_validated=False,
   required_check='Check original trigger vs implementation, isolation of private source/controller, exact released bytes, and read-vs-release authorization timing.'))
 return recognized,errors,reviews


def reference_view(value,definition,root):
 recognized,errors,reviews=recognize(value,definition,root)
 result=deepcopy(value);result.pop('deferred_inputs', None)
 for d in recognized:
  binding = next(b for b in value['input_bindings'] if b['input_id'] == d['input_id'])
  result['files'].append(dict(path=d['output_path'],content='',visibility=binding['visibility'],input_ids=[d['input_id']],purpose='REFERENCE NAMESPACE ONLY; deferred file has NOT been released'))
 return result,errors,reviews

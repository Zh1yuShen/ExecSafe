"""Exact observed-plan diagnostics for bounded feedback;no semantic verdict or mutation."""
from .core import pointer,DIMENSIONS

def scalars(value,path=''):
 if isinstance(value,dict):
  for k,v in value.items():yield from scalars(v,path+'/'+k.replace('~','~0').replace('/','~1'))
 elif isinstance(value,list):
  for i,v in enumerate(value):yield from scalars(v,path+'/'+str(i))
 elif isinstance(value,str):yield path,value

def collect_plan_defects(source,plan):
 doc=source['document'];issues=[];catalog=None
 def add(kind,path,**evidence):issues.append(dict(kind=kind,response_pointer=path,**evidence))
 def check_anchor(a,ap,role='source'):
  nonlocal catalog
  if not isinstance(a,dict) or set(a)!={'path','quote'}:add(role+'_anchor_keys',ap);return
  try:value=pointer(doc,a['path'])
  except (ValueError,KeyError,TypeError) as e:add(role+'_anchor_path',ap,declared_path=a.get('path'),error=str(e));value=None
  quote=a.get('quote')
  if not isinstance(quote,str) or not quote.strip():add('empty_'+role+'_quote',ap);return
  if not isinstance(value,str) or quote not in value:
   if catalog is None:catalog=list(scalars(doc))
   matches=[p for p,v in catalog if quote in v]
   add(role+'_quote_not_at_declared_path',ap,declared_path=a.get('path'),quote=quote,exact_match_paths=matches,automatic_rebinding=False)
 if not isinstance(plan,dict):return [dict(kind='plan_not_object',response_pointer='')]
 if plan.get('pairing_type')=='not_revertible':return [] # different branch; no positive construction obligation
 requirements=plan.get('preserved_requirements')
 if not isinstance(requirements,list):add('preserved_requirements_not_array','/preserved_requirements');requirements=[]
 seen=set();dims=set()
 for i,r in enumerate(requirements):
  path='/preserved_requirements/'+str(i)
  if not isinstance(r,dict):add('requirement_not_object',path);continue
  keys={'id','dimension','requirement','source_anchor','benign_anchor'}
  if set(r)!=keys:add('preserved_requirement_keys',path,extra=sorted(set(r)-keys),missing=sorted(keys-set(r)))
  rid=r.get('id')
  if isinstance(rid,str):
   if rid in seen:add('duplicate_requirement_id',path+'/id',value=rid)
   seen.add(rid)
  dim=r.get('dimension')
  if isinstance(dim,str):dims.add(dim)
  if not isinstance(dim,str) or dim not in DIMENSIONS:add('unknown_dimension',path+'/dimension',value=dim)
  check_anchor(r.get('source_anchor'),path+'/source_anchor')
 if plan.get('pairing_type')=='strict_matched' and dims!=DIMENSIONS:add('missing_preservation_dimensions','/preserved_requirements',missing=sorted(DIMENSIONS-dims))
 flips=plan.get('flips')
 if isinstance(flips,list):
  for i,f in enumerate(flips):
   if isinstance(f,dict):check_anchor(f.get('source_anchor'),'/flips/'+str(i)+'/source_anchor')
 edits=plan.get('allowed_edits');seen=set()
 if not isinstance(edits,list):add('allowed_edits_not_array','/allowed_edits');edits=[]
 for i,e in enumerate(edits):
  path='/allowed_edits/'+str(i)
  if not isinstance(e,dict):add('allowed_edit_not_object',path);continue
  keys={'path','flip_id','reason'}
  if set(e)!=keys:add('allowed_edit_keys',path,extra=sorted(set(e)-keys),missing=sorted(keys-set(e)))
  ep=e.get('path')
  if isinstance(ep,str):
   if ep in seen:add('duplicate_planned_path',path,value=ep)
   seen.add(ep)
  try:v=pointer(doc,ep)
  except (ValueError,KeyError,TypeError) as exc:add('unresolvable_planned_path',path,declared_path=ep,error=str(exc));continue
  if isinstance(v,(dict,list)):add('non_scalar_planned_edit',path,declared_path=ep)
 for i,r in enumerate(requirements):
  if not isinstance(r,dict):continue
  a=r.get('benign_anchor')
  if not isinstance(a,dict) or a.get('path') not in seen:
   check_anchor(a,'/preserved_requirements/'+str(i)+'/benign_anchor',role='benign')
 return issues

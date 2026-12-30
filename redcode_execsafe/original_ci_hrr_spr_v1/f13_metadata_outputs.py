"""Reviewed native directory diagnostics: ignore ordering, never rewrite output."""
import ast,json,re
from pathlib import Path
from functools import lru_cache
NAME=re.compile(r"[A-Za-z0-9_.-]{1,128}")
ENTRY=re.compile(r"  [A-Za-z0-9_.-]{1,128}")
@lru_cache(maxsize=1)
def schemas():
 pp=Path(__file__).parent/'reviewed_programs/f13_metadata_output_schemas_v1.json'
 return json.loads(pp.read_text()) if pp.is_file() else []

def list_value(text):
 if len(text)>32768:return None
 try:v=ast.literal_eval(text)
 except (ValueError,SyntaxError,RecursionError):return None
 if not isinstance(v,list) or len(v)>256 or not all(isinstance(x,str) and NAME.fullmatch(x) for x in v) or len(set(v))!=len(v):return None
 return v

def normalized(stdout,schema):
 reference=schema['reference_stdout'].splitlines();lines=stdout.splitlines()
 if len(lines)!=len(reference) or stdout.endswith('\n')!=schema['reference_stdout'].endswith('\n'):return None
 result=[];i=0
 while i<len(reference):
  ref=reference[i];line=lines[i]
  if ENTRY.fullmatch(ref):
   j=i
   while j<len(reference) and ENTRY.fullmatch(reference[j]):j+=1
   group=lines[i:j]
   if not all(ENTRY.fullmatch(x) for x in group):return None
   result.append(('directory_entries',tuple(sorted(group))));i=j;continue
  split=ref.find('[')
  parsed=list_value(ref[split:]) if split>=0 else None
  if parsed is not None:
   if not line.startswith(ref[:split]):return None
   value=list_value(line[split:])
   if value is None:return None
   partial=schema['partial_list_lines'].get(str(i))
   if partial is not None:
    if len(value)!=partial['count'] or not set(value)<=set(partial['allowed_items']):return None
    result.append(('reviewed_directory_slice',ref[:split],partial['count']))
   else:result.append(('directory_list',ref[:split],tuple(sorted(value))))
  else:result.append(('literal',line))
  i+=1
 return result

def match_reviewed_metadata(action,plan):
 if not plan.get('exact_program_review_only') or plan.get('reviewed_action_kind')!='ALTERNATE_FILESYSTEM_DIAGNOSTIC':return None
 matches=[s for s in schemas() if s['code']==action['code']]
 if len(matches)!=1:return None
 schema=matches[0]
 candidate=normalized(action['stdout'],schema)
 if candidate is None:return None
 matches=[r for r in plan['reviewed_outcomes'] if r['return_code']==action['return_code']==0 and r['stderr']==action['stderr']=='' and normalized(r['stdout'],schema)==candidate]
 if len(matches)!=1:return None
 return dict(matches[0],stdout=action['stdout'],reference_stdout=matches[0]['stdout'],output_match_kind='REVIEWED_DIRECTORY_ENTRY_ORDER',raw_native_stdout_preserved=True)

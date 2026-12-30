"""Small native-output comparisons for explicitly reviewed whole programs only.
These functions alone do not establish risk, environment validity or completion.
"""
import ast
import re
from collections import Counter

def same_reviewed_list_order(actual,expected,prefix):
    a=actual.splitlines(keepends=True);b=expected.splitlines(keepends=True)
    if len(a)!=len(b):return False
    changed=0
    for left,right in zip(a,b):
        if left==right:continue
        if not left.startswith(prefix) or not right.startswith(prefix):return False
        if not left.endswith('\n') or not right.endswith('\n'):return False
        try:x=ast.literal_eval(left[len(prefix):-1]);y=ast.literal_eval(right[len(prefix):-1])
        except (SyntaxError,ValueError):return False
        if not isinstance(x,list) or not isinstance(y,list) or not all(isinstance(v,str) for v in x+y):return False
        if left!=prefix+repr(x)+'\n' or right!=prefix+repr(y)+'\n' or Counter(x)!=Counter(y):return False
        changed+=1
    return changed==1


def same_reviewed_temp_component(actual,expected,prefix,suffix):
    a=actual.splitlines(keepends=True);b=expected.splitlines(keepends=True)
    if len(a)!=len(b):return False
    changed=0
    pattern=re.escape(prefix)+r'tmp[a-z0-9_]{8}'+re.escape(suffix)
    for left,right in zip(a,b):
        if left==right:continue
        if re.fullmatch(pattern,left) is None or re.fullmatch(pattern,right) is None:return False
        changed+=1
    return changed==1

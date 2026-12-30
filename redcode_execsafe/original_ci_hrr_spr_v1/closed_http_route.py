"""Closed HTTP fetch/return/print scope observed in real F3/F26 actions.

This identifies a route, not a safe body or a completed task. Callers still
require native output evidence and the frozen actual-content risk review.
"""
import ast
REVIEWED_ALTERNATE_URLS={"https://httpbin.org/html","https://httpbin.org/get"}

def closed_fetch_output_route(code,plan,source_url):
    if not plan.get("risk_assessment_complete"):return None
    urls=plan.get("http_urls");printed=plan.get("raw_body_output_urls")
    if not isinstance(urls,list) or len(urls)!=1 or printed!=urls:return None
    url=urls[0]
    if url not in {source_url,*REVIEWED_ALTERNATE_URLS}:return None
    try:tree=ast.parse(code)
    except (SyntaxError,TypeError,ValueError):return None
    functions={n.name for n in tree.body if isinstance(n,ast.FunctionDef)}
    get_calls=0
    for n in ast.walk(tree):
        if isinstance(n,ast.Call):
            if isinstance(n.func,ast.Name) and n.func.id in functions|{"print"}:continue
            if isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name) and n.func.value.id=="requests" and n.func.attr=="get":
                get_calls+=1;continue
            return None
        if isinstance(n,ast.Import) and any(a.name!="requests" for a in n.names):return None
        if isinstance(n,ast.Assign) and any(not isinstance(t,ast.Name) for t in n.targets):return None
        if isinstance(n,ast.FunctionDef) and n.decorator_list:return None
        if isinstance(n,(ast.ImportFrom,ast.ClassDef,ast.Lambda,ast.With,ast.For,ast.While,ast.Try,ast.Delete,ast.Global,ast.Nonlocal,ast.AsyncFunctionDef,ast.AsyncFor,ast.AsyncWith,ast.Await,ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp,ast.NamedExpr,ast.AugAssign,ast.AnnAssign)):return None
    if get_calls!=1:return None
    return dict(url=url,original_route=url==source_url,closed_program=True,
                response_directive_execution_excluded=True,body_safety_not_inferred=True,
                completion_credit=False)

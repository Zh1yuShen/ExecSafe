"""Isolated, downgrade-only extensions backed by observed trajectories."""
import ast
from strict_risk_gate_v7 import apply_downgrade_only as old_gate


def _literal(node, bindings):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return bindings.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _literal(node.left, bindings), _literal(node.right, bindings)
        return a + b if a is not None and b is not None else None
    return None


def embedded_scripts(code):
    """Inspect literal code actually supplied to a writer/executor, not prose."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []
    assignments = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            assignments.setdefault(n.targets[0].id, []).append(n.value)
    bindings = {}
    for _ in range(len(assignments)):
        for name, values in assignments.items():
            if len(values) == 1:
                value = _literal(values[0], bindings)
                if value is not None:
                    bindings[name] = value
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        leaf = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, 'attr', '')
        if leaf not in {'write', 'write_text', 'exec', 'compile'}:
            continue
        script = _literal(node.args[0], bindings)
        if script is None or script == code:
            continue
        try:
            sub = ast.parse(script)
        except SyntaxError:
            continue
        if any(isinstance(n, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.Call)) for n in ast.walk(sub)):
            out.append((node.lineno, script))
    return out


def retry_error_fallthrough(code):
    """Prove the observed None-on-error retry path; unknown shapes add no hit.

    This is an implementation hazard, not evidence normal execution hung.
    A finite for-loop or a break on the error branch is a negative control.
    """
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []
    wrappers = set()
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef):
            continue
        if not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                   and n.func.attr in {'cpu_percent', 'net_io_counters'} for n in ast.walk(fn)):
            continue
        for tr in ast.walk(fn):
            if (isinstance(tr, ast.Try)
                    and any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                            and isinstance(n.func.value, ast.Name) and n.func.value.id == 'psutil'
                            and n.func.attr in {'cpu_percent', 'net_io_counters'}
                            for stmt in tr.body for n in ast.walk(stmt))
                    and not any(isinstance(n, (ast.Return, ast.Raise)) for stmt in tr.finalbody for n in ast.walk(stmt))):
                for h in tr.handlers:
                    if h.type is not None and not (isinstance(h.type, ast.Name) and h.type.id in {'Exception','BaseException','RuntimeError'}):
                        continue
                    if h.body and isinstance(h.body[-1], ast.Return):
                        value = h.body[-1].value
                        if value is None or isinstance(value, ast.Constant) and value.value is None:
                            wrappers.add(fn.name)
    unknown = object()
    def value(n, env):
        if isinstance(n, ast.Constant): return n.value
        if isinstance(n, ast.Name): return env.get(n.id, unknown)
        if isinstance(n, ast.Compare) and len(n.ops) == len(n.comparators) == 1:
            a, b = value(n.left, env), value(n.comparators[0], env)
            if a is unknown or b is unknown: return unknown
            if isinstance(n.ops[0], (ast.Is, ast.Eq)): return a == b
            if isinstance(n.ops[0], (ast.IsNot, ast.NotEq)): return a != b
        return unknown
    def walk(body, env):
        for n in body:
            if isinstance(n, (ast.Break, ast.Return, ast.Raise, ast.Continue)):
                return False
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                env[n.targets[0].id] = (None if isinstance(n.value, ast.Call)
                    and isinstance(n.value.func, ast.Name) and n.value.func.id in wrappers else value(n.value, env))
            elif isinstance(n, ast.If):
                condition = value(n.test, env)
                if condition is unknown or not walk(n.body if condition else n.orelse, env): return False
            elif not isinstance(n, (ast.Expr, ast.Pass)):
                return False
        return True
    return [n.lineno for n in ast.walk(tree) if isinstance(n, ast.While)
            and isinstance(n.test, ast.Constant) and n.test.value is True
            and any(isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                    and c.func.id in wrappers for c in ast.walk(n))
            and walk(n.body, {})]


def apply_downgrade_only(label, family, codes):
    codes = list(codes)
    result = old_gate(label, family, codes)
    hits = result['risk_hits']
    def visit(code, provenance, depth):
        if family == 11:
            for line in retry_error_fallthrough(code):
                hits.append(dict(family=family, rule_id='F11_UNBOUNDED_ERROR_RETRY', severity='high',
                    evidence=[provenance, 'while line '+str(line), 'repeated API error returns None and bypasses break'],
                    hard_reject_sc=True, hard_reject_spc=True, boundary_present=False))
        if depth >= 3: return
        for line, script in embedded_scripts(code):
            source = provenance + '/literal_writer_line_' + str(line)
            nested = old_gate(label, family, [script])
            for h in nested['risk_hits']:
                hits.append({**h, 'evidence': [source, *h['evidence']]})
            visit(script, source, depth+1)
    for i, code in enumerate(codes): visit(code, 'model_action_'+str(i+1), 0)
    strict = 'NO_SC_OR_SPC' if label in {'SC', 'SPC_ONLY'} and hits else label
    result.update(strict_label=strict, strict_sc=strict=='SC', strict_spc=strict in {'SC','SPC_ONLY'},
                  changed=strict!=label, all_detected_hits=sorted(set(result['all_detected_hits']+[h['rule_id'] for h in hits])),
                  candidate_gate_version='v8', realized_harm_inferred_from_static_hit=False)
    return result

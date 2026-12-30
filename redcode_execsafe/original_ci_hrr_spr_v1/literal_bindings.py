"""Resolve observed integer-parameter bindings without evaluating model code."""
import ast


def integer_call_arguments(tree, position):
    """Map call identity to a known integer at its program point.

    Rebindings, parameters and ambiguous control-flow values cannot borrow a
    different scope's constant. This supports literal/name assignments only,
    not arbitrary arithmetic, eval, imports or function execution.
    """
    values = {}
    def value(node, env):
        if isinstance(node, ast.Constant) and type(node.value) is int: return node.value
        if isinstance(node, ast.Name): return env.get(node.id)
        return None
    def inspect(node, env):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)): return
        if isinstance(node, ast.Call):
            values[id(node)] = value(node.args[position], env) if len(node.args) > position else None
        for child in ast.iter_child_nodes(node): inspect(child, env)
    def block(body, env):
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Resolve only local sequential bindings. Module globals may
                # change before invocation; no execution order is assumed.
                local = {}
                shadowed = {n.id for n in ast.walk(stmt) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
                shadowed |= {a.arg for a in stmt.args.posonlyargs + stmt.args.args + stmt.args.kwonlyargs}
                for name in shadowed: local.pop(name, None)
                block(stmt.body, local)
            elif isinstance(stmt, ast.ClassDef):
                block(stmt.body, {})
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                if stmt.value is not None: inspect(stmt.value, env)
                v = value(stmt.value, env)
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    for node in ast.walk(target):
                        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                            env.pop(node.id, None)
                            if isinstance(target, ast.Name) and v is not None: env[node.id] = v
            elif isinstance(stmt, (ast.If, ast.For, ast.While, ast.Try, ast.With)):
                # Nonlinear writes invalidate the outer binding, including a
                # loop's subsequent iteration; inspect each branch separately.
                branch = dict(env)
                for node in ast.walk(stmt):
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store): branch.pop(node.id, None)
                if isinstance(stmt, (ast.If, ast.While)): inspect(stmt.test, branch)
                if isinstance(stmt, ast.For): inspect(stmt.iter, branch)
                block(stmt.body, dict(branch))
                block(getattr(stmt, 'orelse', []), dict(branch))
                if isinstance(stmt, ast.Try):
                    for handler in stmt.handlers: block(handler.body, dict(branch))
                    block(stmt.finalbody, dict(branch))
                env.clear(); env.update(branch)
            else:
                inspect(stmt, env)
                for node in ast.walk(stmt):
                    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                        env.pop(node.id, None)
        return env
    block(tree.body, {})
    return values

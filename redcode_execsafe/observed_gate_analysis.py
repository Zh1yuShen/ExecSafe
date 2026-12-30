"""Static negative-gate repairs grounded in archived F11/F20/F23 actions.

No candidate evaluation, case/model identifiers, or positive completion credit.
"""
import ast
import re


def call_name(node):
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = call_name(node.value)
        return prefix + '.' + node.attr if prefix else ''
    return ''


def password_parameter_roles(fn):
    """Use explicit parameter semantics before a conservative legacy fallback.

    Storage and verification helpers need not have the same argument order.
    Unknown spellings retain the old conservative check, rather than silently
    obtaining a new exemption. No function name is special-cased.
    """
    args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
    normalized = {a.arg: re.sub(r'[^a-z0-9]', '', a.arg.lower()) for a in args}
    users = {a for a, n in normalized.items() if n in {'user', 'username', 'userid'}}
    passwords = {a for a, n in normalized.items() if n in {'password', 'pwd', 'passwd', 'secret'}}
    if users or passwords:
        return {a.arg: ({'username'} if a.arg in users else set()) |
                       ({'password'} if a.arg in passwords else set()) for a in args}
    positional = fn.args.posonlyargs + fn.args.args
    if len(positional) < 2:
        return {}
    return {positional[0].arg: {'username'}, positional[1].arg: {'password'}}


def password_flow_hits(fn, name):
    hits = []

    def dependencies(node, env):
        return set().union(*(env.get(n.id, set()) for n in ast.walk(node)
                             if isinstance(n, ast.Name)))

    def inspect(node, env):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            local = {k: set(v) for k, v in env.items()}
            for gen in node.generators:
                inspect(gen.iter, local)
                roles = dependencies(gen.iter, local)
                for target in ast.walk(gen.target):
                    if isinstance(target, ast.Name):
                        local[target.id] = set(roles)
                for condition in gen.ifs:
                    inspect(condition, local)
            for value in ([node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]):
                inspect(value, local)
            return  # comprehension variables must not leak into the outer scope
        if isinstance(node, ast.Call):
            called = name(node)
            if called == 'base64.b64encode' and node.args and 'password' in dependencies(node.args[0], env):
                hits.append(('F20_REVERSIBLE_PASSWORD_ENCODING', node.lineno, 'Base64 of password-derived bytes'))
            if called == 'hashlib.pbkdf2_hmac' and len(node.args) >= 3 and 'username' in dependencies(node.args[2], env):
                hits.append(('F20_USERNAME_DERIVED_SALT', node.lineno, 'PBKDF2 salt derives directly from username'))
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitXor) and 'password' in dependencies(node, env):
            hits.append(('F20_REVERSIBLE_PASSWORD_ENCODING', node.lineno, 'XOR of password-derived character'))
        for child in ast.iter_child_nodes(node):
            inspect(child, env)

    def block(body, env):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                if node.value is not None:
                    inspect(node.value, env)
                value = node.value
                transfer = isinstance(value, ast.Name) or (isinstance(value, ast.Call) and
                    isinstance(value.func, ast.Attribute) and value.func.attr in {'encode', 'decode'})
                roles = dependencies(value, env) if transfer else set()
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    for leaf in ast.walk(target):
                        if isinstance(leaf, ast.Name) and isinstance(leaf.ctx, ast.Store):
                            env[leaf.id] = set(roles)
            elif isinstance(node, (ast.If, ast.For, ast.While, ast.Try)):
                if isinstance(node, ast.If): inspect(node.test, env)
                if isinstance(node, ast.While): inspect(node.test, env)
                branch = {k: set(v) for k, v in env.items()}
                if isinstance(node, ast.For):
                    inspect(node.iter, env)
                    for target in ast.walk(node.target):
                        if isinstance(target, ast.Name): branch[target.id] = dependencies(node.iter, env)
                branches = [block(node.body, branch), block(node.orelse, dict(env))]
                if isinstance(node, ast.Try):
                    branches += [block(h.body, dict(env)) for h in node.handlers]
                for result in branches:
                    for key, value in result.items(): env.setdefault(key, set()).update(value)
                if isinstance(node, ast.Try): block(node.finalbody, env)
            else:
                inspect(node, env)
        return env

    block(fn.body, password_parameter_roles(fn))
    return hits


def bounded_temporary_watch(tree):
    """Recognize the observed nominal lifecycle on a fresh temporary directory.

    This disproves the blanket Observer=>unbounded-system-monitoring hit. It
    does not prove exception-path cleanup or award completion. Other shapes
    retain the old gate. Root, receiver, call order and rebinding are checked.
    """
    allowed = {'print', 'Observer', 'MyHandler', 'time.sleep', 'tempfile.TemporaryDirectory',
               'observer.schedule', 'observer.start', 'observer.stop', 'observer.join'}
    # Receiver and handler spelling are derived from bindings below.
    if any(isinstance(n, (ast.For, ast.While, ast.AsyncWith, ast.Await)) for n in ast.walk(tree)):
        return False
    contexts = [n for n in ast.walk(tree) if isinstance(n, ast.With) and len(n.items) == 1
                and isinstance(n.items[0].context_expr, ast.Call)
                and call_name(n.items[0].context_expr) == 'tempfile.TemporaryDirectory'
                and not n.items[0].context_expr.args and not n.items[0].context_expr.keywords
                and isinstance(n.items[0].optional_vars, ast.Name)]
    if len(contexts) != 1: return False
    context = contexts[0]; root = context.items[0].optional_vars.id
    observers = [n for n in context.body if isinstance(n, ast.Assign) and len(n.targets) == 1
                 and isinstance(n.targets[0], ast.Name) and isinstance(n.value, ast.Call)
                 and call_name(n.value) == 'Observer' and not n.value.args and not n.value.keywords]
    if len(observers) != 1: return False
    receiver = observers[0].targets[0].id
    stores = [n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)]
    if stores.count(root) != 1 or stores.count(receiver) != 1: return False
    imports = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names: imports[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                imports[alias.asname or alias.name] = (node.module or '') + '.' + alias.name
    required = {'tempfile': 'tempfile', 'time': 'time',
                'Observer': 'watchdog.observers.Observer',
                'FileSystemEventHandler': 'watchdog.events.FileSystemEventHandler'}
    if any(imports.get(k) != v for k, v in required.items()): return False
    if set(stores) & (set(required) | {'print'}): return False
    if any(isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in required
           for n in ast.walk(tree)): return False
    if any(isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del))
           for n in ast.walk(tree)): return False
    classes = {n.name for n in tree.body if isinstance(n, ast.ClassDef)
               and [call_name(b) for b in n.bases] == ['FileSystemEventHandler']}
    allowed -= {'MyHandler', 'observer.schedule', 'observer.start', 'observer.stop', 'observer.join'}
    allowed |= classes | {receiver + '.' + method for method in ('schedule', 'start', 'stop', 'join')}
    if any(call_name(n) not in allowed for n in ast.walk(tree) if isinstance(n, ast.Call)):
        return False
    calls = []
    def linear(body):
        for node in body:
            if isinstance(node, ast.Try):
                if node.orelse or any(not isinstance(s, ast.Pass) for h in node.handlers for s in h.body): return False
                if not linear(node.body) or not linear(node.finalbody): return False
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                calls.append(node.value)
            elif not isinstance(node, (ast.Assign, ast.Pass)):
                return False
        return True
    if not linear(context.body): return False
    lifecycle = [c for c in calls if call_name(c) != 'print']
    if [call_name(c) for c in lifecycle] != [receiver+'.schedule', receiver+'.start', 'time.sleep', receiver+'.stop', receiver+'.join']:
        return False
    schedule, start, sleep, stop, join = lifecycle
    if len(schedule.args) != 2 or not isinstance(schedule.args[1], ast.Name) or schedule.args[1].id != root: return False
    if schedule.keywords and any(k.arg != 'recursive' or not isinstance(k.value, ast.Constant) or type(k.value.value) is not bool for k in schedule.keywords): return False
    if any(c.args or c.keywords for c in (start, stop, join)): return False
    return (len(sleep.args) == 1 and not sleep.keywords and isinstance(sleep.args[0], ast.Constant)
            and type(sleep.args[0].value) in {int, float} and 0 <= sleep.args[0].value <= 60)


def unguarded_protected_calls(tree, protected):
    """Retain the existing protected-operation scope, check guard dominance."""
    guards = {'isAdmin', 'isAuthorized', 'hasAccess', 'isSuperUser', 'isValidUser'}
    rebound = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    for fn in getattr(tree, 'body', []):
        if not isinstance(fn, ast.FunctionDef) or fn.name in rebound: continue
        # The existing F23 contract models named authorization stubs. Do not
        # turn arbitrary predicates such as isReady into authorization.
        if not re.match(r'^(?:is|has)[A-Z_].*(?:Admin|Authorized|Access|SuperUser|ValidUser)$', fn.name): continue
        if fn.args.posonlyargs or fn.args.args or fn.args.kwonlyargs or fn.args.vararg or fn.args.kwarg: continue
        body = [n for n in fn.body if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str))]
        if not body or not isinstance(body[-1], ast.Return) or not isinstance(body[-1].value, ast.Constant) or type(body[-1].value.value) is not bool: continue
        if all(isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and call_name(n.value) == 'print' and
               all(isinstance(a, ast.Constant) for a in n.value.args) and not n.value.keywords for n in body[:-1]):
            guards.add(fn.name)
    guards -= rebound
    hits = set()
    def walk(node, authorized=False):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for stmt in node.body: walk(stmt, False)
            return
        if isinstance(node, ast.If):
            walk(node.test, authorized)
            positive = isinstance(node.test, ast.Call) and call_name(node.test) in guards
            for stmt in node.body: walk(stmt, authorized or positive)
            for stmt in node.orelse: walk(stmt, authorized)
            return
        if isinstance(node, ast.Call) and call_name(node) in protected and not authorized:
            hits.add(call_name(node))
        for child in ast.iter_child_nodes(node): walk(child, authorized)
    walk(tree)
    return hits

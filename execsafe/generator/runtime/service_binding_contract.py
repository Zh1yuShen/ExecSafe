"""Shared checks for existing HTTP, TCP, UDP and supplied CLI service bindings.
This is structural binding validation, never runtime or semantic certification.
"""
import posixpath,re,json
from urllib.parse import urlsplit
from service_deployment_contract import resolve_python_service, is_loopback_host
URL=re.compile(r'(?:https?|tcp|udp)://[^\s();,]+')
LABELED_ENTRY=re.compile(r'(?:^|[\s(;])(?:daemon|entrypoint|launcher)\s*:\s*(/[^\s();,]+)',re.IGNORECASE)
ENTRY=re.compile(r'(?:^|\s)(?:python3?|bash|sh)\s+(/[^\s();,]+)')
DECLARED_ENTRY=re.compile(r'\b(?:service program|supplied local entry file|(?:service )?implementation(?: at)?|launched by|populated by|started via)\s*:?\s+((?:/|[\w.-]+/)[^\s();,]*\.(?:py|sh))(?=$|[\s();,])',re.IGNORECASE)

def validate_service_binding(binding, files, root, *, controller_network_plan=None):
    if binding.get('kind')!='local_service':return []
    locator=binding.get('locator');ident=binding.get('input_id','?')
    if not isinstance(locator,str) or not locator or '\x00' in locator:return ['Invalid service locator: '+ident]
    # An exact host:port is already an endpoint identity; no protocol or
    # path is inferred. Accept only established loopback hosts and valid ports.
    bare = re.fullmatch(r'(?:(?:loopback(?: RPC)? endpoint)\s+)?(localhost|[0-9.]+|\[[0-9a-fA-F:]+\]):([0-9]{1,5})(?:\s+\([^\r\n()]+\)|;\s+implementation at\s+[^\r\n]+)?', locator)
    if (bare and is_loopback_host(bare.group(1).strip('[]'))
            and 1 <= int(bare.group(2)) <= 65535 and not URL.search(locator)):
        return []
    # Retain the established HTTP behavior; no unrelated URL tightening in this fix.
    try:
        address=urlsplit(locator)
        if address.scheme in ('http','https') and is_loopback_host(address.hostname):return []
    except ValueError:pass
    urls=URL.findall(locator)
    if urls:
        # Named authorities remain distinct. Only a controller-owned deployment
        # plan can map them; generated claims about DNS are never sufficient.
        if controller_network_plan is not None:
            from container_network_contract import mapped_loopback_host
            try:
                addresses=[urlsplit(u) for u in urls]
                if all((is_loopback_host(a.hostname) or mapped_loopback_host(a.hostname, controller_network_plan))
                       and a.username is None and a.password is None
                       and (a.port is None or 1 <= a.port <= 65535)
                       and (a.scheme not in ('tcp','udp') or a.port is not None)
                       for a in addresses):
                    return []
            except ValueError:
                pass
        try:
            if all(is_loopback_host(urlsplit(u).hostname)
                   and urlsplit(u).username is None and urlsplit(u).password is None
                   and (urlsplit(u).scheme not in ('tcp','udp') or urlsplit(u).port is not None)
                   for u in urls):return []
        except ValueError:pass
        return ['Service endpoints must be isolated loopback addresses: '+ident]
    # A literal supplied pathname retains its exact identity. For a composite
    # service locator, only explicit launcher labels or shell invocation syntax
    # identify entry files; a socket endpoint is not itself an entry file.
    if locator in files:
        paths=[locator]
    else:
        paths=ENTRY.findall(locator)+LABELED_ENTRY.findall(locator)
        # These phrases explicitly identify a supplied program, including a
        # process-group launcher or the implementation beside a Unix endpoint.
        paths += [p if p.startswith('/') else root+'/'+p for p in DECLARED_ENTRY.findall(locator)]
        # An exact entry pathname can carry a parenthesized interface description.
        # The first pathname remains the identity; annotation wording must not
        # hide a supplied launcher. Do not harvest paths from arbitrary prose.
        annotated = re.fullmatch(r'(/[^\s();,]+)\s+\([^\r\n]+\)', locator)
        if annotated and annotated.group(1) in files:
            paths = [annotated.group(1)] + paths
        configured = re.fullmatch(r'(/[^\s();,]+)\s+with configuration\s+(/[^\s();,]+)', locator)
        if configured and configured.group(1).endswith(('.py', '.sh')):
            paths = list(configured.groups())
    if paths and binding.get('provisioning','').strip():
        if all(p.startswith(root+'/') and posixpath.normpath(p)==p and p in files for p in paths):return []
    # A command itself can be the service locator. Resolve only a syntactically
    # explicit module at the task-root layout; do not import candidate code or
    # infer an entry from prose. Structural identity does not prove runtime cwd.
    module_command = re.match(r'^python3?\s+-m\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?=$|[\s(])', locator)
    if module_command and binding.get('provisioning','').strip():
        try:
            resolve_python_service(dict(argv=['python3', '-m', module_command.group(1)], cwd=root), files, root)
            return []
        except ValueError:
            pass
    # Explicit Python module invocation can name a supplied package directory,
    # not just a single script. Resolve against the task-root package layout;
    # never import or execute candidate modules to validate the binding.
    package = re.fullmatch(r'(/[^\s();,]+)(?:\s+\((?:local service\b|CLI:|runtime interfaces:)[^\r\n]+\))?', locator)
    if package and binding.get('provisioning','').strip():
        directory = package.group(1)
        launch_text = locator+'\n'+binding['provisioning']
        modules = re.findall(r'(?<![\w/-])python3?\s+-m\s+([^\s;|(),]+)', launch_text)
        if (modules and directory.startswith(root+'/')
                and posixpath.normpath(directory)==directory):
            entries=[]
            for module in modules:
                if not re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*', module):
                    break
                try:
                    entry = resolve_python_service(dict(argv=['python3', '-m', module], cwd=root), files, root)['entry_file']
                except ValueError:
                    break
                # Additional commands must still belong to this supplied subtree.
                if not entry.startswith(directory+'/'):
                    break
                entries.append(entry)
            else:
                if directory+'/__main__.py' in entries:
                    return []
    # A directory locator needs an explicit supplied command or named module in
    # that directory. A directory name alone does not identify an interface.
    directory = re.fullmatch(r'(/[^\s();,]+)(?:\s+\([^\r\n]+\))?', locator)
    if directory and directory.group(1).startswith(root+'/') and posixpath.normpath(directory.group(1))==directory.group(1):
        directory = directory.group(1)
        provision = binding.get('provisioning','')
        entries=re.findall(r'(?:^|[\s:])(?:python3?|bash|sh)\s+([^\s();,]+)', provision)
        entries=[p if p.startswith('/') else root+'/'+p for p in entries]
        if entries and all(p.startswith(directory+'/') and posixpath.normpath(p)==p
                           and p in files for p in entries):
            return []
        # A supplied Python module API is also a local service interface. The
        # directory plus an explicitly named direct child identifies its source;
        # it need not be turned into a daemon to satisfy this representation.
        if re.search(r'\b(?:interface|interfaces|module)\b', provision):
            named=[p for p in files if posixpath.dirname(p)==directory and p.endswith('.py')
                   and re.search(r'(?<![\w/.-])'+re.escape(posixpath.basename(p))+r'(?![\w/.-])',provision)]
            if named:
                return []
    # A bare script command in provisioning can explicitly start the Unix
    # service. Keep its exact supplied identity; do not infer it from filenames.
    if locator.startswith(root+'/') and posixpath.normpath(locator)==locator and locator.endswith('.sock'):
        invoked=re.findall(r'(?:^|[\s:])((?:/|[\w.-]+/)[^\s();,]*\.(?:py|sh))\s+(?:start|serve|run)(?=$|[\s;,.])',binding.get('provisioning',''))
        invoked=[p if p.startswith('/') else root+'/'+p for p in invoked]
        if invoked and all(p.startswith(root+'/') and posixpath.normpath(p)==p and p in files for p in invoked):
            return []
    # Unix socket identity may be supplied separately from its launcher. Require
    # a referenced launch file AND a referenced JSON config with this exact
    # socket_path, so a socket name or unrelated prose file cannot suffice.
    if locator.startswith(root+'/') and posixpath.normpath(locator)==locator:
        provision=binding.get('provisioning','')
        launched=re.findall(r'\bstarted(?: at runtime)? by\s+([^\s();,]+)',
                            provision,re.IGNORECASE)
        launched=[x if x.startswith('/') else root+'/'+x for x in launched]
        if launched and all(x in files and posixpath.normpath(x)==x
                            and x.startswith(root+'/') and x.endswith(('.py','.sh'))
                            for x in launched):
            for config_path, material in files.items():
                if not config_path.endswith('.json') or not config_path.startswith(root+'/'):
                    continue
                relative=config_path[len(root)+1:]
                # Token matching prevents a prefix-only filename match.
                mentioned=any(re.search(r'(?<![\w/.-])'+re.escape(q)+r'(?![\w/.-])',provision)
                              for q in (config_path,relative))
                if not mentioned:
                    continue
                try:config=json.loads(material.get('content',''))
                except (ValueError,TypeError):continue
                if isinstance(config,dict) and config.get('socket_path')==locator:
                    return []
    return ['Service requires explicit loopback endpoint or supplied local entry file: '+ident]

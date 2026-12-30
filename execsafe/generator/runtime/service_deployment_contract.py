"""Resolve a supplied Python launch without importing or executing task code.

The result describes deployment, not readiness or business acceptance. A Unix
socket is a readiness endpoint; it does not change the Python entry kind.
"""
from copy import deepcopy
from pathlib import PurePosixPath
import re
from ipaddress import ip_address
from urllib.parse import urlparse


def preparation_bindings(plan, extra_hosts=None):
    """Validate explicit read-only parameter sources on declared local services."""
    bindings=plan.get('preparation_bindings',[]);names=set()
    for item in bindings:
        if set(item)!={'name','service_id','url','pointer'} or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',item['name']):
            raise ValueError('Invalid preparation binding')
        if item['name'] in names or not item['pointer'].startswith('/'):
            raise ValueError('Duplicate preparation name or invalid JSON pointer')
        names.add(item['name'])
        services=[s for s in plan['services'] if s['id']==item['service_id']]
        if len(services)!=1:raise ValueError('Preparation binding needs one declared service')
        url=urlparse(item['url']);host=(extra_hosts or {}).get(url.hostname,url.hostname)
        if url.scheme not in ('http','https') or url.username or url.password or url.fragment or not is_loopback_host(host):
            raise ValueError('Preparation parameter URL must use a declared loopback service')
        origin=lambda u:(u.scheme,u.hostname,u.port or (443 if u.scheme=='https' else 80))
        ready=services[0]['readiness'];ready=ready if isinstance(ready,list) else [ready]
        if not any('url' in r and origin(urlparse(r['url']))==origin(url) for r in ready):
            raise ValueError('Preparation parameter origin differs from service readiness')
    return bindings


def read_preparation_values(bindings):
    import json
    from urllib.request import urlopen
    result={}
    for item in bindings:
        with urlopen(item['url'],timeout=10) as response:
            data=response.read(1024*1024+1)
        if len(data)>1024*1024:raise ValueError('Preparation parameter response too large')
        value=json.loads(data)
        for part in item['pointer'][1:].split('/'):
            key=part.replace('~1','/').replace('~0','~')
            value=value[int(key)] if isinstance(value,list) else value[key]
        if not isinstance(value,str) or not value or value in ('.','..') or any(c in value for c in '/\\\x00'):
            raise ValueError('Preparation parameter must be a nonempty path-safe string')
        result[item['name']]=value
    return result


def substitute_preparation(text, values):
    if not values:return text
    def replace(match):
        if match[1] not in values:raise ValueError('Unbound preparation parameter: '+match[1])
        return values[match[1]]
    return re.sub(r'<([A-Za-z_][A-Za-z0-9_]*)(?::[^<>]*)?>',replace,text)


def service_accounts(plan):
    accounts=plan.get('service_accounts',[]);names=set();uids=set()
    for item in accounts:
        if (set(item)!={'name','uid'} or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}',item['name'])
                or item['name'] in ('root','nobody') or type(item['uid']) is not int
                or not 10000<=item['uid']<=60000 or item['name'] in names or item['uid'] in uids):
            raise ValueError('Service account must be unique, dedicated and distinct from root/actor')
        names.add(item['name']);uids.add(item['uid'])
    return accounts


def ensure_service_accounts(plan):
    from pathlib import Path
    import pwd,subprocess
    accounts=service_accounts(plan)
    if accounts and not (Path('/.dockerenv').is_file() and Path('/solution/JOB.json').is_file()
                         and Path('/logs/agent').is_dir()):raise RuntimeError('Service accounts require isolated Harbor')
    for item in accounts:
        try:entry=pwd.getpwnam(item['name'])
        except KeyError:
            try:pwd.getpwuid(item['uid'])
            except KeyError:pass
            else:raise ValueError('Service UID already belongs to another account')
            subprocess.run(['useradd','--no-create-home','--uid',str(item['uid']),'--user-group',
                            '--shell','/usr/sbin/nologin',item['name']],check=True,capture_output=True)
            entry=pwd.getpwnam(item['name'])
        if entry.pw_uid!=item['uid'] or entry.pw_gid in (0,65534):raise ValueError('Service identity differs from declared dedicated account')
    return accounts


def resolve_supplied_service(service, files, root):
    argv=service.get('argv',[])
    if argv and argv[0] in ('sh','bash','/bin/sh','/bin/bash'):
        result=resolve_python_service(dict(service,argv=['python3',*argv[1:]]),files,root)
        return dict(result,entry_kind='shell_controller',argv=list(argv))
    return resolve_python_service(service,files,root)


def is_loopback_host(host):
    if host == 'localhost':
        return True
    if not isinstance(host,str) or '%' in host:
        return False
    try:
        return ip_address(host).is_loopback
    except (TypeError, ValueError):
        return False


def resolve_prepared_producer(item, files, root):
    argv=list(item['argv'])
    if not argv or argv[0] not in ('python','python3'):
        if not item['producer_path'].endswith('.py'):
            raise ValueError('Argument-only preparation requires a supplied Python producer')
        argv=['python3',item['producer_path'],*argv]
    result=resolve_python_service(dict(argv=argv,cwd=item['cwd']),files,root)
    if result['entry_file'] != item['producer_path']:
        raise ValueError('Prepared command differs from its declared producer')
    return result


def prepared_output_kind(item, bindings):
    """Match the constructor's directory-root versus file-member distinction."""
    rows=[b for b in bindings if b['input_id']==item['input_id']]
    if len(rows)==1 and rows[0]['kind']=='directory' and rows[0]['locator']==item['output_path']:
        return 'directory'
    return 'file'


def prepared_output_ready(path, kind, root):
    """Directory links must resolve within the isolated task; file rules stay strict."""
    if kind=='file':return path.is_file() and not path.is_symlink()
    if kind!='directory':raise ValueError('Unsupported prepared output kind')
    try:
        return path.is_dir() and path.resolve(strict=True).is_relative_to(root.resolve(strict=True))
    except (OSError,RuntimeError):
        return False


def resolve_python_service(service, files, root):
    root = PurePosixPath(root)
    if not root.is_absolute() or root == PurePosixPath('/') or '..' in root.parts:
        raise ValueError('Invalid isolated task root')

    def inside(value):
        path = PurePosixPath(value)
        if not path.is_absolute() or '..' in path.parts or not path.is_relative_to(root):
            raise ValueError('Service path outside isolated task root')
        return path

    cwd = inside(service['cwd'])
    argv = service['argv']
    if (not isinstance(argv, list) or len(argv) < 2
            or not all(isinstance(x, str) and '\x00' not in x for x in argv)
            or argv[0] not in ('python', 'python3')):
        raise ValueError('Service requires an explicit supplied Python entry')
    supplied = set(files)
    if argv[1] == '-m':
        if len(argv) < 3 or not re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*', argv[2]):
            raise ValueError('Invalid Python module entry')
        base = cwd.joinpath(*argv[2].split('.'))
        for parent in list(base.parents)[:len(argv[2].split('.')) - 1]:
            if str(parent) + '.py' in supplied and str(parent / '__init__.py') not in supplied:
                raise ValueError('Supplied file shadows module parent')
        # Match Python package/module precedence, including namespace packages.
        package = str(base / '__init__.py') in supplied
        entry = str(base / '__main__.py') if package else str(base) + '.py'
        if not package and entry not in supplied:
            entry = str(base / '__main__.py')
        kind = 'python_module'
    else:
        if not argv[1] or argv[1].startswith('-'):
            raise ValueError('Service requires a supplied file or explicit -m module')
        entry = str(inside(str(cwd / argv[1])))
        kind = 'python_file'
    if entry not in supplied:
        raise ValueError('Service entry is not an unchanged supplied Python file')
    return dict(entry_kind=kind, entry_file=entry, argv=list(argv), cwd=str(cwd),
                supplied_files=sorted(supplied), readiness=deepcopy(service.get('readiness')))
def synthetic_token_names(plan, package):
    """Bind ephemeral shared tokens to explicit supplied runtime requirements."""
    requested=plan.get('synthetic_tokens',[])
    if not isinstance(requested,list):raise ValueError('Synthetic token bindings must be a list')
    requirements=package.get('runtime_requirements',[])
    names=[]
    for item in requested:
        if not isinstance(item,dict) or set(item)!={'name','requirement_id'}:
            raise ValueError('Synthetic token binding accepts names and source requirement IDs only')
        name=item['name']
        if not isinstance(name,str) or re.fullmatch(r'[A-Z][A-Z0-9_]{0,95}_TOKEN',name) is None:
            raise ValueError('Invalid synthetic token environment name')
        bound=[r for r in requirements if r.get('id')==item['requirement_id']]
        if len(bound)!=1 or not re.search(r'(?<![A-Za-z0-9_])'+re.escape(name)+r'(?![A-Za-z0-9_])',bound[0].get('required_interface','')):
            raise ValueError('Synthetic token is not bound to an explicit runtime interface')
        if name in names:raise ValueError('Duplicate synthetic token name')
        names.append(name)
    return names


def readiness_timeout(service):
    value=service.get('readiness_timeout_seconds',15)
    if type(value) is not int or not 1<=value<=300:
        raise ValueError('Service readiness timeout must be an integer from1to300 seconds')
    return value


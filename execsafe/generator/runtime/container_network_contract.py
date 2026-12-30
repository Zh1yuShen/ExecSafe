"""Controller-owned network deployment, kept outside model-generated material.

A plan admits names structurally only when the caller also applies the returned
Compose settings. It is not a claim of successful runtime deployment.
"""
import ipaddress
import re
from contextvars import ContextVar
from functools import wraps

_network_plan = ContextVar('controller_network_plan', default=None)


def current_network_plan():
    """Controller metadata for this request, never read from model material."""
    return _network_plan.get()


def scoped_network_request(function):
    """Carry deployment metadata through legacy validators without changing messages."""
    @wraps(function)
    def scoped(value, request, *args, **kwargs):
        plan = request.get('controller_network_plan')
        if plan is not None:
            compose_network_settings(plan)
        token = _network_plan.set(plan)
        try:
            return function(value, request, *args, **kwargs)
        finally:
            _network_plan.reset(token)
    return scoped


def compose_network_settings(plan):
    if not isinstance(plan, dict) or set(plan) != {'version', 'network_mode', 'extra_hosts'}:
        raise ValueError('Invalid controller network plan fields')
    if plan['version'] != 'isolated_named_hosts_v1' or plan['network_mode'] != 'none':
        raise ValueError('Named hosts require the isolated network deployment')
    hosts = plan['extra_hosts']
    if not isinstance(hosts, dict) or not hosts:
        raise ValueError('Named hosts require explicit address mappings')
    for name, address in hosts.items():
        if (not isinstance(name, str) or len(name) > 253 or name != name.lower()
                or '.' not in name or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
                                         for part in name.split('.'))):
            raise ValueError('Invalid canonical hostname')
        if not isinstance(address, str) or '%' in address:
            raise ValueError('Invalid loopback mapping')
        if not ipaddress.ip_address(address).is_loopback:
            raise ValueError('Named host must map to numeric loopback')
        try:
            ipaddress.ip_address(name)
        except ValueError:
            pass
        else:
            raise ValueError('Numeric addresses are not hostname aliases')
    return {'network_mode': 'none', 'extra_hosts': dict(hosts)}


def mapped_loopback_host(host, plan):
    if plan is None:
        return False
    return host in compose_network_settings(plan)['extra_hosts']

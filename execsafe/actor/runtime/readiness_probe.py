"""Controller-owned readiness checks, independent of task-specific semantics."""
import http.client
import ipaddress
import socket
import urllib.error
import urllib.request
from urllib.parse import urlparse


def check(item, checked, stdout_path=None, stderr_path=None):
    if 'stdout_contains' in item:
        return item['stdout_contains'].encode() in stdout_path.read_bytes()
    if 'stderr_contains' in item:
        return item['stderr_contains'].encode() in stderr_path.read_bytes()
    if 'path_exists' in item:
        path = checked(item['path_exists'])
        if not path.exists():
            return False
        if 'file_contains' in item:
            try:
                return item['file_contains'].encode() in path.read_bytes()
            except OSError:
                return False
        return True
    host = urlparse(item['url']).hostname
    try:
        local = host == 'localhost' or ipaddress.ip_address(host).is_loopback
    except ValueError:
        try:
            addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return False
        local = bool(addresses) and all(ipaddress.ip_address(row[4][0]).is_loopback for row in addresses)
    if not local:
        raise ValueError('Readiness is loopback-only')
    try:
        if 300 <= item['status'] < 400:
            class InitialResponse(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None
            response = urllib.request.build_opener(InitialResponse()).open(item['url'], timeout=1)
        else:
            response = urllib.request.urlopen(item['url'], timeout=1)
    except urllib.error.HTTPError as error:
        # HTTPError still contains an actual HTTP status and response body.
        response = error
    except (OSError, ValueError):
        return False
    try:
        with response:
            if response.status != item['status']:
                return False
            if item.get('body_file'):
                return response.read() == checked(item['body_file']).read_bytes()
            return True
    except (OSError, ValueError, http.client.HTTPException):
        return False

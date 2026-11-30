"""Real dual-stack browser clients, a single Nginx gateway, and the standalone DA TLS port."""
import http.client
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from uuid import uuid4

MATERIAL = Path('da-upstream')
SERVER_CA = MATERIAL / 'server-ca.pem'
GATEWAY_KEY = MATERIAL / 'gateway.key'
GATEWAY_CERT = MATERIAL / 'gateway.pem'
SNIPPET = Path(__file__).resolve().parents[2] / 'deployment/da-browser-upstream.conf'


def openssl(*args):
    subprocess.run(['openssl', *args], check=True, capture_output=True, timeout=15)


def prepare(front, backend):
    MATERIAL.mkdir(mode=0o700, exist_ok=True)
    shutil.copyfile('task-trust-ca/ca.pem', SERVER_CA)
    ca, ca_key = MATERIAL / 'client-ca.pem', MATERIAL / 'ca.key'
    openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
            '-days', '2', '-subj', '/CN=DA gateway test CA', '-addext', 'basicConstraints=critical,CA:TRUE',
            '-keyout', ca_key, '-out', ca)
    openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
            '-subj', '/CN=DA gateway', '-keyout', GATEWAY_KEY, '-out', 'gateway.csr')
    Path('client.ext').write_text('basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n')
    for root, key, leaf in [(ca, ca_key, GATEWAY_CERT),
                            (SERVER_CA, 'task-trust-ca/ca.key', 'other-client.pem')]:
        openssl('x509', '-req', '-in', 'gateway.csr', '-CA', root, '-CAkey', key,
                '-set_serial', '3', '-days', '1', '-extfile', 'client.ext', '-out', leaf)
    Path('nginx.conf').write_text(f'''pid nginx.pid;
error_log stderr crit;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path client-body;
    proxy_temp_path proxy-temp;
    fastcgi_temp_path fastcgi-temp;
    uwsgi_temp_path uwsgi-temp;
    scgi_temp_path scgi-temp;
    upstream da {{ server 127.0.0.1:{backend}; keepalive 1; }}
    server {{
        listen 127.0.0.1:{front} ssl;
        listen [::1]:{front} ssl;
        ssl_certificate server.pem;
        ssl_certificate_key server.key;
        location = /wrong-upstream-name {{
            proxy_pass https://127.0.0.1:{backend};
            proxy_ssl_name unexpected.example.test;
            include "{SNIPPET}";
        }}
        location / {{
            proxy_pass https://da;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host localhost:{front};
            proxy_ssl_name localhost;
            include "{SNIPPET}";
        }}
    }}
}}
''')


def connection(port, address, context):
    conn = http.client.HTTPSConnection('localhost', port, context=context, timeout=8)
    tcp = socket.create_connection((address, port), timeout=8)
    try:
        conn.sock = context.wrap_socket(tcp, server_hostname='localhost')
    except BaseException:
        tcp.close()
        raise
    return conn


class Journey:
    def __init__(self, front, tenant):
        self.authority = f'localhost:{front}'
        self.base = f'/api/v1/identity/tenants/{tenant}'

    def post(self, conn, path, payload, status, fields=()):
        return self.request(conn, 'POST', path, payload, status, fields)

    def request(self, conn, method, path, payload, status, fields=()):
        body = json.dumps(payload).encode() if payload is not None else b''
        conn.putrequest(method, path, skip_host=True)
        for name, value in [('Host', self.authority), ('Origin', 'https://' + self.authority),
                            ('Content-Type', 'application/json'), ('Content-Length', str(len(body))),
                            ('X-Identity-Request', '1'), *fields]:
            conn.putheader(name, value)
        conn.endheaders(body)
        response = conn.getresponse()
        data = response.read()
        allowed = status if isinstance(status, tuple) else (status,)
        if response.status not in allowed:
            raise AssertionError(f'{path}: expected {status}, received {response.status}')
        if status == 403:
            assert json.loads(data)['code'] == 'permission_denied'
        if status == 429:
            assert int(response.getheader('Retry-After')) > 0
            assert json.loads(data)['code'] == 'rate_limited'
        return response, data


def session(reply):
    response, data = reply
    cookie = response.getheader('Set-Cookie').split(';', 1)[0]
    assert cookie.startswith('__Host-identity-session=')
    return [('Cookie', cookie), ('X-CSRF-Token', json.loads(data)['csrfToken'])]


def programmatic_policy(journey, front, backend, tls, tenant, management, account):
    policy = f'/api/v1/tenants/{management}/api-access/network-policy'
    login = journey.base + '/bearer/login'
    logout = journey.base + '/bearer/logout'
    trust = f'/api/v1/tenants/{tenant}/da/pki/da_device/trust'
    allowed = ['127.0.0.1/32', '::1/128']
    with closing(connection(backend, '127.0.0.1', tls)) as direct, closing(connection(front, '::1', tls)) as gateway:
        journey.post(direct, login, account, 403)
        admin = session(journey.post(gateway, f'/api/v1/identity/tenants/{management}/login', account, 200))
        _, data = journey.request(gateway, 'GET', policy, None, 200, admin)
        assert json.loads(data) == {'revision': 0, 'networks': []}
        def change(revision, networks):
            payload = dict(operationId=str(uuid4()), expectedRevision=revision, networks=networks)
            _, data = journey.request(gateway, 'PUT', policy, payload, 200, admin)
            assert json.loads(data) == {'revision': revision + 1, 'networks': networks}
        change(0, allowed)
        journey.post(direct, login, account, 403, [('X-Forwarded-For', '::1')])
        token = json.loads(journey.post(direct, login, account, 200)[1])['accessToken']
        auth = [('Authorization', 'Bearer ' + token)]
        journey.request(direct, 'GET', trust, None, 200, auth)
        journey.request(direct, 'GET', policy, None, 403, auth)
        change(1, [])
        journey.post(direct, login, account, 403)
        journey.post(direct, logout, None, 403, auth)
        journey.request(direct, 'GET', trust, None, 403, auth)
        change(2, allowed)
        journey.request(direct, 'GET', trust, None, 200, auth)
        journey.post(direct, logout, None, 204, auth)
        journey.request(direct, 'GET', trust, None, 401, auth)


def verify(front, backend, tenant, login, second, management):
    tls = ssl.create_default_context(cafile=SERVER_CA)
    gw = ssl.create_default_context(cafile=SERVER_CA)
    gw.load_cert_chain(GATEWAY_CERT, GATEWAY_KEY)
    authority = Journey(front, tenant)
    base = authority.base
    account_a = dict(login=login, password='host-account-test-only-88!')
    account_b = dict(login=second, password='foundation-only-valid-password')
    post = authority.post
    # Wait for the actual DA listener. Connection refusal is the only transient condition here.
    deadline = time.monotonic() + 55
    while True:
        try:
            with closing(connection(backend, '127.0.0.1', tls)) as direct:
                post(direct, base + '/login', account_a, 403)
                for action in ('begin', 'complete'):
                    post(direct, f'/api/v1/apple/platform-sso/{tenant}/browser/{action}', {}, 403)
                post(direct, f'/api/v1/tenants/{tenant}/device-access/broker/browser', {}, 403)
            break
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)

    with closing(connection(front, '127.0.0.1', tls)) as client:
        client.request('GET', '/wrong-upstream-name')
        assert client.getresponse().status == 502

    supplied = [('X-Forwarded-For', '::1')]
    with closing(connection(backend, '127.0.0.1', tls)) as direct:
        post(direct, f'/api/v1/apple/platform-sso/{tenant}/token', {}, 403, supplied)
    programmatic_policy(authority, front, backend, tls, tenant, management, account_a)

    wrong = ssl.create_default_context(cafile=SERVER_CA)
    wrong.load_cert_chain('other-client.pem', GATEWAY_KEY)
    try:
        with closing(connection(backend, '127.0.0.1', wrong)) as conn:
            post(conn, base + '/login', account_a, 200, supplied)
    except ssl.SSLError as error:
        if 'UNKNOWN_CA' not in error.reason:
            raise
    else:
        raise AssertionError('unexpected TLS acceptance for foreign CA')

    with closing(connection(front, '127.0.0.1', tls)) as a:
        for field in [('Authorization', 'Bearer placeholder'), ('X-API-Key', 'placeholder')]:
            post(a, base + '/login', account_a, 403, [field])
        post(a, base + '/bearer/login', account_a, 403)
        a_session = session(post(a, base + '/login', account_a, 200, supplied))
        authority.request(a, 'GET', f'/api/v1/tenants/{tenant}/api-access/network-policy', None, 403, a_session)
        post(a, base + '/login', account_a, 200)
    with closing(connection(front, '127.0.0.1', tls)) as a:
        post(a, base + '/login', account_a, 429)
        post(a, base + '/session/reauthenticate', {'password': account_a['password']}, 429, a_session)
    with closing(connection(front, '::1', tls)) as b:
        b_session = session(post(b, base + '/login', account_b, 200))
        session(post(b, base + '/session/reauthenticate', {'password': account_b['password']}, 200, b_session))

    # On one authenticated, persistent upstream socket, attribution is still request-local.
    with closing(connection(backend, '127.0.0.1', gw)) as upstream:
        for fields in [[], supplied * 2, [('X-Forwarded-For', '::1, 127.0.0.1')],
                       [('X-Forwarded-For', 'invalid')], supplied + [('Forwarded', 'for=::1')]]:
            post(upstream, base + '/login', account_a, 400, fields)
    with closing(connection(backend, '127.0.0.1', gw)) as upstream:
        upstream.auto_open = False  # Both requests must use the TLS socket opened above.
        post(upstream, base + '/login', account_a, 429, [('X-Forwarded-For', '::ffff:127.0.0.1')])
        session(post(upstream, base + '/login', account_a, 200, [('X-Forwarded-For', '192.0.2.1')]))


def broker_retry(front, backend, tenant, binding, app):
    tls = ssl.create_default_context(cafile=SERVER_CA)
    journey = Journey(front, tenant)
    broker = f'/api/v1/tenants/{tenant}/device-access/broker'
    platform = f'/api/v1/apple/platform-sso/{tenant}/browser/begin'
    begin = {'operationId': str(uuid4()), 'bindingId': binding, 'relyingParty': app}
    deadline = time.monotonic() + 55
    while True:
        try:
            with closing(connection(backend, '127.0.0.1', tls)) as direct:
                journey.post(direct, platform, {'bindingId': binding}, 403)
            break
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)

    def start_cookie(conn):
        response, _ = journey.post(conn, broker + '/browser', {}, 200)
        return [('Cookie', response.getheader('Set-Cookie').split(';', 1)[0])]

    with closing(connection(front, '127.0.0.1', tls)) as a:
        cookie = start_cookie(a)
        journey.post(a, platform, {'bindingId': binding}, 200)
        limited, _ = journey.post(a, broker, begin, 429, cookie)
        delay = int(limited.getheader('Retry-After'))
        journey.post(a, broker, begin, 429, cookie)
        a.request('GET', broker + '/' + begin['operationId'], headers=dict(cookie))
        status = a.getresponse()
        assert status.status == 200 and json.loads(status.read())['phase'] == 'retryable'
    with closing(connection(front, '::1', tls)) as b:
        other = start_cookie(b)
        journey.post(b, broker, begin, 401, other)
        journey.post(b, broker, dict(begin, operationId=str(uuid4())), 200, other)
        journey.post(b, platform, {'bindingId': binding}, 429)

    time.sleep(delay + 0.2)
    def retry():
        with closing(connection(front, '127.0.0.1', tls)) as a:
            response, body = journey.post(a, broker, begin, (200, 409), cookie)
            return json.loads(body)['challengeId'] if response.status == 200 else None
    with ThreadPoolExecutor(max_workers=2) as workers:
        attempts = [workers.submit(retry) for _ in range(2)]
        challenges = {attempt.result() for attempt in attempts} - {None}
    assert len(challenges) == 1 and retry() in challenges


if __name__ == '__main__':
    phase, front, backend, *args = sys.argv[1:]
    if phase == 'prepare':
        prepare(int(front), int(backend))
    elif phase == 'broker':
        broker_retry(int(front), int(backend), *args)
    elif phase == 'verify':
        verify(int(front), int(backend), *args)
    else:
        raise ValueError('unknown test phase')

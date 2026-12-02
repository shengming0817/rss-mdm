"""One isolated, versioned HTTPS object store for the installed material workflow."""
from contextlib import contextmanager
import json
import os
import sys
import uuid
from pathlib import Path

from candidate_content import grant_identity
import secrets
import shutil

from dev_environment import private, run


@contextmanager
def provider(installation):
    area = installation.root / 'material-storage'
    installation.issue_leaf(area, ['localhost'])
    shutil.copyfile(area / 'server.crt', area / 'rustfs_cert.pem')
    shutil.copyfile(area / 'server.key', area / 'rustfs_key.pem')
    access = secrets.token_hex(12)
    secret = secrets.token_hex(24)
    private(area / 'access', access)
    private(area / 'secret', secret)
    ca = installation.root / 'ca.crt'
    container = run([
        'docker', 'run', '-d', '--rm', '--user', f'{os.getuid()}:{os.getgid()}', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges', '--tmpfs', f'/data:mode=0700,uid={os.getuid()},gid={os.getgid()}',
        '-p', '127.0.0.1::9000', '-v', f'{area}:/tls:ro',
        '-e', 'RUSTFS_TLS_PATH=/tls', '-e', 'RUSTFS_CONSOLE_ENABLE=false',
        '-e', 'RUSTFS_ACCESS_KEY_FILE=/tls/access', '-e', 'RUSTFS_SECRET_KEY_FILE=/tls/secret',
        installation.providers['rustfs'], '/data',
    ], capture_output=True).stdout.strip()
    try:
        address = run(['docker', 'port', container, '9000/tcp'], capture_output=True).stdout.strip()
        endpoint = 'https://' + address
        curl = ['curl', '--silent', '--show-error', '--fail', '--noproxy', '*', '--cacert', ca,
                '--connect-timeout', '2', '--max-time', '8']
        run([*curl, '--retry', '20', '--retry-delay', '1', '--retry-all-errors', endpoint + '/health/ready'],
            capture_output=True, timeout=90)
        bucket = endpoint + '/managed-content'
        signed = [*curl, '--aws-sigv4', 'aws:amz:us-east-1:s3', '--config', '-', '-X', 'PUT']
        auth = dict(input=f'user = "{access}:{secret}"\n', capture_output=True)
        run([*signed, bucket], **auth)
        versioning = '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>'
        run([*signed, '--header', 'Content-Type: application/xml', '--data-binary', versioning, bucket+'?versioning'], **auth)
        profile = dict(id='primary',target=dict(endpoint=endpoint,region='us-east-1',bucket='managed-content',prefix='first'),
                       ca_file=str(ca))
        verifier = identity(profile, '*/.rss-qualification')
        profile['boundary_verifier'] = dict(access_key_file=str(private(area/'verifier-access',verifier['accessKey'])),
                                            secret_key_file=str(private(area/'verifier-secret',verifier['secretKey'])))
        yield profile
    finally:
        run(['docker', 'rm', '-fv', container], capture_output=True)

def identity(profile, prefix):
    ca = Path(profile['ca_file'])
    area = ca.parent/'material-storage'
    user = (area/'access').read_text()
    password = (area/'secret').read_text()
    def admin(method, path, body=b'', mime='application/json'):
        run(['curl','--silent','--show-error','--fail','--cacert',ca,'--noproxy','*','--max-time','15',
             '--aws-sigv4','aws:amz:us-east-1:s3','--config','-','--request',method,'--header','Content-Type: '+mime,
             '--data-binary','@'+str(private(area/'admin-request',body.decode())),profile['target']['endpoint']+path],
            input=f'user = "{user}:{password}"\n',capture_output=True)
    return grant_identity(admin,prefix,profile['target']['bucket'])


if __name__ == '__main__':
    profile = json.loads(Path(sys.argv[1]).read_text())
    print(json.dumps(identity(profile,str(uuid.UUID(sys.argv[2]))+'/'+sys.argv[3])))

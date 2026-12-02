"""One isolated, versioned HTTPS object store for the installed material workflow."""
from contextlib import contextmanager
import os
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
    access_file = private(area / 'access', access)
    secret_file = private(area / 'secret', secret)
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
        yield dict(id='primary', endpoint=endpoint, region='us-east-1', bucket='managed-content',
                   namespace='first', ca_file=str(ca), rustfs_administrator=dict(
                       access_key_file=str(access_file), secret_key_file=str(secret_file)))
    finally:
        run(['docker', 'rm', '-fv', container], capture_output=True)

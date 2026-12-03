"""Issue the Apple enrollment client certificate used by the browser fixture."""
import uuid

from t2_environment import run


def leaf(directory, purpose, device, request, attempt):
    if purpose != 'apple':
        raise ValueError('expected an Apple enrollment certificate')
    root = directory / 'task-trust-ca'
    destination = directory / ('native-' + device)
    destination.mkdir(mode=0o700)
    subject = request.replace('-', '') + attempt.replace('-', '')
    ext = destination / 'client.conf'
    ext.write_text('basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\n'
                   'extendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
    key = destination / 'client.key'
    csr = destination / 'client.csr'
    run('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + subject, '-keyout', key, '-out', csr)
    key.chmod(0o600)
    run('x509', '-req', '-in', csr, '-CA', root/'ca.pem', '-CAkey', root/'ca.key',
        '-set_serial', str(uuid.uuid4().int), '-days', '1', '-sha256', '-extfile', ext, '-out', destination/'client.pem')

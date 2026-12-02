#!/usr/bin/env python3
"""Stage supplied secrets, then run the single idempotent product initializer.

No Docker API, certificate issuance or process supervision. Compose owns infrastructure.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from render_gateway import origin


def external_calls():
    def capacity(owner, resource):
        total = int(os.environ[f'MDM_{owner}_CONCURRENCY'])
        requested = os.environ.get(f'MDM_{owner}_{resource.upper()}')
        settings = {'total': total}
        if requested:
            settings[resource] = int(requested)
        return settings
    return dict(apns=capacity('APNS', 'per_credential'), wns=capacity('WNS', 'per_credential'),
                ade=int(os.environ['MDM_ADE_CONCURRENCY']), publication=capacity('PUBLICATION', 'per_source'))


def run():
    """Stage one installation's declared host inputs and invoke the product initializer."""
    root = Path('/var/lib/rss-mdm')
    inputs = root / 'inputs'
    inputs.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in ('database-password','platform-password','administrator-password','postgres-ca.crt','postgres.crt','postgres.key','gateway-ca.crt','gateway.crt','gateway.key'):
        source = Path('/inputs') / name
        if source.is_symlink() or not source.is_file():
            raise ValueError('regular deployment secret required')
        target = inputs / source.name
        if target.exists() and name.endswith("password") and target.read_bytes() != source.read_bytes():
            raise ValueError('retain original initialization inputs')
        if not target.exists():
            shutil.copyfile(source, target)
        target.chmod(0o600)
        os.chown(target, 10001, 10001)
    saved_input = root/'installation-input.json'
    ca_only = os.environ.get('MDM_INITIALIZE_CA_ONLY') == '1'
    storage = os.environ.get('MDM_CONTENT_STORAGE', 'none')
    if ca_only and saved_input.is_file():
        storage = 'volume' if json.loads(saved_input.read_text())['deployment']['content_volume'] else 'none'
    if storage not in ('none', 'volume'):
        raise ValueError('MDM_CONTENT_STORAGE must be none or volume')
    content = Path('/var/lib/rss-mdm-content') if storage == 'volume' else None
    if content is not None and not ca_only:
        if content.is_symlink():
            raise ValueError('content volume must be a real directory')
        content.mkdir(parents=True, exist_ok=True, mode=0o700)
    for directory in [root, inputs] + ([content] if content and not ca_only else []):
        directory.chmod(0o700)
        os.chown(directory, 10001, 10001)
    config = dict(directory=str(root/'installation'),
        deployment=dict(directory=str(root/'runtime/primary'), gateway_directory=str(root/'runtime/gateway'), probe_address=f"gateway:{origin(os.environ['MDM_PRODUCT_ORIGIN'])[1]}",
            certificate_file=str(inputs/'gateway.crt'), private_key_file=str(inputs/'gateway.key'),
            trust_file=str(inputs/'gateway-ca.crt'), content_volume=str(content) if content else None),
        database=dict(name='mdm',administrator=dict(host='postgres',port=5432,name='postgres',user='postgres',
            password_file=str(inputs/'database-password'),ca_file=str(inputs/'postgres-ca.crt')),
            **{slot: dict(user=os.environ['MDM_' + slot.upper() + '_LOGIN'])
               for slot in ('identity', 'access', 'inventory', 'scope', 'resource', 'command', 'scope_group', 'asset_input', 'publication', 'content')}),
        audit_mode='plain',
        request_slots=int(os.environ['MDM_HTTP_REQUEST_SLOTS']),
        buffered_body_bytes=int(os.environ['MDM_HTTP_BUFFERED_BODY_BYTES']),
        external_calls=external_calls(),
        planning_concurrency=int(os.environ['MDM_PLANNING_CONCURRENCY']),
        device_concurrency=int(os.environ['MDM_DEVICE_CONCURRENCY']),
        organization_name=os.environ.get('MDM_ORGANIZATION','My organization'),
        platform_login='platform',administrator_login='administrator',
        platform_password_file=str(inputs/'platform-password'),administrator_password_file=str(inputs/'administrator-password'),
        origin=os.environ['MDM_PRODUCT_ORIGIN'],listen=os.environ['MDM_BACKEND_ADDRESS']+':8081',trusted_gateway=os.environ['MDM_GATEWAY_ADDRESS'])
    ca_settings = None
    ca_source = os.environ.get('MDM_STEP_CA_CONFIG') if os.environ.get('MDM_INITIALIZE_CA_ONLY') == '1' else None
    if ca_source:
        source = Path(ca_source)
        if source.is_symlink() or not source.is_file():
            raise ValueError('step-ca configuration file required')
        ca = json.loads(source.read_text())
        for field in ('root_certificate_file', 'root_crl_file', 'administrator_certificate_file', 'administrator_key_file'):
            source_file = Path(ca[field])
            if not source_file.is_absolute():
                source_file = source.parent / source_file
            if source_file.is_symlink() or not source_file.is_file():
                raise ValueError('regular CA material required')
            target = inputs / ('step-ca-' + field)
            if field == "root_certificate_file" and target.exists() and target.read_bytes() != source_file.read_bytes():
                raise ValueError('retain original CA inputs; use explicit CA rotation for replacement')
            staged = target.with_suffix('.new')
            shutil.copyfile(source_file, staged)
            staged.chmod(0o600)
            os.chown(staged, 10001, 10001)
            staged.replace(target)
            ca[field] = str(target)
        ca_settings = ca
    path = root/'installation-input.json'
    if path.exists() and json.loads(path.read_text()) != config:
        raise ValueError('initialization input changed')
    os.setgroups([])
    os.setgid(10001)
    os.setuid(10001)
    binary = '/usr/local/bin/rss-mdm-installer'
    # The Rust journal seals accepted inputs. Publish the replay file atomically after admission.
    with tempfile.NamedTemporaryFile(mode='w', dir=root, delete=False) as pending:
        json.dump(config, pending)
    staged = Path(pending.name)
    try:
        receipt = subprocess.check_output([binary, 'install', '--config', str(staged)])
        staged.replace(path)
    finally:
        staged.unlink(missing_ok=True)
    if ca_settings is not None:
        tenant = json.loads(receipt)['tenantId']
        with tempfile.NamedTemporaryFile(mode='w', dir=root) as request:
            json.dump(dict(installation=config, settings=ca_settings, tenant=tenant), request)
            request.flush()
            receipt = subprocess.check_output([binary, 'initialize-ca', '--config', request.name])
    from render_gateway import render
    render(Path(config['deployment']['gateway_directory']), os.environ['MDM_GATEWAY_BIND_IP'])
    print(receipt.decode().strip())


if __name__ == '__main__':
    run()

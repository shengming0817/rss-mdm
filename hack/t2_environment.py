"""Resources used by the foundation proofs, borrowing the existing Compose owner.

No business seed, test invocation or cross-domain preparation belongs here.
"""
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
import re
import time
import shutil
import subprocess
from pathlib import Path
import uuid
import xml.etree.ElementTree as ET

from build_run import lock_file
from dev_environment import Environment, private
from verification_result import require


def profiles(modules):
    from t2_registry import MODULES
    return sorted({profile for module in modules for profile in MODULES[module]['profiles']})


def residual_cpu(container, since, junit):
    """PostgreSQL ShowUsage reports getrusage deltas for each completed executor."""
    needles = {'operations': 'WITH batch AS(SELECT value AS document FROM jsonb_array_elements(',
               'self_service': 'SELECT row FROM jsonb_array_elements('}
    routes = {'scoped_pages_and_statistics_charge_only_eligible_history': 'operations',
              'authenticated_self_service_filters_typed_fields_and_business_search': 'self_service'}
    expected = {}
    for case in ET.parse(junit).iter('testcase'):
        if route := routes.get(case.attrib['name'].split('::')[-1]):
            trials = [json.loads(line.removeprefix('directory_read '))
                      for line in case.findtext('system-err', '').splitlines() if line.startswith('directory_read ')]
            require(trials, 'no Rust measurement receipts for ' + route)
            for trial in trials:
                key = trial['sample']
                require(key not in expected, 'duplicate Rust trial ' + key)
                expected[key] = (route, trial['residual_calls'])
    # The fixture emits server-side markers immediately around each authenticated
    # request. Unmeasured requests and concurrent directories use disjoint windows.
    active, samples, usage = {}, {}, {}
    pid = None
    with subprocess.Popen(['docker', 'logs', '--since', since, container],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as process:
        for line in process.stdout:
            if match := re.search(r'\[(\d+)\] (?:LOG|DETAIL|STATEMENT):', line):
                pid = match[1]
            if marker := re.search(r'LOG:\s+rss_mdm_trial (\w+) ([\w-]+) (begin|end)\s*$', line):
                route, trial, edge = marker.groups()
                if edge == 'begin':
                    require(route not in active and trial not in samples, 'overlapping residual samples')
                    active[route] = trial
                    samples[trial] = dict(route=route, executors=[])
                else:
                    require(active.pop(route, None) == trial, 'incomplete residual sample')
            elif 'LOG:  EXECUTOR STATISTICS' in line:
                usage.pop(pid, None)
            elif match := re.search(r'!\s+([0-9.]+) s user, ([0-9.]+) s system, ([0-9.]+) s elapsed', line):
                usage[pid] = [round(float(v) * 1_000_000) for v in match.groups()]
            elif 'STATEMENT:' in line:
                cpu = usage.pop(pid, None)
                statement = line.split('STATEMENT:', 1)[1].lstrip()
                for stage, trial in active.items():
                    if statement.startswith(needles[stage]):
                        require(cpu is not None and pid is not None, 'executor CPU missing for trial ' + trial)
                        samples[trial]['executors'].append([int(pid), *cpu])
        require(process.wait() == 0, 'PostgreSQL executor evidence unavailable')
    require(not active, 'unfinished CPU windows: ' + str(active))
    require(samples.keys() == expected.keys(), 'unmatched CPU trial UUIDs: ' + str(samples.keys() ^ expected.keys()))
    for trial, (route, calls) in expected.items():
        sample = samples[trial]
        actual = len(sample['executors'])
        require(sample['route'] == route and actual == calls,
                f'{route} trial {trial}: expected {calls} executors, observed {actual}')
    return dict(kind='postgres-executor', fields=['backendPid','userUs','systemUs','elapsedUs'], samples=samples)


@contextmanager
def prepared(root, modules, binary, command, resources, junit):
    nginx_modules = sorted({'telemetry.query', 'device_access.foundation'}.intersection(modules))
    if nginx_modules:
        binary_path = shutil.which('nginx')
        require(binary_path is not None, f'{", ".join(nginx_modules)} requires nginx on the host PATH')
        version = subprocess.run([binary_path, '-v'], capture_output=True, text=True, check=True)
        resources.append(dict(kind='nginx', identity=version.stderr.strip(), action='host-loopback'))
    group = 'foundation-capacity-t2' if 'inventory_mixed' in profiles(modules) else 'foundation-t2'
    browser_socket = os.environ.get('MDM_T2_PLATFORM_BROWSER_SOCKET') if list(modules) == ['registration.device_access'] else None
    if browser_socket:
        # Both PostgreSQL projects belong to this browser invocation and its cleanup.
        group = 'browser-' + Path(browser_socket).parent.name.lower().replace('_', '-')
    environment = Environment(root, group=group)
    if browser_socket:
        environment.prepare_inputs(certificates=False)
    if group == 'foundation-capacity-t2':
        # Two complete hosts plus the producer, observer and gated transactions.
        environment.extra = {'MDM_PG_MAX_CONNECTIONS': '512'}
    environment.root.mkdir(parents=True, exist_ok=True, mode=0o700)
    held = lock_file(environment.root / '.prepare.lock')
    require(held is not None, 'foundation environment is already in use')
    with os.fdopen(held, 'r'), ExitStack() as isolated:
        if browser_socket:
            isolated.callback(environment.reset)
        with environment.phase('foundation-pg'):
            before = environment.compose('ps', '--all', '-q', 'postgres')
            environment.up()
            resources.append(dict(kind='postgres', identity=environment.container(),
                                  action='reused' if before == environment.container() else 'created'))
            had_roles = environment.sql("SELECT count(*) FROM pg_roles WHERE rolname='mdm_owner'") == '1'
            environment.roles()
            resources.append(dict(kind='roles', identity=environment.project,
                                  action='reused' if had_roles else 'created'))
        if set(profiles(modules)) & {'agent_foundation','da_foundation'}:
            environment.sql('GRANT rss_tmsg_relay,mdm_audit_owner,mdm_ledger_owner TO da_owner WITH INHERIT TRUE, SET TRUE;')
        system = environment.sql('SELECT system_identifier FROM pg_control_system()')
        installation = dict(audit_mode='plain', instance_id='33333333-3333-4333-8333-333333333333',
                            target=[1] * 16, lineage=[2] * 16)
        description = command([str(binary), '--describe'], 'migration-manifest.log').stdout if binary else 'public-agent-owner-installation-fixture-v1'
        schema = hashlib.sha256(description.encode()).hexdigest()
        role_passwords = {
            'postgres': 'local-fixture', 'mdm_owner': 'owner-fixture',
            'mdm_access': 'access-fixture',
            'mdm_identity_runtime': 'identity-runtime-fixture',
            'mdm_identity_maintenance': 'identity-maintenance-fixture',
            'mdm_tenant_registry': 'tenant-registry-fixture',
            'mdm_identity_provisioning': 'identity-provisioning-fixture',
        }
        directory = environment.root / 'foundation'
        directory.mkdir(exist_ok=True, mode=0o700)
        for role, password in role_passwords.items():
            private(directory / (role + '-password'), password)
        private(directory / 'runtime-password', 'runtime-fixture')
        for name, value in [('native.key', 17), ('fingerprint.key', 19), ('da-audit-ledger.key', 29)]:
            path = directory / name
            if not path.exists():
                path.write_bytes(bytes([value]) * 32)
                path.chmod(0o600)

        if set(profiles(modules)) & {'installation', 'installation_shared', 'installation_partial', 'installation_command_split', 'shared', 'directory_query', 'agent_foundation', 'da_foundation', 'da_embedded', 'da_split', 'da_shared', 'shared_telemetry', 'webhook_relay'}:
            from task_trust_materials import prepare
            material = directory / 'task-trust-ca'
            existed = material.exists()
            prepare(directory)
            resources.append(dict(kind='task-trust-ca', identity=str(material), action='reused' if existed else 'created'))

        if 'foundation.lifecycle' in modules:
            from pki_fixtures import running as running_ca
            ca_directory = directory / ('ca-initialization-' + uuid.uuid4().hex)
            ca_directory.mkdir(mode=0o700)
            ca = isolated.enter_context(running_ca(ca_directory, os.environ, case=uuid.uuid4().hex))
            private(directory / 'initialize-ca.json', json.loads((ca_directory / 'initialize-ca.json').read_text()))
            resources.append(dict(kind='step-ca', identity=ca.owner.project, action='case-owned-initialization'))

        def database(name, role):
            return dict(host='localhost', port=environment.port(), name=name, user=role,
                        ca_file=str(environment.root / 'ca.crt'),
                        password_file=str(directory / (role + '-password')
                                          if role in role_passwords else directory / 'runtime-password'))

        created = []
        values = {}
        try:
            for profile in profiles(modules):
                if profile in ('scope_fact_installation', 'resource_fact_installation', 'installation', 'installation_shared', 'installation_partial', 'installation_command_split', 'shared_telemetry', 'da_embedded', 'da_split', 'da_shared'):
                    # The installer owns cluster roles as well as databases; an already
                    # migrated shared foundation cannot prove a fresh installation.
                    fresh = Environment(root, group=group+'-installed' if browser_socket else profile.replace('_','-')+'-t2')
                    if fresh.root.exists():
                        fresh.reset()
                    isolated.callback(fresh.reset)
                    if profile == 'shared_telemetry':
                        # This proof mounts several optional stores together. Keep the four S3
                        # maintenance connections outside the runtime capacity used by those stores.
                        fresh.extra = {'MDM_PG_MAX_CONNECTIONS': str(max(204, int(os.environ.get('MDM_PG_MAX_CONNECTIONS', '200'))))}
                    fresh.up()
                    if profile == 'installation':
                        from t2_material_storage import provider as material_storage
                        private(fresh.root/'material-profile.json', isolated.enter_context(material_storage(fresh)))
                    if profile == 'shared_telemetry':
                        from t2_telemetry import providers as telemetry_providers
                        private(directory/'telemetry-providers.json', isolated.enter_context(telemetry_providers(root, fresh)))
                    values[profile] = {'postgres': dict(host='localhost', port=fresh.port(), name='postgres', user='postgres',
                        ca_file=str(fresh.root/'ca.crt'), password_file=str(fresh.root/'pg/pg-password'))}
                    if profile in ('da_split', 'da_shared'):
                        name = 't2_' + uuid.uuid4().hex
                        fresh.sql('CREATE DATABASE ' + name + ' TEMPLATE template0')
                        admin = values[profile]['postgres']
                        admin['name'] = name
                        roles = ('da_owner', 'da_identity_maintenance', 'da_identity_provisioning',
                                 'da_observation_maintenance', 'da_access', 'da_identity_runtime', 'da_report_projection')
                        for role in roles:
                            login = role
                            if role in ('da_access', 'da_identity_runtime', 'da_report_projection'):
                                login = 'BusinessShared' if profile == 'da_shared' else 'Business_' + role
                            path = directory / (login + '-password')
                            private(path, login + '-fixture')
                            values[profile][role] = dict(admin, user=login, password_file=str(path))
                    resources.append(dict(kind='postgres', identity=fresh.container(), profile=profile, action='created'))
                    continue
                selected_installation = dict(installation, audit_mode='ledger') if profile == 'audit_ledger' else installation
                shared = profile == 'shared'
                name = 't2_foundation' if shared else 't2_' + uuid.uuid4().hex
                present = environment.sql("SELECT oid FROM pg_database WHERE datname='" + name + "'")
                marker = directory / (name + '.json')
                if present:
                    expected = dict(system=system, oid=present, schema=schema, installation=installation)
                    require(marker.is_file() and json.loads(marker.read_text()) == expected,
                            f"incompatible foundation database in {group}; reset with make dev ACTION=reset DEV_ARGS='--group {group}'")
                else:
                    environment.sql('CREATE DATABASE ' + name + ' OWNER mdm_owner TEMPLATE template0;')
                    created.append(name)
                    environment.sql('GRANT CREATE ON SCHEMA public TO mdm_owner,da_owner,mdm_group_owner; '
                                    'GRANT CREATE ON DATABASE ' + name + ' TO da_owner,mdm_audit_owner,mdm_ledger_owner,mdm_group_owner;', name)
                resources.append(dict(kind='database', identity=name, profile=profile,
                                      action='reused' if present else 'created'))
                values[profile] = {role: database(name, role) for role in (
                    'postgres', 'mdm_owner', 'da_owner', 'da_access', 'mdm_access', 'mdm_runtime', 'mdm_command_runtime',
                    'mdm_identity_runtime', 'mdm_identity_maintenance', 'mdm_tenant_registry',
                    'mdm_identity_provisioning', 'mdm_inventory_runtime', 'mdm_scope_runtime',
                    'mdm_policy_runtime', 'mdm_resource_runtime', 'mdm_software_runtime',
                    'mdm_content_login', 'mdm_telemetry_runtime', 'mdm_scheduler_runtime','mdm_wns_runtime',
                    'mdm_scope_group_consumer', 'mdm_asset_ingress_consumer', 'mdm_webhook_operator', 'mdm_publication_login')}
                if profile in ('agent_foundation','da_foundation'):
                    environment.sql('ALTER DATABASE ' + name + ' OWNER TO da_owner; GRANT CREATE ON DATABASE ' + name + ' TO mdm_owner; GRANT CREATE ON SCHEMA public TO da_owner;', name)
                    values[profile].update({role: database(name, role) for role in ('da_owner','da_access',
                        'da_command_runtime','da_policy_runtime','da_scope_runtime','da_inventory_runtime','da_report_projection','da_observation_maintenance',
                        'da_identity_runtime','da_identity_maintenance','da_identity_provisioning','da_runtime')})
                if profile not in ('recovery', 'agent_foundation', 'da_foundation'):
                    config = directory / (name + '-migrate.json')
                    private(config, dict(database=database(name, 'mdm_owner'),device_access_database=database(name,'da_owner'),installation=selected_installation))
                    command([str(binary), 'migrate', '--config', str(config)], name + '-migrate.log')
                    resources.append(dict(kind='schema', identity=name, action='validated' if present else 'installed'))
                    if shared:
                        private(marker, dict(system=system,
                            oid=environment.sql("SELECT oid FROM pg_database WHERE datname='" + name + "'"),
                            schema=schema, installation=installation))
                if profile == 'residual_reads':
                    environment.sql('ALTER DATABASE ' + name + ' SET log_executor_stats=on; '
                                    'ALTER DATABASE ' + name + ' SET log_parameter_max_length=0; '
                                    'ALTER DATABASE ' + name + ' SET log_min_error_statement=log')
            manifest = directory / 'inputs.json'
            private(manifest, dict(installation=installation, databases=values, directory=str(directory)))
            inputs = {'RSS_MDM_T2_ENV': str(manifest)}
            if binary is not None:
                inputs['RSS_MDM_T2_BIN'] = str(binary)
            since = str(int(time.time()))
            yield inputs
            if 'residual_reads' in values:
                resources.append(residual_cpu(environment.container(), since, junit))
        finally:
            cleanup_errors = []
            for name in created:
                # A successfully published shared environment remains reusable; private/fault
                # observations are disposable. Failed preparation is never silently retried.
                if name == 't2_foundation' and (directory / (name + '.json')).is_file():
                    continue
                try:
                    environment.sql('DROP DATABASE ' + name + ' WITH (FORCE);')
                    resources.append(dict(kind='database', identity=name, action='dropped'))
                except Exception as error:
                    resources.append(dict(kind='database', identity=name, action='cleanup-failed'))
                    cleanup_errors.append(str(error))
            require(not cleanup_errors, 'foundation database cleanup failed: ' + '; '.join(cleanup_errors))

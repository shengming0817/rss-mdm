"""Product-only support edges must not widen core/adapter boundaries."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'hack'))
import ci

SUPPORT = 'rss-mdm-backend-postgres-support'
ADAPTERS = {f'rss-mdm-{kind}-postgres' for kind in ('policy', 'resource', 'software-release')}

def graph():
    names = ADAPTERS | {SUPPORT, 'rss-mdm-policy', 'rss-mdm-app', 'sqlx'}
    def edge(n):
        return {'pkg': n, 'dep_kinds': [{'kind': None, 'target': None}]}
    nodes = [{'id': n, 'features': [], 'deps': [edge(SUPPORT)] if n in ADAPTERS else [edge('sqlx')] if n == SUPPORT else []} for n in names]
    return {'packages': [{'id': n, 'name': n} for n in names], 'resolve': {'nodes': nodes}}

class BackendSupportBoundary(unittest.TestCase):
    def test_exact_consumers_and_no_product_dependencies(self):
        ci.verify_backend_support(graph())
        for owner, target in [('rss-mdm-policy', SUPPORT), (SUPPORT, 'rss-mdm-policy')]:
            data = graph()
            next(n for n in data['resolve']['nodes'] if n['id'] == owner)['deps'].append({'pkg': target, 'dep_kinds': [{'kind': None, 'target': None}]})
            with self.subTest(owner=owner), self.assertRaises(RuntimeError):
                ci.verify_backend_support(data)
        data = graph()
        next(n for n in data['resolve']['nodes'] if n['id'] == SUPPORT)['features'] = ['compat']
        with self.assertRaises(RuntimeError): ci.verify_backend_support(data)

    def test_forbidden_transitive_product(self):
        data = graph()
        next(n for n in data['resolve']['nodes'] if n['id'] == 'sqlx')['deps'].append({'pkg': 'rss-mdm-policy', 'dep_kinds': [{'kind': None, 'target': None}]})
        with self.assertRaises(RuntimeError): ci.verify_backend_support(data)

class AuditIntegrationBoundary(unittest.TestCase):
    def graph(self):
        names = {'rss-mdm-command-projection','rss-mdm-vault-sync','rss-da-app','rss-mdm-device-access-http','rss-mdm-device-access-runtime','rss-mdm-device-access-postgres','rss-mdm-group-service','rss-mdm-compliance-service','rss-mdm-script-service','rss-mdm-task-trust','rss-mdm-policy-service','rss-mdm-scope-service','rss-mdm-resource-service','rss-mdm-telemetry-service','rss-mdm-webhook-service', 'rss-mdm-mail-service','rss-mdm-recovery-credentials','rss-mdm-pki-service','rss-mdm-certificate-archive-service','rss-mdm-device-service', 'rss-mdm-timeline-service','rss-mdm-authorization-service','rss-mdm-registration-service','rss-mdm-inventory-service','rss-mdm-content-service','rss-mdm-management-http','rss-mdm-agent-channel','rss-mdm-windows-channel','rss-mdm-apple-channel','rss-mdm-software-service', 'rss-mdm-audit-integration', 'rss-mdm-app', 'rss-mdm-policy', 'rss-identity-core', 'rss-audit-postgres'}
        nodes = [{'id': name, 'features': [], 'deps': []} for name in names]
        for owner, target in [(owner,'rss-mdm-audit-integration') for owner in ['rss-mdm-command-projection','rss-mdm-vault-sync','rss-da-app','rss-mdm-device-access-http','rss-mdm-device-access-runtime','rss-mdm-device-access-postgres','rss-mdm-group-service','rss-mdm-compliance-service','rss-mdm-script-service','rss-mdm-task-trust','rss-mdm-policy-service','rss-mdm-scope-service','rss-mdm-resource-service','rss-mdm-telemetry-service','rss-mdm-webhook-service', 'rss-mdm-mail-service','rss-mdm-recovery-credentials','rss-mdm-pki-service','rss-mdm-certificate-archive-service','rss-mdm-device-service', 'rss-mdm-timeline-service', 'rss-mdm-authorization-service', 'rss-mdm-registration-service', 'rss-mdm-inventory-service',   'rss-mdm-content-service', 'rss-mdm-management-http', 'rss-mdm-agent-channel', 'rss-mdm-windows-channel', 'rss-mdm-apple-channel']] + [('rss-mdm-software-service','rss-mdm-audit-integration'), ('rss-mdm-app','rss-mdm-audit-integration'), ('rss-mdm-audit-integration','rss-audit-postgres')]:
            next(n for n in nodes if n['id'] == owner)['deps'].append({'pkg':target})
        return {'packages':[{'id':name,'name':name} for name in names], 'resolve':{'nodes':nodes}}

    def test_consumers_and_reverse_dependencies_are_enforced(self):
        ci.verify_audit_integration(self.graph())
        for owner, target in [('rss-mdm-policy','rss-mdm-audit-integration'),
                              ('rss-mdm-audit-integration','rss-mdm-policy'),
                              ('rss-mdm-audit-integration','rss-mdm-app'),
                              ('rss-audit-postgres','rss-identity-core')]:
            data = self.graph()
            next(n for n in data['resolve']['nodes'] if n['id'] == owner)['deps'].append({'pkg':target})
            with self.subTest(owner=owner,target=target), self.assertRaises(RuntimeError):
                ci.verify_audit_integration(data)

    def test_audit_has_no_test_feature_surface(self):
        data = self.graph()
        node = next(n for n in data['resolve']['nodes'] if n['id'] == 'rss-mdm-audit-integration')
        node['features'] = ['default']
        ci.verify_audit_integration(data)
        node['features'].append('legacy-audit')
        with self.assertRaises(RuntimeError):
            ci.verify_audit_integration(data)

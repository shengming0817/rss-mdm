"""Fingerprint a reusable installed PostgreSQL database in its worktree environment."""
import hashlib

from dev_environment import Environment, private


def installed_database(environment: Environment, database, manifest, installation):
    system = environment.sql('SELECT system_identifier FROM pg_control_system()')
    oid = environment.sql("SELECT oid FROM pg_database WHERE datname=current_database()", database)
    return dict(system=system, oid=oid, schema=hashlib.sha256(manifest.strip().encode()).hexdigest(),
                installation=installation)

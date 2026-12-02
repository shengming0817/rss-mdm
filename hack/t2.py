#!/usr/bin/env python3
"""Run discovered owner proofs through nextest and existing resource/build owners."""
import argparse
from importlib import import_module
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tomllib
import xml.etree.ElementTree as ET

from build_run import lease_fds, require_lease
from t2_registry import MODULES, PACKAGE, discover
from verification_result import publish, require

ROOT = Path(__file__).resolve().parents[1]


def selection_status(modules, reason='not-requested'):
    return dict(status='skipped', reason=reason, modules=list(modules), executedCases=0,
                coverage='registered-owner-proofs-only; other owners not rebuilt')


def verify_report(path, expected):
    cases = ET.parse(path).getroot().findall('.//testcase')
    names = [case.attrib['name'] for case in cases]
    require(len(names) == len(set(names)) and set(names) == set(expected),
            'T2 executed set differs from discovery')
    require(not any(case.find(tag) is not None for case in cases
                    for tag in ('failure', 'error', 'skipped')), 'T2 failed or skipped')
    return len(names)


def run_group(modules, output=None):
    from ci import working_source_state
    from t2_environment import prepared
    require_lease(ROOT)
    output = Path(output or ROOT / 'artifacts/local-t2')
    require(not output.is_symlink(), 'T2 output directory cannot be a symlink')
    output.mkdir(parents=True, exist_ok=True)
    receipt = output / 'result.json'
    receipt.unlink(missing_ok=True)
    (output / 'junit.xml').unlink(missing_ok=True)
    state = working_source_state()
    evidence = selection_status(modules)
    evidence.update(sourceState=state, resources=[])
    evidence['sourceRevision'] = subprocess.check_output(['/usr/bin/git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    started = time.monotonic()

    def command(args, name, *, env=None, check=True):
        result = subprocess.run(args, cwd=ROOT, env=env, pass_fds=lease_fds(),
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (output / name).write_text(result.stdout)
        (output / (name + '.stderr')).write_text(result.stderr)
        if check:
            require(result.returncode == 0, 'T2 command failed; see ' + str(output / name))
        return result

    try:
        if not modules:
            evidence.update(reason='no-modules-selected')
            return evidence
        require(len(modules) == len(set(modules)) and set(modules) <= MODULES.keys(), 'invalid T2 selection')
        evidence.update(status='failed', reason='discovery')
        module = MODULES[modules[0]]
        package = module.get('package', PACKAGE)
        target = module.get('target', PACKAGE.replace('-', '_'))
        selector = ['--lib'] if target == package.replace('-', '_') else ['--test', target]
        listing = command(['cargo', 'nextest', 'list', '--locked', '-p', package, *selector,
                           '--message-format', 'json'], 'discovery.json')
        found = discover(json.loads(listing.stdout), modules)
        expected = [case for cases in found.values() for case in cases]
        evidence['discovered'] = found
        installer = module.get('installer', 'rss-mdm')
        binary = None
        if installer is not None:
            build = command(['cargo', 'build', '--locked', '-p', PACKAGE, '--bin', installer,
                             '--message-format=json'], 'build.json')
            artifacts = [json.loads(line) for line in build.stdout.splitlines() if line.startswith('{')]
            binary = next(value['executable'] for value in artifacts
                          if value.get('reason') == 'compiler-artifact' and value.get('executable')
                          and value['target']['name'] == installer)
        evidence['reason'] = 'preparation'
        with prepared(ROOT, modules, binary, command, evidence['resources'], output / 'junit.xml') as inputs:
            expression = ' | '.join('test(=' + name + ')' for name in expected)
            config = tomllib.loads((ROOT / '.config/nextest.toml').read_text())
            store = ROOT / config.get('store', {}).get('dir', 'target/nextest')
            report = store / 't2' / config['profile']['t2']['junit']['path']
            require(report.resolve().is_relative_to(ROOT.resolve()), 'JUnit must belong to this worktree')
            report.unlink(missing_ok=True)
            evidence['reason'] = 'business'
            execution = command(['cargo', 'nextest', 'run', '--locked', '-p', package, *selector,
                                 '--run-ignored', 'only', '--profile', 't2', '-E', expression],
                                'execution.log', env={**os.environ, **inputs}, check=False)
            require(report.is_file(), 'this T2 execution did not publish its JUnit report')
            (output / 'junit.xml').write_bytes(report.read_bytes())
            cases = ET.parse(output / 'junit.xml').getroot().findall('.//testcase')
            evidence['executedCases'] = sum(case.find('skipped') is None for case in cases)
            evidence['cases'] = [dict(name=case.attrib['name'],
                status='skipped' if case.find('skipped') is not None else
                       'failed' if any(case.find(tag) is not None for tag in ('failure', 'error')) else 'passed')
                for case in cases]
            require(execution.returncode == 0, 'T2 execution failed; see execution.log')
            evidence['executedCases'] = verify_report(output / 'junit.xml', expected)
            for owner, names in found.items():
                if verifier := MODULES[owner].get('output_verifier'):
                    for case in cases:
                        if case.attrib['name'] in names:
                            import_module(verifier).verify_output(case.findtext('system-err', ''))
            evidence['reason'] = 'cleanup'
        require(working_source_state() == state, 'source changed during T2')
        evidence.update(status='passed', reason='executed')
        return evidence
    except BaseException as error:
        evidence.update(status='failed', error=str(error))
        raise
    finally:
        evidence['elapsedSeconds'] = round(time.monotonic() - started, 3)
        publish(receipt, evidence)


def run_modules(modules, output=None):
    from ci import working_source_state
    require_lease(ROOT)
    output = Path(output or ROOT / 'artifacts/local-t2')
    require(not output.is_symlink(), 'T2 output directory cannot be a symlink')
    require(len(modules) == len(set(modules)) and set(modules) <= MODULES.keys(), 'invalid T2 selection')
    groups = {}
    for name in modules:
        value = MODULES[name]
        key = (value.get('package', PACKAGE), value.get('target', PACKAGE.replace('-', '_')), value.get('installer', 'rss-mdm'))
        groups.setdefault(key, []).append(name)
    if len(groups) <= 1:
        return run_group(modules, output)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'result.json').unlink(missing_ok=True)
    (output / 'junit.xml').unlink(missing_ok=True)
    state = working_source_state()
    started = time.monotonic()
    receipt = selection_status(modules)
    receipt.update(sourceState=state, sourceRevision=subprocess.check_output(
        ['/usr/bin/git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(), resources=[],
        discovered={}, cases=[], groups=[])
    results, failures = [], []
    for index, selected in enumerate(groups.values()):
        path = output / ('owner-' + str(index))
        try:
            results.append(run_group(selected, path))
        except Exception as error:
            failures.append(str(error))
            if (path / 'result.json').exists():
                results.append(json.loads((path / 'result.json').read_text()))
    if working_source_state() != state:
        failures.append('source changed during T2')
    for result in results:
        receipt['resources'].extend(result.get('resources', []))
        receipt['discovered'].update(result.get('discovered', {}))
        receipt['cases'].extend(result.get('cases', []))
    receipt.update(status='failed' if failures else 'passed',
                   reason='owner-failures' if failures else 'executed', groups=results,
                   executedCases=sum(r.get('executedCases', 0) for r in results), failures=failures,
                   elapsedSeconds=round(time.monotonic() - started, 3))
    publish(output / 'result.json', receipt)
    require(not failures, 'T2 owner failures: ' + '; '.join(failures))
    return receipt


def main(argv=None):
    require_lease(ROOT)
    output = ROOT / 'artifacts/local-t2'
    if browser_socket := os.environ.get('MDM_T2_PLATFORM_BROWSER_SOCKET'):
        output = ROOT / 'artifacts/platform-browser-t2' / Path(browser_socket).parent.name
        print('Platform SSO T2 report: '+str(output), flush=True)
    require(not output.is_symlink(), 'T2 output directory cannot be a symlink')
    (output / 'result.json').unlink(missing_ok=True)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--module', choices=('affected', 'all', *MODULES), default='affected')
    args = parser.parse_args(argv)
    try:
        if args.module == 'affected':
            from ci import select_impact
            head = subprocess.check_output(['/usr/bin/git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
            modules = select_impact(head)['t2']['modules']
        else:
            modules = sorted(MODULES) if args.module == 'all' else [args.module]
        result = run_modules(modules, output)
        print(json.dumps(result, indent=2))
        return 0
    except Exception as error:
        if not (output / 'result.json').exists():
            publish(output / 'result.json', dict(status='failed', reason='selection', error=str(error)))
        print(str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

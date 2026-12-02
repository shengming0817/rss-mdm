#!/usr/bin/env python3
"""Report the product T2 coverage gap for the current source."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from build_run import require_lease
from verification_result import publish, require

ROOT = Path(__file__).resolve().parents[1]


def coverage():
    return dict(status='skipped', reason='not-built', modules=[], executedCases=0)


def main(argv=None):
    require_lease(ROOT)
    output = ROOT / 'artifacts/local-t2'
    require(not output.is_symlink(), 'T2 output directory cannot be a symlink')
    receipt = output / 'result.json'
    receipt.unlink(missing_ok=True)
    (output / 'junit.xml').unlink(missing_ok=True)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--module', choices=('affected', 'all'), default='affected')
    args = parser.parse_args(argv)

    from ci import working_source_state
    evidence = dict(coverage(), requestedMode=args.module, discovered={}, cases=[], resources=[])
    try:
        evidence['sourceRevision'] = subprocess.check_output(
            ['/usr/bin/git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        evidence['sourceState'] = working_source_state()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        evidence.update(status='failed', reason='source-state', error=str(error))
    publish(receipt, evidence)
    print(json.dumps(evidence, indent=2))
    return 1


if __name__ == '__main__':
    sys.exit(main())

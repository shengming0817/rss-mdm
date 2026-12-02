"""The explicit T2 entry point publishes the current coverage gap."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'hack'))
import ci
import t2


class T2Status(unittest.TestCase):
    def test_empty_entry_points_revoke_stale_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / 'artifacts/local-t2'
            output.mkdir(parents=True)
            with (patch.object(t2, 'require_lease'), patch.object(t2, 'ROOT', root),
                  patch.object(ci, 'working_source_state', return_value='stable'),
                  patch.object(t2.subprocess, 'check_output', return_value='head'),
                  contextlib.redirect_stdout(io.StringIO())):
                for args in ([], ['--module', 'affected'], ['--module', 'all']):
                    with self.subTest(args=args):
                        (output / 'result.json').write_text('{"status":"passed"}')
                        (output / 'junit.xml').write_text('stale')
                        self.assertNotEqual(t2.main(args), 0)
                        receipt = json.loads((output / 'result.json').read_text())
                        self.assertEqual((receipt['reason'], receipt['executedCases']), ('not-built', 0))
                        self.assertEqual(receipt['requestedMode'], args[-1] if args else 'affected')
                        self.assertFalse((output / 'junit.xml').exists())
                with patch.object(ci, 'working_source_state', side_effect=RuntimeError('source changed')):
                    self.assertNotEqual(t2.main([]), 0)
                    failure = json.loads((output / 'result.json').read_text())
                    self.assertEqual((failure['status'], failure['reason'], failure['executedCases']),
                                     ('failed', 'source-state', 0))
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    t2.main(['--module', 'unknown'])
                self.assertFalse((output / 'result.json').exists())

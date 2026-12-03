"""Shared fixture tool publication preserves files."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'hack'))
import fixture_tools as tools

class FixtureToolPublication(unittest.TestCase):
    def test_atomic_replace_failure_only_removes_own_stage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            final, foreign = root/'manifest.json', root/'.other-stage'
            final.write_bytes(b'previous')
            foreign.write_bytes(b'another caller')
            with patch.object(Path, 'replace', side_effect=OSError('publication failed')):
                with self.assertRaisesRegex(OSError, 'publication failed'):
                    tools.publish(final, b'new')
            self.assertEqual(final.read_bytes(), b'previous')
            self.assertEqual(foreign.read_bytes(), b'another caller')
            self.assertEqual(set(root.iterdir()), {final, foreign})

    @staticmethod
    def take(root):
        with tools.publication(root):
            pass

    def test_browser_fixture_certificates(self):
        import contextlib
        import io
        import json
        import uuid
        from native_protocol_materials import leaf as apple_leaf
        from task_trust_materials import prepare, leaf as da_leaf, run

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ca = prepare(root)
            instance, tenant, device, attempt = (str(uuid.uuid4()) for _ in range(4))
            apple_leaf(root, 'apple', device, tenant, attempt)
            apple = root / ('native-' + device)
            run('req', '-verify', '-noout', '-in', apple/'client.csr')
            with contextlib.redirect_stdout(io.StringIO()) as output:
                da_leaf(root, tenant, device, 'da_device', instance)
            da = json.loads(output.getvalue())
            self.assertIn(instance + ':' + tenant + ':', da['identity'])
            run('verify', '-CAfile', ca/'ca.pem', apple/'client.pem', da['leaf'])

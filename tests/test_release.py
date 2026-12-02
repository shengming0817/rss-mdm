import importlib.util
import sys
import hashlib
import io
import json
import os
import tarfile
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hack"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deployment"))

import initialize

spec = importlib.util.spec_from_file_location("release", Path(__file__).resolve().parents[1] / "hack/release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class CandidatePublication(unittest.TestCase):
    def test_sit_ca_uses_the_installed_business_tenant(self):
        tenant = str(uuid.uuid4())
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            state = directory / "state"
            content = directory / "content"
            inputs = directory / "inputs"
            inputs.mkdir()
            for name in ("database-password", "platform-password", "administrator-password",
                         "postgres-ca.crt", "postgres.crt", "postgres.key",
                         "gateway-ca.crt", "gateway.crt", "gateway.key"):
                (inputs / name).write_text("deployment input")
            ca = {"origin": "https://step-ca:9000"}
            for field in ("root_certificate_file", "root_crl_file",
                          "administrator_certificate_file", "administrator_key_file"):
                ca[field] = field
                (inputs / field).write_text("deployment input")
            ca_file = inputs / "step-ca.json"
            ca_file.write_text(json.dumps(ca))
            environment = {
                "MDM_INITIALIZE_CA_ONLY": "1",
                "MDM_STEP_CA_CONFIG": str(ca_file),
                "MDM_PRODUCT_ORIGIN": "https://mdm.example.test",
                "MDM_GATEWAY_BIND_IP": "127.0.0.1",
                "MDM_BACKEND_ADDRESS": "172.30.86.3",
                "MDM_GATEWAY_ADDRESS": "172.30.86.2",
                "MDM_HTTP_REQUEST_SLOTS": "32",
                "MDM_HTTP_BUFFERED_BODY_BYTES": "134217728",
            }
            for owner in ("APNS", "WNS", "ADE", "PUBLICATION", "PLANNING", "DEVICE"):
                environment[f"MDM_{owner}_CONCURRENCY"] = "8"
            for slot in ("identity", "access", "inventory", "scope", "resource", "command",
                         "scope_group", "asset_input", "publication", "content"):
                environment[f"MDM_{slot.upper()}_LOGIN"] = f"test_{slot}"

            def deployment_path(value):
                return {"/var/lib/rss-mdm": state, "/var/lib/rss-mdm-content": content,
                        "/inputs": inputs}.get(str(value), Path(value))

            ca_receipt = {"operationId": str(uuid.uuid4()), "requestedRevision": 2,
                          "deploymentRequired": True, "applied": None}

            def installer(command):
                if command[1] == "install":
                    return json.dumps({"tenantId": tenant}).encode()
                self.assertEqual(command[1:3], ["initialize-ca", "--config"])
                request = Path(command[3])
                self.assertEqual(request.stat().st_mode & 0o777, 0o600)
                payload = json.loads(request.read_text())
                self.assertEqual(payload["tenant"], tenant)
                self.assertEqual(payload["installation"], json.loads((state / "installation-input.json").read_text()))
                self.assertEqual(payload["settings"]["origin"], ca["origin"])
                return json.dumps(ca_receipt).encode()

            with mock.patch.object(initialize, "Path", side_effect=deployment_path), \
                 mock.patch.dict(os.environ, environment, clear=True), \
                 mock.patch.multiple(initialize.os, chown=mock.DEFAULT, setgroups=mock.DEFAULT,
                                     setgid=mock.DEFAULT, setuid=mock.DEFAULT), \
                 mock.patch.object(initialize.subprocess, "check_output", side_effect=installer), \
                 mock.patch("render_gateway.render"), mock.patch("builtins.print") as output:
                initialize.run()
                self.assertEqual(json.loads(output.call_args.args[0]), ca_receipt)
                ca_receipt["applied"] = {"revision": 2}
                initialize.run()
                self.assertEqual(json.loads(output.call_args.args[0]), ca_receipt)
                del os.environ["MDM_INITIALIZE_CA_ONLY"]
                initialize.run()
                self.assertEqual(json.loads(output.call_args.args[0]), {"tenantId": tenant})

    def test_candidate_inputs_reject_mutable_image_tags(self):
        for value in ['rss-identity-web:latest','rss-tools:test','sha256:short']:
            with self.assertRaises(ValueError):release.immutable_image(value)
        expected='sha256:'+'a'*64
        self.assertEqual(release.immutable_image(expected),expected)

    def test_platform_comes_from_verified_oci_config(self):
        with tempfile.TemporaryDirectory() as temporary:
            for architecture in ["amd64", "arm64"]:
                path = Path(temporary) / "candidate.tar"
                config = {"os":"linux", "architecture":architecture, "config":{"User":"10001:10001"}}
                blobs = {}
                def blob(value):
                    data = json.dumps(value).encode()
                    digest = "sha256:" + hashlib.sha256(data).hexdigest()
                    blobs["blobs/sha256/" + digest[7:]] = data
                    return {"digest":digest}
                descriptor = blob({"config":blob(config)})
                blobs["index.json"] = json.dumps({"manifests":[descriptor]}).encode()
                with tarfile.open(path, "w") as archive:
                    for name, data in blobs.items():
                        entry = tarfile.TarInfo(name); entry.size = len(data)
                        archive.addfile(entry, io.BytesIO(data))
                digest, actual = release.oci_identity(path)
                self.assertEqual(digest, descriptor["digest"])
                self.assertEqual(release.platform(actual), "linux/" + architecture)

    def test_backend_and_combined_publication_have_distinct_artifacts(self):
        for web_image in [None, "sha256:" + "a" * 64]:
            with self.subTest(web_image=web_image), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                header = root / "header"; header.write_text("synthetic"); header.chmod(0o600)
                output = root / "candidate"
                def copy_inputs(_, source, __):
                    source.mkdir()
                    inputs = ["deployment/providers.lock.json", "deployment/Dockerfile", "Cargo.lock", "rust-toolchain.toml"]
                    inputs += [release.deployment_source(name) for name in release.DEPLOYMENT_FILES]
                    for name in inputs:
                        target = source / name; target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes((release.ROOT / name).read_bytes())
                    return "source-digest"
                def docker_command(command, **kwargs):
                    if command[:3] == ["docker", "buildx", "build"]:
                        destination=next(value.removeprefix('type=oci,dest=') for value in command if value.startswith('type=oci,dest='))
                        Path(destination).write_bytes(b"synthetic-oci")
                    if command[:2]==["docker","cp"]:
                        Path(command[-1]).write_bytes(b"fixed-binary")
                def snapshot(reference, archive):
                    archive.write_bytes(b"synthetic-ui")
                    return {"id": reference, "os":"linux", "architecture":"arm64", "archive": {"file": archive.name, "sha256": release.sha(archive)}}
                with mock.patch.object(release, "copy_source", side_effect=copy_inputs), \
                     mock.patch.object(release.subprocess, "run", side_effect=docker_command), \
                     mock.patch.object(release, "oci_identity", return_value=("sha256:fixture", {"os":"linux", "architecture":"arm64"})), \
                     mock.patch.object(release, "run", side_effect=['{}', '{}', 'version', '{"routes":[]}']), \
                     mock.patch.object(release, "snapshot_ui", side_effect=snapshot) as ui:
                    release.build_staged(output, header, web_image)
                manifest = json.loads((output / "candidate.json").read_text())
                self.assertTrue((output / "server.oci.tar").is_file())
                self.assertEqual(manifest['deployment']['http-contract.json'],release.sha(output/'http-contract.json'))
                self.assertEqual((output/'http-contract.json').read_text(),'{"routes":[]}\n')
                self.assertEqual("ui" in manifest, web_image is not None)
                self.assertEqual((output / "identity-ui.image.tar").exists(), web_image is not None)
                if web_image is None:
                    ui.assert_not_called()
                else:
                    ui.assert_called_once_with(web_image, output / "identity-ui.image.tar")
                    self.assertEqual(manifest["ui"]["id"], web_image)

    def test_failed_acquisition_leaves_output_available_for_retry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            header = root / "header"
            header.write_text("disposable-test-header")
            header.chmod(0o600)
            output = root / "candidate"
            for _ in range(2):
                with mock.patch.object(release, "build_staged", side_effect=RuntimeError("build failed")):
                    with self.assertRaisesRegex(RuntimeError, "build failed"):
                        release.build(output, header, "sha256:"+"a"*64)
                self.assertFalse(output.exists())
                self.assertEqual(sorted(p.name for p in root.iterdir()), ["header"])



class WorkingSource(unittest.TestCase):
    def test_da_runtime_is_in_the_candidate_source(self):
        inputs = release.source_inputs(release.ROOT)
        self.assertIn('crates/device-access-runtime/Cargo.toml', inputs)
        self.assertIn('crates/device-access-runtime/schema/roles.sql', inputs)

    def test_private_header_in_source_is_rejected_before_docker(self):
        import subprocess
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'repo'; root.mkdir()
            subprocess.run(['/usr/bin/git', 'init', '-q', str(root)], check=True)
            (root / 'Cargo.toml').write_text('[workspace]\nmembers=[]\n')
            subprocess.run(['/usr/bin/git', '-C', str(root), 'add', 'Cargo.toml'], check=True)
            (root / 'deployment').mkdir()
            header = root / 'deployment/azure-header'
            header.write_text('synthetic authorization'); header.chmod(0o600)
            with mock.patch.object(release, 'ROOT', root), mock.patch.object(release, 'run', return_value='revision'), mock.patch.object(release, 'snapshot_ui') as ui:
                with self.assertRaisesRegex(ValueError, 'credential file'):
                    release.build(Path(temporary) / 'candidate', header, 'sha256:'+'a'*64)
                ui.assert_not_called()
            self.assertFalse((Path(temporary) / 'candidate').exists())

    def test_copy_uses_working_bytes_and_ignores_unrelated_files(self):
        import subprocess
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'repo'; root.mkdir()
            subprocess.run(['/usr/bin/git', 'init', '-q', str(root)], check=True)
            (root / 'Cargo.toml').write_text('[workspace]\nmembers=["apps/server"]\n')
            (root / 'Cargo.lock').write_text('version = 4\n')
            (root / 'rust-toolchain.toml').write_text('[toolchain]\nchannel="1.96.0"\n')
            (root / 'apps/server').mkdir(parents=True)
            (root / 'apps/server/old.rs').write_text('old')
            subprocess.run(['/usr/bin/git', '-C', str(root), 'add', '.'], check=True)
            (root / 'Cargo.lock').write_text('version = 4\n# current working bytes\n')
            (root / 'apps/server/old.rs').unlink()
            (root / 'apps/server/new.rs').write_text('unsubmitted')
            subprocess.run(['/usr/bin/git', '-C', str(root), 'add', 'apps/server/new.rs'], check=True)
            (root / 'private-secret').write_text('must not enter context')
            destination = Path(temporary) / 'source'
            release.copy_source(root, destination)
            self.assertEqual((destination / 'Cargo.lock').read_text(), 'version = 4\n# current working bytes\n')
            self.assertEqual((destination / 'apps/server/new.rs').read_text(), 'unsubmitted')
            self.assertFalse((destination / 'apps/server/old.rs').exists())
            self.assertFalse((destination / 'private-secret').exists())
            (root / 'apps/server/escape').symlink_to(root / 'private-secret')
            with self.assertRaises(ValueError):
                release.copy_source(root, Path(temporary) / 'bad-source')

    def test_unknown_input_is_rejected(self):
        import subprocess
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'repo'; root.mkdir()
            subprocess.run(['/usr/bin/git', 'init', '-q', str(root)], check=True)
            (root / 'Cargo.toml').write_text('[workspace]\nmembers=["apps/server"]\n')
            (root / 'apps/server').mkdir(parents=True)
            subprocess.run(['/usr/bin/git', '-C', str(root), 'add', '.'], check=True)
            (root / 'apps/server/operator-token.pem').write_text('synthetic private token')
            with self.assertRaisesRegex(ValueError, 'untracked build input'):
                release.copy_source(root, Path(temporary) / 'source')

    def test_change_during_copy_is_rejected(self):
        import subprocess
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'repo'; root.mkdir()
            subprocess.run(['/usr/bin/git', 'init', '-q', str(root)], check=True)
            (root / 'Cargo.toml').write_text('[workspace]\nmembers=[]\n')
            subprocess.run(['/usr/bin/git', '-C', str(root), 'add', '.'], check=True)
            original = release.shutil.copy2
            def changing_copy(source, target):
                original(source, target)
                source.write_text(source.read_text() + '# changed\n')
            with mock.patch.object(release.shutil, 'copy2', side_effect=changing_copy):
                with self.assertRaisesRegex(ValueError, 'changed during'):
                    release.copy_source(root, Path(temporary) / 'source')

    def test_ui_revision_is_information_not_admission(self):
        value = {'Id':'sha256:'+'a'*64,'Os':'linux','Architecture':'arm64','Config':{'User':'10001:10001','Labels':None}}
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'ui.tar'; output.write_bytes(b'image')
            with mock.patch.object(release, 'run', return_value=json.dumps([value])), mock.patch.object(release.subprocess, 'run'):
                result = release.snapshot_ui(value['Id'], output)
            self.assertIsNone(result['revision'])

class DaDelivery(unittest.TestCase):
    def test_da_initialization_uses_isolated_runtime_material(self):
        spec = importlib.util.spec_from_file_location(
            'initialize_da', release.ROOT / 'deployment/initialize_da.py')
        initialize_da = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(initialize_da)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            (root / 'runtime').mkdir(mode=0o700)
            for name in ['database.json', 'install.json', 'account.json', 'runtime/runtime.json']:
                (root / name).write_text('{}')
                (root / name).chmod(0o600)
            (root / 'accounts.json').write_text('["account.json"]')
            with mock.patch.object(initialize_da.subprocess, 'run') as run:
                initialize_da.initialize(root, '/bin/rss-da-installer')
            self.assertEqual(run.call_args_list, [
                mock.call(['/bin/rss-da-installer', command, '--config', str(root / name)], check=True)
                for command, name in [('prepare-database', 'database.json'), ('install', 'install.json'),
                                      ('initialize-account', 'account.json'), ('diagnose', 'runtime/runtime.json')]
            ])
            (root / 'runtime/runtime.json').unlink()
            (root / 'runtime').rmdir()
            (root / 'runtime.json').write_text('{}')
            (root / 'runtime.json').chmod(0o600)
            with mock.patch.object(initialize_da.subprocess, 'run') as run:
                with self.assertRaisesRegex(ValueError, 'runtime directory'):
                    initialize_da.initialize(root, '/bin/rss-da-installer')
                run.assert_not_called()

    def test_da_has_a_closed_product_delivery_surface(self):
        files = release.deployment_files('da')
        self.assertIn('deployment/da.compose.yaml', files)
        self.assertIn('deployment/da-browser-upstream.conf', files)
        self.assertNotIn('deployment/production.compose.yaml', files)
        for name in files:
            original = release.ROOT / ('crates/device-access-runtime/schema/roles.sql' if name.endswith('device-access-roles.sql') else name)
            self.assertTrue(original.is_file(), name)
        with self.assertRaises(ValueError):
            release.deployment_files('other')


if __name__ == "__main__":
    unittest.main()

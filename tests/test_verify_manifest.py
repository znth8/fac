import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tools.verify_manifest import MAX_FILE_BYTES, MAX_MANIFEST_BYTES, _load_manifest, validate_manifest, verify_files


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        data = b"zenith artifact\n"
        (self.root / "demo.txt").write_bytes(data)
        self.manifest = {
            "schema_version": 1,
            "artifact_id": "demo-001",
            "artifact_class": "document",
            "source": {"repository": "znth8/fac", "commit": "0123456789abcdef"},
            "created_at": "2026-12-31T00:00:00Z",
            "data_classification": "synthetic",
            "rights_status": "approved",
            "files": [{"path": "demo.txt", "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}],
            "status": "candidate",
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_valid_manifest(self):
        self.assertEqual(validate_manifest(self.manifest), [])

    def test_digest_mismatch(self):
        self.manifest["files"][0]["sha256"] = "0" * 64
        self.assertIn("sha256_mismatch:demo.txt", verify_files(self.root, self.manifest))

    def test_path_traversal_and_dot_paths_rejected(self):
        for path in ("../secret", "folder/../secret", "./demo.txt", "folder//demo.txt"):
            self.manifest["files"][0]["path"] = path
            self.assertIn("file_path_invalid", validate_manifest(self.manifest), path)

    def test_duplicate_paths_rejected(self):
        self.manifest["files"].append(dict(self.manifest["files"][0]))
        self.assertIn("duplicate_file_path", validate_manifest(self.manifest))

    def test_unhashable_enum_values_fail_closed(self):
        for field in ("artifact_class", "data_classification", "rights_status", "status"):
            value = dict(self.manifest)
            value[field] = []
            self.assertTrue(validate_manifest(value), field)

    def test_boolean_schema_version_rejected(self):
        value = dict(self.manifest)
        value["schema_version"] = True
        self.assertIn("schema_version_must_be_1", validate_manifest(value))

    def test_sensitive_field_and_credential_rejected(self):
        value = dict(self.manifest)
        value["private_token"] = "placeholder"
        self.assertEqual(validate_manifest(value), ["sensitive_content_rejected"])
        value = dict(self.manifest)
        value["limitations"] = ["token " + "ghp_" + ("A" * 24)]
        self.assertEqual(validate_manifest(value), ["sensitive_content_rejected"])

    def test_self_asserted_accepted_status_rejected(self):
        value = dict(self.manifest)
        value["status"] = "accepted"
        self.assertIn("status_invalid", validate_manifest(value))

    def test_missing_artifact_root_fails_closed(self):
        missing = self.root / "missing"
        self.assertEqual(verify_files(missing, self.manifest), ["artifact_root_unavailable"])

    def test_file_symlink_rejected(self):
        target = self.root / "target.txt"
        target.write_text("external")
        link = self.root / "alias.txt"
        link.symlink_to(target)
        self.manifest["files"][0]["path"] = "alias.txt"
        self.assertTrue(verify_files(self.root, self.manifest))

    def test_intermediate_symlink_rejected(self):
        actual = self.root / "real"
        actual.mkdir()
        (actual / "demo.txt").write_text("symlinked")
        alias = self.root / "alias"
        alias.symlink_to(actual, target_is_directory=True)
        self.manifest["files"][0]["path"] = "alias/demo.txt"
        self.assertTrue(verify_files(self.root, self.manifest))

    def test_oversized_declared_file_rejected(self):
        self.manifest["files"][0]["size_bytes"] = MAX_FILE_BYTES + 1
        self.assertIn("file_size_exceeds_limit", validate_manifest(self.manifest))

    def test_duplicate_json_keys_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate_manifest_json_key"):
                _load_manifest(path)

    def test_symlink_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.json"
            link = Path(directory) / "manifest.json"
            source.write_text("{}", encoding="utf-8")
            link.symlink_to(source)
            with self.assertRaisesRegex(ValueError, "manifest_must_be_regular_file"):
                _load_manifest(link)

    def test_oversized_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_bytes(b" " * (MAX_MANIFEST_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "manifest_size_invalid"):
                _load_manifest(path)


if __name__ == "__main__":
    unittest.main()

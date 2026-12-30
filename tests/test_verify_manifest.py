import hashlib
import tempfile
import unittest
from pathlib import Path
from tools.verify_manifest import validate_manifest, verify_files

class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        data=b"zenith artifact\n"
        (self.root/"demo.txt").write_bytes(data)
        self.manifest={"schema_version":1,"artifact_id":"demo-001","artifact_class":"document","source":{"repository":"znth8/fac","commit":"0123456789abcdef"},"created_at":"2026-12-31T00:00:00Z","data_classification":"synthetic","rights_status":"approved","files":[{"path":"demo.txt","size_bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}],"status":"accepted"}
    def tearDown(self): self.tmp.cleanup()
    def test_valid_manifest(self): self.assertEqual(validate_manifest(self.manifest),[])
    def test_digest_mismatch(self):
        self.manifest["files"][0]["sha256"]="0"*64
        self.assertIn("sha256_mismatch:demo.txt",verify_files(self.root,self.manifest))
    def test_path_traversal_rejected(self):
        self.manifest["files"][0]["path"]="../secret"
        self.assertIn("file_path_invalid",validate_manifest(self.manifest))
    def test_accepted_requires_rights(self):
        self.manifest["rights_status"]="review_required"
        self.assertIn("acceptance_requires_approved_rights_and_public_or_synthetic_data",validate_manifest(self.manifest))
    def test_duplicate_paths_rejected(self):
        self.manifest["files"].append(dict(self.manifest["files"][0]))
        self.assertIn("duplicate_file_path",validate_manifest(self.manifest))

if __name__=="__main__": unittest.main()

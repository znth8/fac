from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_MANIFEST = ROOT / "examples" / "artifact-manifest.example.json"
EXAMPLE_ROOT = ROOT / "examples" / "artifacts"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_verifier(manifest: Path, artifact_root: Path, expected_code: int = 0):
    result = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "verify_manifest.py"), str(manifest), str(artifact_root)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if result.returncode != expected_code:
        raise AssertionError(
            f"FAC verifier exit mismatch: expected={expected_code} actual={result.returncode}; "
            f"stdout={result.stdout[-1500:]} stderr={result.stderr[-1500:]}"
        )
    return result


def main() -> None:
    example = json.loads(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
    assert example["data_classification"] == "synthetic"
    assert example["rights_status"] == "review_required"
    assert example["status"] == "candidate"
    good = run_verifier(EXAMPLE_MANIFEST, EXAMPLE_ROOT)
    assert "manifest_integrity_verified" in good.stdout

    with tempfile.TemporaryDirectory(prefix="open-fac-acceptance-") as temp:
        base = Path(temp)

        # Same-size file tampering must be detected by SHA-256, not only size.
        tampered_root = base / "tampered"
        shutil.copytree(EXAMPLE_ROOT, tampered_root)
        original = (tampered_root / "demo.txt").read_bytes()
        assert len(original) == 14
        (tampered_root / "demo.txt").write_bytes(b"demo changed!\n")
        assert (tampered_root / "demo.txt").stat().st_size == len(original)
        tamper_result = run_verifier(EXAMPLE_MANIFEST, tampered_root, expected_code=1)
        assert "sha256_mismatch:demo.txt" in tamper_result.stderr

        # Path traversal must be rejected at manifest validation.
        unsafe_manifest = json.loads(json.dumps(example))
        unsafe_manifest["files"][0]["path"] = "../outside.txt"
        unsafe_path = base / "unsafe-path.json"
        unsafe_path.write_text(json.dumps(unsafe_manifest), encoding="utf-8")
        path_result = run_verifier(unsafe_path, EXAMPLE_ROOT, expected_code=1)
        assert "file_path_invalid" in path_result.stderr

        # Symlinks are rejected even when the link points to a valid regular file.
        symlink_root = base / "symlink-root"
        shutil.copytree(EXAMPLE_ROOT, symlink_root)
        symlink_file = symlink_root / "linked.txt"
        symlink_file.symlink_to(symlink_root / "demo.txt")
        symlink_manifest = json.loads(json.dumps(example))
        symlink_manifest["files"][0]["path"] = "linked.txt"
        symlink_manifest_path = base / "symlink-manifest.json"
        symlink_manifest_path.write_text(json.dumps(symlink_manifest), encoding="utf-8")
        symlink_result = run_verifier(symlink_manifest_path, symlink_root, expected_code=1)
        assert "file_missing_or_unsafe:linked.txt" in symlink_result.stderr

        evidence_dir = ROOT / "dist" / "open-fac-manifest-acceptance"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        copied_manifest = evidence_dir / "artifact-manifest.json"
        copied_payload = evidence_dir / "demo.txt"
        shutil.copy2(EXAMPLE_MANIFEST, copied_manifest)
        shutil.copy2(EXAMPLE_ROOT / "demo.txt", copied_payload)

        evidence = {
            "schema_version": 1,
            "evidence_type": "open-fac-artifact-manifest-operational-acceptance",
            "repository": os.environ.get("GITHUB_REPOSITORY", "local"),
            "commit": os.environ.get("GITHUB_SHA", "local"),
            "workflow": os.environ.get("GITHUB_WORKFLOW", "local"),
            "run_id": int(os.environ.get("GITHUB_RUN_ID", "0")),
            "artifact_id": example["artifact_id"],
            "data_classification": example["data_classification"],
            "rights_status": example["rights_status"],
            "candidate_status": example["status"],
            "valid_manifest": "accepted",
            "same_size_tamper": "rejected_by_sha256",
            "path_traversal": "rejected",
            "symlink": "rejected",
            "expected_payload_sha256": example["files"][0]["sha256"],
            "readback_payload_sha256": sha256(copied_payload.read_bytes()),
            "external_upload": False,
            "dispatch_enabled": False,
        }
        assert evidence["expected_payload_sha256"] == evidence["readback_payload_sha256"]
        evidence_path = evidence_dir / "execution-evidence.json"
        evidence_path.write_text(
            json.dumps(evidence, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )

        entries = []
        for path in (copied_manifest, copied_payload, evidence_path):
            data = path.read_bytes()
            entries.append({"path": path.name, "size_bytes": len(data), "sha256": sha256(data)})
        receipt = {
            "schema_version": 1,
            "artifact_type": "fac-candidate-integrity-acceptance",
            "repository": os.environ.get("GITHUB_REPOSITORY", "local"),
            "commit": os.environ.get("GITHUB_SHA", "local"),
            "run_id": int(os.environ.get("GITHUB_RUN_ID", "0")),
            "files": entries,
        }
        receipt_path = evidence_dir / "manifest.json"
        receipt_path.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        readback = json.loads(receipt_path.read_text(encoding="utf-8"))
        for item in readback["files"]:
            payload = (evidence_dir / item["path"]).read_bytes()
            assert len(payload) == item["size_bytes"]
            assert sha256(payload) == item["sha256"]

        print(json.dumps({
            "acceptance": "PASS",
            "artifact_id": example["artifact_id"],
            "rights_status": example["rights_status"],
            "candidate_status": example["status"],
            "valid_manifest": "accepted",
            "same_size_tamper": "rejected_by_sha256",
            "path_traversal": "rejected",
            "symlink": "rejected",
            "evidence_manifest_readback": "PASS",
        }, sort_keys=True))


if __name__ == "__main__":
    main()

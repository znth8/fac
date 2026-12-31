"""Verify candidate artifact manifests and file digests without extracting or executing artifacts."""
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path, PurePosixPath

HEX = re.compile(r"^[0-9a-f]{64}$")
ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
CLASSES = {"video", "image", "audio", "application", "game", "document", "dataset", "model", "other"}
CLASSIFICATIONS = {"public", "synthetic"}
RIGHTS = {"unknown", "review_required", "approved", "rejected"}
STATUSES = {"candidate", "quarantined", "rejected"}
SENSITIVE_KEY = re.compile(r"(token|secret|password|credential|private.?key|authorization|cookie)", re.I)
SECRET_PATTERNS = (
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    r"\b(?:gh[pousr]_|github_pat_|AIza)[A-Za-z0-9_-]{16,}",
    r"\bAKIA[0-9A-Z]{16}\b",
    r"\bBearer\s+\S{16,}",
    r"(?i)(?:api[_-]?key|access[_-]?token|password)\s*[:=]\s*[^\s]{8,}",
)
MAX_MANIFEST_BYTES = 1_048_576
MAX_FILE_BYTES = 100 * 1_048_576
MAX_TOTAL_BYTES = 250 * 1_048_576


def _contains_sensitive(value):
    if isinstance(value, dict):
        return any(SENSITIVE_KEY.search(str(key)) or _contains_sensitive(child) for key, child in value.items())
    if isinstance(value, list):
        return any(_contains_sensitive(child) for child in value)
    if isinstance(value, str):
        return any(re.search(pattern, value, re.I) for pattern in SECRET_PATTERNS)
    return False


def _valid_file_path(value):
    if not isinstance(value, str) or not value or len(value) > 1024:
        return False
    if "\\" in value or value.startswith("/") or ":" in value:
        return False
    parts = value.split("/")
    return all(part not in {"", ".", ".."} for part in parts)


def validate_manifest(value):
    errors = []
    if _contains_sensitive(value):
        return ["sensitive_content_rejected"]
    if not isinstance(value, dict):
        return ["manifest_must_be_object"]

    required = {"schema_version", "artifact_id", "artifact_class", "source", "created_at",
                "data_classification", "rights_status", "files", "status"}
    if set(value) - required - {"limitations"}:
        errors.append("unknown_manifest_fields")
    if required - set(value):
        errors.append("missing_manifest_fields")
    if type(value.get("schema_version")) is not int or value.get("schema_version") != 1:
        errors.append("schema_version_must_be_1")

    artifact_id = value.get("artifact_id")
    if not isinstance(artifact_id, str) or not ID.fullmatch(artifact_id):
        errors.append("artifact_id_invalid")
    artifact_class = value.get("artifact_class")
    if not isinstance(artifact_class, str) or artifact_class not in CLASSES:
        errors.append("artifact_class_invalid")

    src = value.get("source")
    if (
        not isinstance(src, dict) or set(src) != {"repository", "commit"}
        or not isinstance(src.get("repository"), str) or not REPOSITORY.fullmatch(src.get("repository", ""))
        or not isinstance(src.get("commit"), str) or not re.fullmatch(r"[0-9a-f]{7,64}", src.get("commit", ""))
    ):
        errors.append("source_invalid")

    created_at = value.get("created_at")
    if not isinstance(created_at, str) or "T" not in created_at or len(created_at) > 64:
        errors.append("created_at_invalid")
    elif not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})", created_at):
        errors.append("created_at_invalid")

    classification = value.get("data_classification")
    if not isinstance(classification, str) or classification not in CLASSIFICATIONS:
        errors.append("data_classification_invalid")
    rights = value.get("rights_status")
    if not isinstance(rights, str) or rights not in RIGHTS:
        errors.append("rights_status_invalid")
    status = value.get("status")
    if not isinstance(status, str) or status not in STATUSES:
        errors.append("status_invalid")

    files = value.get("files")
    if not isinstance(files, list) or not 1 <= len(files) <= 1000:
        errors.append("files_count_invalid")
    else:
        seen = set()
        total_declared = 0
        for item in files:
            if not isinstance(item, dict) or set(item) != {"path", "size_bytes", "sha256"}:
                errors.append("file_record_invalid")
                continue
            path = item["path"]
            if not _valid_file_path(path):
                errors.append("file_path_invalid")
            elif path in seen:
                errors.append("duplicate_file_path")
            if isinstance(path, str):
                seen.add(path)
            size = item["size_bytes"]
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                errors.append("file_size_invalid")
            else:
                total_declared += size
                if size > MAX_FILE_BYTES:
                    errors.append("file_size_exceeds_limit")
            digest = item["sha256"]
            if not isinstance(digest, str) or not HEX.fullmatch(digest):
                errors.append("file_sha256_invalid")
        if total_declared > MAX_TOTAL_BYTES:
            errors.append("total_artifact_size_exceeds_limit")

    if "limitations" in value and (
        not isinstance(value["limitations"], list)
        or len(value["limitations"]) > 50
        or any(not isinstance(x, str) or len(x) > 1000 for x in value["limitations"])
    ):
        errors.append("limitations_invalid")
    return errors


def _safe_regular_file(root, relative_path):
    cursor = root
    parts = PurePosixPath(relative_path).parts
    for index, part in enumerate(parts):
        cursor = cursor / part
        info = cursor.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("symlink_path_component")
        if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise ValueError("non_directory_path_component")
        if index == len(parts) - 1 and not stat.S_ISREG(info.st_mode):
            raise ValueError("not_regular_file")
    resolved = cursor.resolve(strict=True)
    resolved.relative_to(root)
    return resolved


def verify_files(root, manifest):
    root_path = Path(root)
    try:
        root_info = root_path.lstat()
    except OSError:
        return ["artifact_root_unavailable"]
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        return ["artifact_root_must_be_regular_directory"]
    root_path = root_path.resolve(strict=True)
    errors = []
    total_actual = 0
    for record in manifest["files"]:
        relative_path = record["path"]
        try:
            resolved = _safe_regular_file(root_path, relative_path)
            flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(resolved, flags)
            with os.fdopen(descriptor, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if not stat.S_ISREG(opened.st_mode) or opened.st_size > MAX_FILE_BYTES:
                    raise ValueError("file_size_or_type_invalid")
                digest = hashlib.sha256()
                size = 0
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    size += len(chunk)
                    total_actual += len(chunk)
                    if size > MAX_FILE_BYTES or total_actual > MAX_TOTAL_BYTES:
                        raise ValueError("artifact_size_limit_exceeded")
                    digest.update(chunk)
            if size != record["size_bytes"]:
                errors.append("size_mismatch:" + relative_path)
            if digest.hexdigest() != record["sha256"]:
                errors.append("sha256_mismatch:" + relative_path)
        except (OSError, ValueError):
            errors.append("file_missing_or_unsafe:" + relative_path)
    if total_actual > MAX_TOTAL_BYTES and "artifact_size_limit_exceeded" not in errors:
        errors.append("total_artifact_size_exceeds_limit")
    return errors


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_manifest_json_key")
        result[key] = value
    return result


def _load_manifest(path):
    manifest_path = Path(path)
    try:
        info = manifest_path.lstat()
    except OSError as exc:
        raise ValueError("manifest_unavailable") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("manifest_must_be_regular_file")
    if info.st_size < 1 or info.st_size > MAX_MANIFEST_BYTES:
        raise ValueError("manifest_size_invalid")
    try:
        with manifest_path.open("r", encoding="utf-8") as stream:
            return json.load(stream, object_pairs_hook=_unique_object)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("manifest_json_invalid") from exc


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: python tools/verify_manifest.py MANIFEST.json ARTIFACT_ROOT", file=sys.stderr)
        return 2
    try:
        manifest = _load_manifest(args[0])
    except ValueError as exc:
        print("manifest_error:" + str(exc), file=sys.stderr)
        return 2
    errors = validate_manifest(manifest)
    if not errors:
        errors.extend(verify_files(args[1], manifest))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("manifest_integrity_verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

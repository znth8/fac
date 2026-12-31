"""Verify artifact manifest digests without extracting or executing artifacts."""
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath

HEX = re.compile(r"^[0-9a-f]{64}$")
ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
CLASSES = {"video","image","audio","application","game","document","dataset","model","other"}
CLASSIFICATIONS = {"public","synthetic","internal","confidential","restricted"}
RIGHTS = {"unknown","review_required","approved","rejected"}
STATUSES = {"candidate","quarantined","accepted","rejected"}

def validate_manifest(value):
    errors=[]
    required={"schema_version","artifact_id","artifact_class","source","created_at","data_classification","rights_status","files","status"}
    if not isinstance(value,dict): return ["manifest_must_be_object"]
    if set(value)-required-{"limitations"}: errors.append("unknown_manifest_fields")
    if required-set(value): errors.append("missing_manifest_fields")
    if value.get("schema_version") != 1: errors.append("schema_version_must_be_1")
    if not isinstance(value.get("artifact_id"),str) or not ID.fullmatch(value.get("artifact_id","")): errors.append("artifact_id_invalid")
    if value.get("artifact_class") not in CLASSES: errors.append("artifact_class_invalid")
    src=value.get("source")
    if not isinstance(src,dict) or set(src)!={"repository","commit"} or not isinstance(src.get("repository"),str) or not src.get("repository") or not isinstance(src.get("commit"),str) or not re.fullmatch(r"[0-9a-f]{7,64}",src.get("commit","")): errors.append("source_invalid")
    if not isinstance(value.get("created_at"),str) or "T" not in value.get("created_at",""): errors.append("created_at_invalid")
    if value.get("data_classification") not in CLASSIFICATIONS: errors.append("data_classification_invalid")
    if value.get("rights_status") not in RIGHTS: errors.append("rights_status_invalid")
    if value.get("status") not in STATUSES: errors.append("status_invalid")
    files=value.get("files")
    if not isinstance(files,list) or not 1 <= len(files) <= 1000: errors.append("files_count_invalid")
    else:
        seen=set()
        for item in files:
            if not isinstance(item,dict) or set(item)!={"path","size_bytes","sha256"}: errors.append("file_record_invalid"); continue
            path=item["path"]
            if not isinstance(path,str) or not path or "\\" in path or path.startswith("/"): errors.append("file_path_invalid"); continue
            parts=PurePosixPath(path).parts
            if any(part in {"..","."} for part in parts) or ":" in parts[0]: errors.append("file_path_invalid")
            if path in seen: errors.append("duplicate_file_path")
            seen.add(path)
            if isinstance(item["size_bytes"],bool) or not isinstance(item["size_bytes"],int) or item["size_bytes"]<0: errors.append("file_size_invalid")
            if not isinstance(item["sha256"],str) or not HEX.fullmatch(item["sha256"]): errors.append("file_sha256_invalid")
    if "limitations" in value and (not isinstance(value["limitations"],list) or len(value["limitations"])>50 or any(not isinstance(x,str) for x in value["limitations"])): errors.append("limitations_invalid")
    if value.get("status")=="accepted" and (value.get("rights_status")!="approved" or value.get("data_classification") not in {"public","synthetic"}): errors.append("acceptance_requires_approved_rights_and_public_or_synthetic_data")
    return errors

def verify_files(root, manifest):
    root=Path(root).resolve(strict=True)
    errors=[]
    for record in manifest["files"]:
        path=root.joinpath(*PurePosixPath(record["path"]).parts)
        try:
            resolved=path.resolve(strict=True)
            resolved.relative_to(root)
            if path.is_symlink() or not resolved.is_file(): raise ValueError("not_regular_file")
            digest=hashlib.sha256()
            size=0
            with resolved.open("rb") as stream:
                for chunk in iter(lambda:stream.read(1024*1024),b""):
                    size+=len(chunk); digest.update(chunk)
            if size != record["size_bytes"]: errors.append("size_mismatch:"+record["path"])
            if digest.hexdigest() != record["sha256"]: errors.append("sha256_mismatch:"+record["path"])
        except (OSError,ValueError): errors.append("file_missing_or_unsafe:"+record["path"])
    return errors

def main(argv=None):
    args=sys.argv[1:] if argv is None else argv
    if len(args)!=2:
        print("usage: python tools/verify_manifest.py MANIFEST.json ARTIFACT_ROOT",file=sys.stderr); return 2
    try: manifest=json.loads(Path(args[0]).read_text(encoding="utf-8"))
    except (OSError,json.JSONDecodeError) as exc: print("manifest_error:"+str(exc),file=sys.stderr); return 2
    errors=validate_manifest(manifest)
    if not errors: errors.extend(verify_files(args[1],manifest))
    if errors: print("\n".join(errors),file=sys.stderr); return 1
    print("manifest_integrity_verified")
    return 0

if __name__=="__main__": raise SystemExit(main())

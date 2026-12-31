# ZENITH FAC — Artifact Production Lab

FAC is the public, repository-local foundation for validating candidate artifact manifests and verifying local file integrity.

## Implemented in this public edition

- A versioned artifact-manifest v1 contract for public or synthetic artifact metadata.
- Strict validation of artifact identity, source commit provenance, classification, rights-review metadata, candidate status, and safe relative paths.
- SHA-256 and byte-size verification for regular files inside a bounded, symlink-free local artifact root.
- A dependency-free CLI and GitHub Actions tests covering malformed metadata, secret-like data, duplicate paths/JSON keys, traversal, symlinks, and integrity mismatches.
- On `main` only, CI emits a small sanitized `execution_evidence` JSON artifact with commit/run provenance and a seven-day retention period for explicit KIT archive-only intake. No source code, secrets, private data, or remote execution is included.

## Quick start

Requirements: Python 3.11 or newer.

Validate the supplied synthetic manifest and demo artifact:

~~~bash
python tools/verify_manifest.py examples/artifact-manifest.example.json examples/artifacts
~~~

Run the unit tests and compile check:

~~~bash
python -m unittest discover -s tests -v
python -m compileall -q tools tests
~~~

The manifest and digest are evidence about the files that were checked. They do not prove ownership, licensing, independent quality, user consent, owner acceptance, publication rights, or successful external delivery. The public verifier accepts candidate/quarantined/rejected states only; the receiving owner must make any later acceptance or release decision.

## Execution and compute boundary

- FAC runs only FAC-owned workflows on FAC's own GitHub Actions runners or explicitly authorized local development environments.
- FAC is not a shared compute service and does not execute another repository's workload.
- No remote task intake, cross-repository dispatch, shared worker pool, private credentials, paid GPU activation, or automatic external upload is enabled.
- A downstream archive may retrieve an explicitly authorized completed artifact; retrieval must never trigger a new build.

## Safety and release

- Public visibility is not a license. Verify source, model, dataset, font, media, and asset rights before use or redistribution.
- Do not publish private user media, secrets, private Zenith architecture, or confidential outputs.
- File verification is local and read-only; it does not extract or execute artifact contents.
- No production publication, automatic merge, owner acceptance, or deployment is enabled.

## Status

Candidate manifest validation and local file-integrity verification are implemented and covered by repository-local CI. Main-branch validation evidence is emitted as a short-lived Actions artifact; KIT retrieval remains a separate manual, archive-only operation. General-purpose video/image/audio/application/game generation, production recipes, quality inspection, and authenticated external artifact transfer remain unimplemented or unverified.

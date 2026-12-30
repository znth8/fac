# ZENITH FAC — Artifact Production Lab

FAC is the public, repository-local artifact-production lane for bounded, reproducible generation and packaging workflows.

## Scope
- Develop production recipes and adapters for public-safe artifacts.
- Define input/output contracts, reproducibility metadata, provenance, and SHA-256 manifests.
- Run quality checks and package completed candidate artifacts for downstream review.
- Support media, application, game, and other artifact workflows only where a concrete licensed toolchain exists.

## Execution and compute boundary
- FAC runs only FAC-owned workflows on FAC's own GitHub Actions runners or explicitly authorized local development environments.
- FAC is not a shared compute service and does not execute another repository's workload.
- No remote task intake, cross-repository dispatch, shared worker pool, private credentials, paid GPU activation, or automatic external upload is enabled.
- A downstream archive may retrieve an explicitly authorized completed artifact; retrieval must never trigger a new build.

## Safety and release
- Public visibility is not a license. Verify all source, model, dataset, font, media, and asset rights before use or redistribution.
- Never publish private user media, secrets, private Zenith architecture, or confidential outputs.
- Every artifact is a candidate until provenance, integrity, quality, rights, and destination admission are verified.
- No production publication, automatic merge, or deployment is enabled.

## Status
Initial public repository bootstrap. Runtime, workflows, contracts, and tests are to be added on a dedicated development branch and validated before claiming operational readiness.

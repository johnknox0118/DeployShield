# Phase 10 Handoff Specification

## Completed in Phase 9 (`SOURCE_STAGE_ONLY` Boundary)

- Stateless machine bearer-token auth (`/api/v1/ci/**`), HMAC-SHA256 webhooks (`/api/v1/webhooks/github/{id}`), persistent pipeline state machine (`V9__phase9_cicd_integration.sql`), verified Git commit source ingestion, full reuse of Phases 3–8 analysis/risk/graph/remediation/policy engines, deterministic CLI gate client (`deployshield-gate.mjs`), live notifications API, and reconciled CI/CD UI.

## Scope Deferred Strictly to Phase 10

1. **Container Image Build & Registry Provenance**: Digest pinning (`image_digest`), vulnerability scanning of built OCI container layers, and Cosign cryptographic signature verification.
2. **SBOM & Gate Attestation**: Linking signed image digests to DeployShield source-stage `ci_pipeline_gate_bindings` / `deployment_candidates`.
3. **Kubernetes Admission Control**: ValidatingAdmissionWebhook / Kyverno / OPA Gatekeeper enforcement rejecting unsigned or Phase 8/9 unapproved cluster deployments.
4. **Production Deployment Hardening**: Full Docker Compose / reverse-proxy TLS termination, `DEPLOYSHIELD_WEBHOOK_MASTER_KEY` rotation runbooks, spring/node LTS alignment, and complete deployment validation.

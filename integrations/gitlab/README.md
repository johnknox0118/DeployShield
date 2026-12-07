# GitLab CI Source Gate Integration (`TEMPLATE_AVAILABLE`)

> Status: **TEMPLATE_AVAILABLE** — Validated against DeployShield's machine CI API contract (`/api/v1/ci/pipelines/**`). Live GitLab runner connectivity requires a reachable GitLab project and HTTPS DeployShield endpoint.

Store `DEPLOYSHIELD_MACHINE_TOKEN` as a masked and protected CI/CD variable in GitLab Project Settings -> CI/CD -> Variables. Never print tokens or pass them outside masked env vars.

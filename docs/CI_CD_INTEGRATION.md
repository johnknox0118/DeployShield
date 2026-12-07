# CI/CD Integration Guide

DeployShield binds each CI/CD integration strictly to one `(organizationId, projectId)` pair, canonical repository identity (`owner/repo`), configured Git URL, allowed branch/tag patterns (`allowed_git_refs_json`), and allowed deployment environments (`DEVELOPMENT`, `TESTING`, `PRODUCTION`).

## Supported Providers

| Provider | Support Level | Integration Mechanism |
| --- | --- | --- |
| GitHub Actions | **First-Class** | Reusable workflow (`integrations/github-actions/deployshield-source-gate.yml`), signed `push`/`ping` webhooks, shared `deployshield-gate.mjs` CLI |
| GitLab CI | **TEMPLATE_AVAILABLE** | `.gitlab-ci.yml` reusing `integrations/ci-client/deployshield-gate.mjs` + `/api/v1/ci/**` API |
| Jenkins | **TEMPLATE_AVAILABLE** | Declarative `Jenkinsfile` reusing `integrations/ci-client/deployshield-gate.mjs` + Secret text credential |
| Generic CI | API Client | Direct HTTP Bearer integration or Node CLI |

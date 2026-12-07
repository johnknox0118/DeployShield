# GitHub Actions, GitLab CI, and Jenkins Setup Guides

## GitHub Actions (First-Class)

1. Copy `integrations/github-actions/deployshield-source-gate.yml` into `.github/workflows/` and reference it from your repository CI workflow (see `integrations/github-actions/example-ci-security-gate.yml`).
2. Add repository variable `DEPLOYSHIELD_BASE_URL` (HTTPS) and repository secret `DEPLOYSHIELD_MACHINE_TOKEN` (generated once from DeployShield CI/CD UI).
3. Protect `main` and `release/*` branches with GitHub Branch Protection / Rulesets requiring the `Enforce Source Stage Policy Gate` status check and disabling administrator bypass.
4. Keep fork pull requests isolated: never trigger gate jobs containing `secrets.DEPLOYSHIELD_MACHINE_TOKEN` under `pull_request_target`.

## GitLab CI (`TEMPLATE_AVAILABLE`) & Jenkins (`TEMPLATE_AVAILABLE`)

Ready-to-use templates reusing `integrations/ci-client/deployshield-gate.mjs` reside in `integrations/gitlab/.gitlab-ci.yml` and `integrations/jenkins/Jenkinsfile`. Both exit deterministically using exit codes `0` and `10`–`17`.

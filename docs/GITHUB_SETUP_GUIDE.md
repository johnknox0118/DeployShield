# DeployShield — GitHub Repository Setup Guide

This guide covers securely publishing the verified DeployShield repository to a **private** GitHub repository, preserving all phase checkpoints and release tags, configuring CI/CD secrets cleanly, enforcing branch protection, and testing GitHub Actions workflows.

> **Security Rule**: Always use a **private** GitHub repository during deployment staging unless every fixture and configuration has been approved for public release, and never push `.env`, `storage/`, `backups/`, or private signing keys.

---

## 1. Pre-Push Safety Check (Local)

Run these checks in the repository root before attaching any remote:

```bash
git status --short --ignored
git tag --list
```

Verify that:
- `.env`, `storage/`, `backend/storage/`, `backups/`, `backend/target/`, and `scanner-runner/target/` appear only under ignored paths (`!!`) and **never** appear as tracked or staged files.
- Expected checkpoint and release tags are intact (`phase-1-baseline` through `phase-9-checkpoint`, `phase-10-final-release`, `phase-10-verified-release`).

---

## 2. Create a Private GitHub Repository

### Option A: GitHub Web UI
1. Sign in to GitHub and select **New repository**.
2. Name the repository (for example, `deployshield-platform`).
3. Select **Private** visibility.
4. Leave **Add a README file**, **.gitignore**, and **license** unchecked (the repository already contains complete commit history).
5. Click **Create repository**.

### Option B: GitHub CLI (`gh`)
```bash
gh repo create deployshield-platform --private --description "DeployShield: Context-Aware Container Security and Deployment Risk Prevention Platform"
```

---

## 3. Add Remote and Push Branch + Tags

Inspect remotes first (should be empty before setup):

```bash
git remote -v
```

Attach `origin` and push `main` together with all development checkpoint and release tags:

```bash
git remote add origin https://github.com/<your-username>/deployshield-platform.git
git branch -M main
git push -u origin main
git push origin --tags
```

### Confirm Secrets & Ignored Artifacts Were Not Pushed

Verify in the GitHub repository UI or via `git ls-tree`:
- Root `.env`, `storage/`, `backups/`, `*.dump`, and `*.key` files do **not** exist in the remote repository tree.
- Only `.env.example` placeholder configuration is tracked.

---

## 4. Configure GitHub Repository Variables & Secrets

DeployShield CI/CD workflows never store tokens or URLs inside YAML files. Configure them under **GitHub Repository -> Settings -> Secrets and variables -> Actions**:

| Kind | Name | Value / Source |
|---|---|---|
| **Variable** (`vars`) | `DEPLOYSHIELD_BASE_URL` | Public HTTPS URL of your deployed DeployShield backend/proxy (e.g., `https://security.example.com`) — **no trailing slash**, HTTPS required (`http://` is blocked by default in `deployshield-gate.mjs`). |
| **Secret** (`secrets`) | `DEPLOYSHIELD_MACHINE_TOKEN` | One-time scoped `dsp_m_dsc_*` machine bearer token generated in DeployShield (`/app/cicd` -> CI Integrations -> Credentials). Never commit or echo this value. |

Optional if enabling incoming GitHub webhook triggers into DeployShield:
- Configure a repository webhook pointing to `https://<your-deployshield-host>/api/v1/webhooks/github/{integrationId}` (`application/json`, `push` + `pull_request` events) using the webhook secret configured in DeployShield (encrypted at rest via `DEPLOYSHIELD_WEBHOOK_MASTER_KEY`).

---

## 5. Configure Branch Protection & Rulesets

Under **GitHub Repository -> Settings -> Branches** (or **Rules -> Rulesets**):
1. Target branches: `main` and `release/*`.
2. Enable **Require a pull request before merging** (at least 1 approving reviewer where team review applies).
3. Enable **Require status checks to pass before merging**:
   - Require branches to be up to date before merging.
   - Add the DeployShield gate status check once run (e.g., `Enforce Source Stage Policy Gate` / `Stage 1 - Source Security Gate (SOURCE_STAGE_ONLY)`).
4. **Disable "Do not allow bypassing the above settings" exemptions** (do not allow administrators to bypass required checks on production branches).
5. Block force pushes and branch deletions on `main` and `release/*`.

---

## 6. Activate & Test GitHub Actions Workflows

The repository provides hardened GitHub Actions reference workflows in [integrations/github-actions/](../integrations/github-actions/):
- [deployshield-source-gate.yml](../integrations/github-actions/deployshield-source-gate.yml) — Reusable fail-closed Phase 9 source gate (`workflow_call`).
- [example-ci-security-gate.yml](../integrations/github-actions/example-ci-security-gate.yml) — Caller workflow enforcing source gate before continuation.
- [deployshield-full-lifecycle.yml](../integrations/github-actions/deployshield-full-lifecycle.yml) — Full Phase 10 pipeline (Source Gate -> Build & Cosign Sign OCI image to GHCR -> `ARTIFACT_DEPLOYMENT` Gate -> Kubernetes digest deployment notice).

### Activation Steps (Once Cloud HTTPS DeployShield Is Live)
1. Copy the desired workflow(s) from `integrations/github-actions/` into `.github/workflows/` on a feature branch:
   ```bash
   mkdir -p .github/workflows
   cp integrations/github-actions/deployshield-source-gate.yml .github/workflows/
   cp integrations/github-actions/example-ci-security-gate.yml .github/workflows/
   ```
   *(Or copy `deployshield-full-lifecycle.yml` for full container build + GHCR + Cosign testing.)*
2. Verify `DEPLOYSHIELD_BASE_URL` (HTTPS) and `DEPLOYSHIELD_MACHINE_TOKEN` (`dsp_m_dsc_*`) are set in GitHub Actions settings, and register the matching GitHub repository/integration inside your live DeployShield instance.
3. Push the branch or trigger `workflow_dispatch` in **Actions**:
   - **PASS check**: Confirm `deployshield-gate.mjs` exits `0`, prints `authorizationScope=SOURCE_STAGE_ONLY` (or `ARTIFACT_DEPLOYMENT` in Stage 2), and uploads the redacted gate artifact (`deployshield-gate-result.json`).
   - **BLOCK / fail-closed check**: Introduce a failing policy violation on a test branch (e.g., plaintext fixture secret or root `Dockerfile`), confirm `deployshield-gate.mjs` exits `10` (`BLOCK`), downstream jobs remain skipped, and the pull request cannot merge under branch protection.
4. For fork pull requests, confirm `if: github.event.pull_request == null || github.event.pull_request.head.repo.full_name == github.repository` prevents untrusted fork PRs from accessing secrets.

# GitHub Actions Source Security Gate Integration

`deployshield-source-gate.yml` is the first-class Phase 9 reference integration connecting GitHub Actions to DeployShield's source-stage enforcement engine (`SOURCE_STAGE_ONLY`).

## Security Controls Applied

1. **Least GitHub Permissions**: Workflow runs with `permissions: contents: read`.
2. **Fork PR Secret Isolation**: Skips token-authenticated gate jobs on external fork PRs (`github.event.pull_request.head.repo.full_name == github.repository`). Do **not** use `pull_request_target` with secrets.
3. **No Shell Injection**: Untrusted Git metadata (`github.ref`, etc.) is bound via `env:` variables rather than direct `${{ ... }}` interpolation in `run:` scripts.
4. **Fail-Closed Gate Continuation**: Downstream jobs must require `needs.deployshield-source-gate.result == 'success'` AND `gate-decision == 'PASS'` AND `authorization-scope == 'SOURCE_STAGE_ONLY'`.
5. **Branch Protection & Admin Bypass Caveat**: Configure GitHub Branch Protection / Rulesets to require the `Enforce Source Stage Policy Gate` status check before merging to `main` or `release/*`, and disable administrator bypass on production branches.

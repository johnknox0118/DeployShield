# DeployShield CI Gate Client (`deployshield-gate`)

Zero-dependency fail-closed Node CLI used by GitHub Actions, GitLab CI, and Jenkins pipelines to enforce DeployShield source-stage security gates (`SOURCE_STAGE_ONLY`).

## Environment Variables

- `DEPLOYSHIELD_MACHINE_TOKEN` (required): Scoped opaque machine token (`dsp_m_dsc_...`). Never pass tokens via CLI flags.
- `DEPLOYSHIELD_BASE_URL` (optional fallback for `--base-url`): HTTPS URL of the DeployShield backend.

## Deterministic Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Authoritative `PASS`, `validityState=VALID`, `continuationAllowed=true`, `authorizationScope=SOURCE_STAGE_ONLY` |
| `10` | Policy gate returned `BLOCK` |
| `11` | Policy gate returned `REVIEW_REQUIRED` (manual security reviewer approval required) |
| `12` | Decision stale/expired/invalidated, integration disabled, or repository/branch/commit/env mismatch |
| `13` | Machine credential missing, expired, revoked, or lacking scope (`401`/`403`) |
| `14` | Pipeline execution or scan failed/cancelled or source unverified |
| `15` | Execution or HTTP timeout |
| `16` | DeployShield backend unreachable / `5xx` / plaintext HTTP rejected |
| `17` | Invalid client configuration or malformed response schema |

## Running Tests

```bash
node ./test-client.mjs
```

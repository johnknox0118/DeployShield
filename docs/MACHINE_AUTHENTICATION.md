# Scoped Machine Authentication (`dsp_m_dsc_*`)

## Credential Model

- **Generation**: `MachineTokenHasher` generates 64 bits of public credential ID (`dsc_<hex>`) + 256 bits of `SecureRandom` secret entropy formatted as `dsp_m_dsc_<id>_<base64url>`.
- **Storage**: PostgreSQL `ci_integration_credentials` persists only the versioned salted SHA-256 digest (`token_hash`). Plaintext tokens are returned once in `GeneratedCredentialResponseDto` and never stored.
- **Scopes**: `pipeline:trigger`, `pipeline:read`, `pipeline:cancel`, `gate:read`.
- **Expiration & Revocation**: Every credential carries a mandatory `expires_at` capped by `deployshield.integration.max-credential-lifetime-days` (default max 365 days, default lifetime 90 days). Revocation (`POST .../revoke`) or rotation (`POST .../rotate`) immediately sets `status = REVOKED`, causing `MachineAuthenticationFilter` to return `401 Unauthorized` on subsequent calls.
- **Channel Isolation**: Browser sessions (`DS_SESSION`) are denied (`401`) on `/api/v1/ci/**`, and machine bearer tokens are denied (`401`) on browser `/api/v1/**` endpoints. Tokens in URL query strings are strictly rejected.

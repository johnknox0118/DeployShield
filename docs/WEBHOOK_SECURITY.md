# Webhook Security Model

GitHub webhooks target `POST /api/v1/webhooks/github/{integrationId}`.

## Defense-in-Depth Checks

1. **Bounded Raw Read**: `WebhookController` reads up to `deployshield.integration.max-webhook-payload-bytes` bytes (default 256 KiB) BEFORE signature checks or JSON deserialization, returning `413 Payload Too Large` on oversized inputs.
2. **AES-256-GCM Secret Storage**: Shared secrets are encrypted at rest in `ci_webhook_configs.encrypted_secret` using 96-bit random IVs and 128-bit authentication tags via `WebhookSecretCryptoService` (keyed by `DEPLOYSHIELD_WEBHOOK_MASTER_KEY`).
3. **Constant-Time Raw-Byte HMAC-SHA256**: `WebhookSignatureVerifier` validates `X-Hub-Signature-256` (`sha256=<64-hex>`) using `MessageDigest.isEqual` over raw wire bytes before parsing JSON.
4. **Durable Replay Protection**: `ci_webhook_deliveries` enforces `(integration_id, provider_delivery_id)` uniqueness; duplicate `X-GitHub-Delivery` IDs return `DUPLICATE_IGNORED` without re-triggering scans.
5. **Untrusted Metadata Rejection**: Only `ping` and `push` events matching configured `canonical_repo_identity`, non-zero commit SHA, and allowlisted Git refs are processed. Clone URLs in webhook payloads are ignored in favor of server-configured `repository_url`.

# Intelligence Provider Contract

## Supported Providers

| Provider Key | Feed / API | Authentication | Attribution | Caching Strategy |
| :--- | :--- | :--- | :--- | :--- |
| `TRIVY` | Trivy Offline Vulnerability DB (via `scanner-runner`) | None (offline mount) | Aqua Security Trivy | Local `trivy.db` cache |
| `CISA_KEV` | CISA Known Exploited Vulnerabilities JSON | Public HTTPS feed | CISA KEV Catalog | Atomic file `cisa-kev.json` + PostgreSQL `kev_catalog_entries` |
| `FIRST_EPSS` | FIRST.org EPSS v1 API (`?cve=...&envelope=true`) | Public HTTPS API | FIRST.org EPSS | Atomic file `first-epss-latest.json` + PostgreSQL `vulnerability_metadata` |
| `NVD` | NIST NVD REST API v2.0 (`?cveId=...`) | Optional `DEPLOYSHIELD_NVD_API_KEY` header | NIST NVD | Per-CVE atomic cache + PostgreSQL `vulnerability_metadata` |
| `OSV` | OSV.dev Vulnerability REST API (`/v1/vulns/{id}`) | Public HTTPS API | OSV.dev (CC-BY 4.0) | Per-ID atomic cache + PostgreSQL `vulnerability_metadata` & `vulnerability_aliases` |

## HTTP Hardening (`IntelligenceHttpClient`)

- **HTTPS Enforcement**: Rejects plaintext `http://` and non-HTTP schemes unless `allowInsecureTestUrls=true` (unit tests only).
- **SSRF & Redirect Protection**: Rejects loopback, link-local (`169.254.x.x`), private RFC1918, multicast, and wildcard addresses on initial targets and up to `MAX_REDIRECTS = 2` redirect hops (`HttpClient.Redirect.NEVER`).
- **Response Size & Timeout Bounds**: Fixed connect/read timeout (`15s` default) and bounded stream reader (`25 MB` default cap).
- **Rate Limits & Retries**: Honors HTTP `429 Retry-After` and retries transient `502`/`503`/`504` responses with bounded exponential backoff (`maxRetries=3`). No unconfigured arbitrary hosts are allowed.

## Freshness Semantics

- `FRESH`: Last successful retrieval within `deployshield.intelligence.stale-threshold-hours` (default `24h`).
- `STALE`: Cached/persisted record older than threshold or latest sync failed after prior success.
- `UNAVAILABLE`: Never successfully populated or unavailable for the queried finding type.

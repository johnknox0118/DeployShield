# Finding Normalization, Deduplication & Secret Redaction

## 1. Normalized Schema (`findings`)

All findings from Trivy (`vuln`, `misconfig`, `secret`) and `deployshield-static-rules` normalize into a single PostgreSQL schema preserving original provenance:
- Severities: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` (mapping `NEGLIGIBLE`/`INFORMATIONAL` -> `INFO`), and `UNKNOWN` (plus raw `originalSeverity`).
- Context scores (`contextScore`) remain `null` in Phase 3 so scanner severities are never conflated with contextual risk intelligence (Phase 4).
- Unavailable metadata (such as missing `FixedVersion` or line numbers) remains `null` rather than invented.

## 2. Deterministic Fingerprints & Conservative Deduplication

Each candidate receives a SHA-256 `fingerprint`:
- **Vulnerabilities**: `VULN|<sourceId>|<normalizedFilePath>|<vulnId>|<packageName>|<installedVersion>` — preserves distinct affected packages even when sharing the same CVE.
- **Secrets**: `SECRET|<sourceId>|<normalizedFilePath>|<ruleId>|<lineStart>`.
- **Misconfigurations**: Maps proven 1:1 equivalent rules (`AVD-DS-0002` <-> `DS-DOCKER-001/002`, `AVD-DS-0001` <-> `DS-DOCKER-003`, `AVD-DS-0005` <-> `DS-DOCKER-004`, `AVD-KSV-0017` <-> `DS-K8S-001`, `AVD-KSV-0012` <-> `DS-K8S-002`, `AVD-KSV-0001` <-> `DS-K8S-003`, `AVD-KSV-0009/0010` <-> `DS-K8S-004`, `AVD-KSV-0014` <-> `DS-K8S-008`) to canonical condition keys while keeping non-equivalent checks separate with clear scanner provenance (`confidenceNote`).

## 3. Secret Redaction Policy (`SecretRedactor`)

- Raw Trivy `Secrets[].Match` and `Secrets[].Code` fields are discarded inside `TrivyReportParser` and replaced with rule + file/line location notices.
- Dockerfile `DS-DOCKER-007` and text evidence pass through `SecretRedactor.redactText(...)` to strip credentials from key-value pairs, URLs, Bearer headers, PEM blocks, and prefixed tokens (`AKIA`, `ghp_`, `glpat-`, `sk-`, `xox*`) **before database persistence, logs, or SSE payloads**.

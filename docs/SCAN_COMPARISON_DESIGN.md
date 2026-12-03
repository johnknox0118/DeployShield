# Deterministic Scan Comparison Design (Phase 4)

## Purpose

`ScanComparisonService` (`GET /api/v1/projects/{projectId}/scans/compare?baselineScanId=...&targetScanId=...`) compares any two distinct same-project scans within the same tenant organization and caches audit snapshots in `scan_comparisons`.

## Comparison Identity (`FindingNormalizerAndDeduplicator.computeComparisonKey`)

Findings use a source-revision-independent `comparison_key` (distinct from single-upload `fingerprint` that incorporates `sourceId`):

- **Vulnerabilities**: `vuln:{type}:{normalizedPackageOrPurlName}:{cveOrRuleId}:{normalizedResourceOrFilePath}`
- **Static / Secret Findings**: `static:{type}:{ruleIdOrPolicy}:{normalizedFilePath}:{lineStart}`

Using `comparison_key` allows accurate cross-upload/cross-revision tracking when a new ZIP or commit changes `source_id`.

## Epistemic Integrity & Limitations Guards

- **No Longer Detected != Verified Fixed**: Absent findings in `targetScan` are classified strictly under `noLongerDetected` with an explicit note clarifying that absence may stem from remediation, source file removal, or scan scope changes.
- **Failed / Incomplete Scans**: If either `baselineScan` or `targetScan` did not reach `COMPLETED`, OR if `scannersCsv` differs between runs, `comparisonIncomplete` is set `true` and clear warnings appear in `limitations[]`.
- **Metadata & Component Diffs**: Compares scanner versions, Trivy DB snapshots, source SHA-256 digests, severity/package-version mutations (`changedFindings`), and SBOM package diffs (`addedComponents`, `removedComponents`, `updatedComponents`).

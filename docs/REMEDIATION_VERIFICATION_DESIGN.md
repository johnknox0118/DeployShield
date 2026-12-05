# Phase 7 — Remediation Verification Design

`RemediationVerificationService` (`POST /api/v1/remediation-plans/{planId}/verify`) compares a remediation plan's baseline scan against a **distinct subsequent `COMPLETED` scan** (`verification_scan_id`), persisting an immutable audit run in `remediation_verification_runs`.

## Safeguards Against False Positive Resolution Claims
1. **Distinct Completed Scan Required**: Throws `SAME_SCAN_VERIFICATION` if baseline and verification scans match, `NO_SUBSEQUENT_SCAN` if no newer scan exists, or `INCOMPLETE_VERIFICATION_SCAN` if the target scan did not complete cleanly.
2. **Scanner Scope Guard (`scopeCompatible`)**: Verifies the rescan ran the same core analyzers (`Vulnerabilities` / `Misconfigurations`) enabled during baseline scan. If baseline ran Misconfigurations and the rescan skipped it, configuration items are marked **`INCONCLUSIVE`** instead of resolved.
3. **Missing File Integrity Guard (`missingFiles`)**: Compares each action's `affectedFile` against the verification scan's normalized `SourceFile` inventory. If an affected manifest was simply deleted/omitted from upload rather than hardened in place, the item is flagged **`INCONCLUSIVE`**.
4. **External Secret Revocation Guard**: Secret findings that disappear from scanned source files transition to **`MANUAL_VERIFICATION_REQUIRED`** (never auto-`VERIFIED`), documenting that source scrubbing does not revoke externally active API keys.
5. **SBOM Package Confirmation**: Vulnerability upgrades check whether the finding fingerprint/CVE disappeared **and** inspect subsequent CycloneDX `SbomComponent` versions to distinguish full resolution (`VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE`) vs remaining persistent findings (`STILL_DETECTED`) vs unfixed versions (`PARTIALLY_ADDRESSED`).
6. **Projected vs Verified Delta Separation**: Stores both `projectedDeltaRisk` (simulated prior estimate) and `verifiedDeltaRisk` (actual DCRS baseline vs verified rescan difference) side by side.

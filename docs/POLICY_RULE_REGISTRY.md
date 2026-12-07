# Policy Rule Registry (`pr-v1.0`)

`PolicyRuleRegistry` defines the complete deterministic catalog of supported typed policy rules in Phase 8. Unregistered `ruleType` strings and mismatched `(valueType, operator)` pairs are rejected prior to persistence (`400 Bad Request`).

## Supported Categories & Rule Types (31 Registered Rules)

### 1. Vulnerability (`VULNERABILITY`)
- `MAX_CRITICAL_VULNERABILITIES` (`INTEGER`, ops: numeric, default missing: `BLOCK`, exceptionable: `true`)
- `MAX_HIGH_VULNERABILITIES` (`INTEGER`, ops: numeric, default missing: `REVIEW_REQUIRED`, exceptionable: `true`)
- `MAX_CVSS_SCORE` (`DECIMAL`, ops: numeric, default missing: `REVIEW_REQUIRED`, exceptionable: `true`)
- `MAX_EPSS_SCORE` (`DECIMAL`, ops: numeric, requires `EPSS_INTELLIGENCE`, preserves missing EPSS as `UNKNOWN`)
- `BLOCK_CISA_KEV_VULNERABILITIES` (`BOOLEAN`, ops: `EQ/NEQ`, requires `KEV_INTELLIGENCE`, threshold `false` prohibits KEV hits)
- `BLOCK_FIXABLE_HIGH_CRITICAL_VULNS` (`BOOLEAN`, targets open Critical/High CVEs with non-blank `fixedVersion`)
- `DISALLOW_VULNERABLE_PACKAGE` (`STRING_LIST`, ops: `CONTAINS/NOT_CONTAINS`, up to 25 package items)
- `MAX_UNRESOLVED_MANDATORY_FINDINGS` (`INTEGER`, open Critical/High findings across scan)

### 2. Configuration (`CONFIGURATION`)
Evaluates normalized Trivy & 27 custom static rules cleanly (`thresholdValue: false` prohibits declaration):
- `BLOCK_PRIVILEGED_CONTAINER` (**non-exceptionable**)
- `BLOCK_ROOT_EXECUTION`
- `BLOCK_PRIVILEGE_ESCALATION`
- `BLOCK_EXCESSIVE_CAPABILITIES`
- `BLOCK_HOST_NETWORKING`
- `BLOCK_SENSITIVE_HOST_MOUNT` (**non-exceptionable**)
- `BLOCK_DOCKER_SOCKET_MOUNT` (**non-exceptionable**)
- `DISALLOW_UNNECESSARY_EXPOSURE`

### 3. Secrets (`SECRET`)
- `BLOCK_CONFIRMED_SECRETS` (`BOOLEAN`, **non-exceptionable**, all violation summaries pass through `SecretRedactor`)
- `REVIEW_UNCERTAIN_SECRETS` (`BOOLEAN`, **non-exceptionable**, requires external credential rotation confirmation)

### 4. Supply Chain (`SUPPLY_CHAIN`)
- `REQUIRE_SBOM_ARTIFACT` (`BOOLEAN`, **non-exceptionable**, verifies CycloneDX artifact persistence)
- `REQUIRE_COMPLETE_DEPENDENCY_GRAPH` (`BOOLEAN`, flags partial/incomplete transitive dependency DAGs)
- `DISALLOW_COMPONENT_NAME` (`STRING_LIST`, blocks disallowed SBOM component names)

### 5. Contextual Risk (`CONTEXTUAL_RISK`)
- `MAX_PROJECT_DCRS_SCORE` (`DECIMAL`, evaluates DCRS v1.0 `[0, 100]` project risk index)
- `MAX_FINDING_DCRS_UPPER_BOUND` (`DECIMAL`, evaluates conservative upper uncertainty bound across open findings)
- `MIN_RISK_EVIDENCE_COVERAGE` (`DECIMAL`, minimum average contextual evidence coverage `%`)

### 6. Security Graph (`SECURITY_GRAPH`)
- `MAX_POTENTIAL_PATH_PRIORITY` (`DECIMAL`, bounded static graph path priority `pp-v1.0`)
- `BLOCK_EXPOSED_VULN_WORKLOAD_PATH` (`BOOLEAN`, flags ingress/exposure-to-vulnerability-or-privilege static topology paths; preserves truncated snapshots as `UNKNOWN`)
- `REQUIRE_COMPLETE_SECURITY_GRAPH` (`BOOLEAN`, requires `COMPLETE_WITHIN_SUPPORTED_SCOPE` without traversal truncation)

### 7. Evidence Freshness (`FRESHNESS`)
- `REQUIRE_COMPLETED_SCAN` (`BOOLEAN`, **non-exceptionable**, requires `COMPLETED` scan lifecycle state)
- `MAX_SCAN_AGE_HOURS` (`INTEGER`, compares `scan.completedAt` against injectable UTC `Clock`)
- `REQUIRE_SCANNER_SUCCESS` (`BOOLEAN`, **non-exceptionable**, requires Vulnerabilities, Misconfigurations, Secrets, and SBOM core analyzers)
- `REQUIRE_RISK_ASSESSMENT` (`BOOLEAN`, **non-exceptionable**, requires compatible Phase 5 DCRS run bound to scan)
- `REQUIRE_GRAPH_SNAPSHOT` (`BOOLEAN`, requires compatible Phase 6 security graph snapshot bound to scan)

*(Note: `PolicyValidationService` additionally checks against 31 catalog entries with 50 max rules per policy version and 64 KB payload ceiling.)*

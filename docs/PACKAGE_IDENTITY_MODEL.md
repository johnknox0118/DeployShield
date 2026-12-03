# Package Identity & Vulnerability Correlation Model

## Package Identity Normalization (`PackageIdentityService`)

Every persisted SBOM component maps to a global normalized record in `package_identities` (`canonical_key` unique constraint):

- **PURL-First Resolution**: Parses standard Package URLs (`pkg:<type>/<namespace>/<name>@<version>?<qualifiers>`) across `maven`, `npm`, `pypi`, `golang`, `nuget`, `apk`, `deb`, `rpm`, and container ecosystems.
- **Strict Ecosystem Isolation**: Canonical keys strictly encode `ecosystem | normalized_namespace | normalized_name | version`. Identically named packages across ecosystems (e.g., `pkg:npm/yaml` vs `pkg:pypi/yaml`) **never** merge.
- **Ecosystem Rules**:
  - `pypi`: PEP-503 normalization (`_`, `.` -> `-`, lowercase).
  - `maven`: Preserves `groupId:artifactId`.
  - `npm`: Decodes URL-encoded scopes (e.g. `%40scope/pkg` -> `@scope/pkg`).
- **Confidence Labels**:
  - `EXACT_PURL`: Normalized from valid versioned PURL.
  - `EXACT_COORDINATE`: Normalized from ecosystem + group/name + version without PURL.
  - `INCOMPLETE`: Missing ecosystem or `"unknown"` version.

## Vulnerability Correlation (`VulnerabilityCorrelationService`)

Links persisted `VULNERABILITY` findings onto `sbom_components` (`component_vulnerabilities`) without guesswork:

1. **`PURL` (`HIGH`)**: Exact normalized PURL match (stripping qualifiers).
2. **`COORDINATE` (`MEDIUM`/`HIGH`)**: Exact normalized `ecosystem + name + version` match.
3. **Unmatched / Ambiguous Preservation**: Missing ecosystem coordinates or ambiguous multi-version collisions are never force-matched; they are surfaced explicitly via `unmatchedVulnerabilityCount` on `SbomDto`.

# SBOM Analysis Architecture (Phase 4)

## Capabilities

1. **Multi-Artifact Retention**: Every completed scan with `SBOM` enabled persists a canonical CycloneDX artifact (`sbom_artifacts` with `serial_number`, `tool_metadata_json`, `dependency_edges_count`, `incomplete_graph`, `sha256_digest`) instead of overwriting historical snapshots.
2. **Authorized Download**: `GET /api/v1/projects/{projectId}/sbom/artifacts/{artifactId}/download` streams stored CycloneDX JSON with organization ownership enforcement and safe `Content-Disposition` filename sanitization.
3. **Phase 3 Artifact Backfill**: `SbomService.backfillIfNeeded(...)` safely populates `sbom_dependency_edges`, `package_identities`, and `component_vulnerabilities` on demand from existing Phase 3 stored CycloneDX files.
4. **Filterable Component Explorer**: Server-side specification/query filtering by `search`, `ecosystem`, `version`, `vulnerableOnly`, `license`, and `dependencyType` (`direct`, `transitive`, `unknown`) with `X-Total-Count` pagination.
5. **Component Detail Inspector**: `GET /api/v1/projects/{projectId}/components/{componentId}` exposes PURL, CPE, BOM ref, supplier, hashes, external references, shortest acyclic path from root, and correlated findings (`component_vulnerabilities` with `match_method`, `match_confidence`, `fix_state`).
6. **License Inventory & Neutrality**: `GET /api/v1/projects/{projectId}/licenses` reports license distribution, `unknownLicenseCount`, and explicit `policyDisclaimer` clarifying that extracted license strings do not constitute legal compliance determinations.

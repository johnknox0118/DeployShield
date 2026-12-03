-- DeployShield Phase 4: Vulnerability Intelligence, SBOM Component Identity, Dependency Graph, Scan Comparison & Finding Review

-- 1. Globally shared public vulnerability intelligence tables (zero tenant/private data)
CREATE TABLE vulnerability_metadata (
    id UUID PRIMARY KEY,
    cve_id VARCHAR(64) NOT NULL,
    provider VARCHAR(32) NOT NULL,
    external_id VARCHAR(120) NOT NULL,
    title VARCHAR(300),
    description TEXT,
    vuln_status VARCHAR(40),
    cvss_version VARCHAR(16),
    cvss_base_score NUMERIC(4,1),
    cvss_vector VARCHAR(160),
    cvss_authority VARCHAR(80),
    external_severity VARCHAR(24),
    cwe_ids_json TEXT,
    reference_urls_json TEXT,
    affected_ranges_json TEXT,
    fixed_versions_json TEXT,
    kev_listed BOOLEAN NOT NULL DEFAULT FALSE,
    kev_vendor VARCHAR(160),
    kev_product VARCHAR(160),
    kev_vulnerability_name VARCHAR(255),
    kev_date_added DATE,
    kev_required_action TEXT,
    kev_due_date DATE,
    kev_ransomware_use VARCHAR(40),
    kev_notes TEXT,
    epss_score NUMERIC(10,9),
    epss_percentile NUMERIC(10,9),
    epss_date DATE,
    published_at TIMESTAMPTZ,
    last_modified_at TIMESTAMPTZ,
    retrieved_at TIMESTAMPTZ NOT NULL,
    freshness_status VARCHAR(24) NOT NULL,
    source_reference VARCHAR(512),
    provider_version VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_vuln_meta_cve_provider UNIQUE (cve_id, provider),
    CONSTRAINT chk_vuln_meta_freshness CHECK (freshness_status IN ('FRESH', 'STALE', 'UNAVAILABLE')),
    CONSTRAINT chk_vuln_meta_epss CHECK (epss_score IS NULL OR (epss_score >= 0 AND epss_score <= 1)),
    CONSTRAINT chk_vuln_meta_percentile CHECK (epss_percentile IS NULL OR (epss_percentile >= 0 AND epss_percentile <= 1))
);
CREATE INDEX idx_vuln_meta_cve ON vulnerability_metadata(cve_id);
CREATE INDEX idx_vuln_meta_kev ON vulnerability_metadata(kev_listed) WHERE kev_listed = TRUE;

CREATE TABLE vulnerability_aliases (
    id UUID PRIMARY KEY,
    canonical_id VARCHAR(64) NOT NULL,
    alias_id VARCHAR(64) NOT NULL,
    provider VARCHAR(32) NOT NULL,
    retrieved_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_vuln_alias UNIQUE (canonical_id, alias_id, provider)
);
CREATE INDEX idx_vuln_alias_alias ON vulnerability_aliases(alias_id);

CREATE TABLE kev_catalog_entries (
    cve_id VARCHAR(64) PRIMARY KEY,
    vendor_project VARCHAR(160) NOT NULL,
    product VARCHAR(160) NOT NULL,
    vulnerability_name VARCHAR(255) NOT NULL,
    date_added DATE NOT NULL,
    short_description TEXT,
    required_action TEXT,
    due_date DATE,
    known_ransomware_campaign_use VARCHAR(40),
    notes TEXT,
    catalog_version VARCHAR(64),
    date_released TIMESTAMPTZ,
    retrieved_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE intelligence_provider_status (
    id UUID PRIMARY KEY,
    provider_key VARCHAR(32) NOT NULL,
    display_name VARCHAR(80) NOT NULL,
    available BOOLEAN NOT NULL DEFAULT FALSE,
    freshness_status VARCHAR(24) NOT NULL DEFAULT 'UNAVAILABLE',
    provider_version VARCHAR(64),
    last_sync_started_at TIMESTAMPTZ,
    last_sync_succeeded_at TIMESTAMPTZ,
    last_error VARCHAR(300),
    record_count BIGINT NOT NULL DEFAULT 0,
    attribution_notice VARCHAR(300),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_intel_provider_key UNIQUE (provider_key),
    CONSTRAINT chk_intel_freshness CHECK (freshness_status IN ('FRESH', 'STALE', 'UNAVAILABLE'))
);

CREATE TABLE intelligence_sync_history (
    id UUID PRIMARY KEY,
    provider_key VARCHAR(32) NOT NULL,
    trigger_type VARCHAR(24) NOT NULL,
    status VARCHAR(24) NOT NULL,
    records_updated INTEGER NOT NULL DEFAULT 0,
    duration_ms BIGINT,
    error_message VARCHAR(300),
    triggered_by_user_id UUID,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    CONSTRAINT chk_sync_trigger CHECK (trigger_type IN ('MANUAL_ADMIN', 'SCHEDULED', 'BOOTSTRAP_CACHE', 'SCAN_ENRICH')),
    CONSTRAINT chk_sync_status CHECK (status IN ('SUCCESS', 'FAILED', 'PARTIAL', 'SKIPPED'))
);
CREATE INDEX idx_intel_sync_provider_started ON intelligence_sync_history(provider_key, started_at DESC);

-- 2. Extend findings for review states, cross-scan comparison identity & advisory enrichment snapshots
ALTER TABLE findings
    DROP CONSTRAINT chk_findings_status,
    ADD COLUMN comparison_key VARCHAR(64),
    ADD COLUMN purl VARCHAR(512),
    ADD COLUMN affected_version_range VARCHAR(255),
    ADD COLUMN cvss_version VARCHAR(16),
    ADD COLUMN cvss_base_score NUMERIC(4,1),
    ADD COLUMN cvss_vector VARCHAR(160),
    ADD COLUMN cvss_authority VARCHAR(80),
    ADD COLUMN cwe_ids_json TEXT,
    ADD COLUMN vuln_aliases_json TEXT,
    ADD COLUMN fix_state VARCHAR(32),
    ADD COLUMN advisory_status VARCHAR(32);

ALTER TABLE findings
    ADD CONSTRAINT chk_findings_status CHECK (status IN ('OPEN', 'UNDER_REVIEW', 'REVIEWED', 'ACCEPTED', 'RESOLVED', 'FALSE_POSITIVE'));

CREATE INDEX idx_findings_project_compkey ON findings(project_id, comparison_key);
CREATE INDEX idx_findings_cve ON findings(cve);

CREATE TABLE finding_review_history (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    reviewer_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    reviewer_email VARCHAR(160) NOT NULL,
    from_status VARCHAR(24) NOT NULL,
    to_status VARCHAR(24) NOT NULL,
    justification TEXT NOT NULL,
    scope VARCHAR(64),
    expires_at TIMESTAMPTZ,
    reviewed_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_finding_review_finding ON finding_review_history(finding_id, reviewed_at DESC);

-- 3. Package identities, CycloneDX artifact metadata, dependency graph edges & vulnerability mappings
CREATE TABLE package_identities (
    id UUID PRIMARY KEY,
    canonical_key VARCHAR(512) NOT NULL,
    purl VARCHAR(512),
    ecosystem VARCHAR(64) NOT NULL,
    namespace_name VARCHAR(180),
    package_name VARCHAR(255) NOT NULL,
    package_version VARCHAR(120) NOT NULL,
    qualifiers_json TEXT,
    identity_confidence VARCHAR(24) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_package_identities_canonical UNIQUE (canonical_key),
    CONSTRAINT chk_pkg_identity_conf CHECK (identity_confidence IN ('EXACT_PURL', 'EXACT_COORDINATE', 'INCOMPLETE'))
);
CREATE INDEX idx_pkg_identity_eco_name ON package_identities(ecosystem, package_name);

ALTER TABLE sbom_artifacts
    ADD COLUMN serial_number VARCHAR(120),
    ADD COLUMN tool_metadata_json TEXT,
    ADD COLUMN dependency_edges_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN incomplete_graph BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN metadata_backfilled_at TIMESTAMPTZ;

ALTER TABLE sbom_components
    DROP CONSTRAINT chk_sbom_dep_type,
    ADD COLUMN organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    ADD COLUMN package_identity_id UUID REFERENCES package_identities(id) ON DELETE SET NULL,
    ADD COLUMN bom_ref VARCHAR(512),
    ADD COLUMN purl VARCHAR(512),
    ADD COLUMN cpe VARCHAR(255),
    ADD COLUMN component_type VARCHAR(40),
    ADD COLUMN group_name VARCHAR(180),
    ADD COLUMN supplier VARCHAR(180),
    ADD COLUMN hashes_json TEXT,
    ADD COLUMN external_refs_json TEXT,
    ADD COLUMN license_expression VARCHAR(255),
    ADD COLUMN license_source VARCHAR(48),
    ADD COLUMN relationship_confidence VARCHAR(24) NOT NULL DEFAULT 'UNKNOWN',
    ADD COLUMN dependency_depth INTEGER,
    ADD COLUMN source_location VARCHAR(255);

UPDATE sbom_components sc
SET organization_id = p.organization_id
FROM projects p
WHERE sc.project_id = p.id AND sc.organization_id IS NULL;

ALTER TABLE sbom_components
    ALTER COLUMN organization_id SET NOT NULL,
    ADD CONSTRAINT chk_sbom_dep_type CHECK (dependency_type IN ('DIRECT', 'TRANSITIVE', 'UNKNOWN'));

CREATE INDEX idx_sbom_comp_org_proj_scan ON sbom_components(organization_id, project_id, scan_id);
CREATE INDEX idx_sbom_comp_purl ON sbom_components(purl);

CREATE TABLE sbom_dependency_edges (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source_ref VARCHAR(512) NOT NULL,
    target_ref VARCHAR(512) NOT NULL,
    relationship_type VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_sbom_edge_scan UNIQUE (scan_id, source_ref, target_ref),
    CONSTRAINT chk_sbom_edge_rel CHECK (relationship_type IN ('ROOT_DEPENDS_ON', 'DEPENDS_ON'))
);
CREATE INDEX idx_sbom_edges_scan ON sbom_dependency_edges(scan_id);

CREATE TABLE component_vulnerabilities (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    sbom_component_id UUID NOT NULL REFERENCES sbom_components(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    match_method VARCHAR(32) NOT NULL,
    match_confidence VARCHAR(24) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_comp_vuln_pair UNIQUE (sbom_component_id, finding_id),
    CONSTRAINT chk_comp_vuln_method CHECK (match_method IN ('PURL', 'COORDINATE_BOM_REF', 'COORDINATE')),
    CONSTRAINT chk_comp_vuln_conf CHECK (match_confidence IN ('EXACT', 'AMBIGUOUS'))
);
CREATE INDEX idx_comp_vuln_scan ON component_vulnerabilities(scan_id);
CREATE INDEX idx_comp_vuln_finding ON component_vulnerabilities(finding_id);

-- 4. Historical scan comparisons
CREATE TABLE scan_comparisons (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    baseline_scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    target_scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    new_findings_count INTEGER NOT NULL,
    resolved_not_detected_count INTEGER NOT NULL,
    persistent_findings_count INTEGER NOT NULL,
    changed_findings_count INTEGER NOT NULL,
    added_components_count INTEGER NOT NULL,
    removed_components_count INTEGER NOT NULL,
    updated_components_count INTEGER NOT NULL,
    summary_json TEXT NOT NULL,
    limitations_json TEXT NOT NULL,
    compared_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_scan_cmp_pair UNIQUE (project_id, baseline_scan_id, target_scan_id)
);
CREATE INDEX idx_scan_cmp_project ON scan_comparisons(project_id, compared_at DESC);

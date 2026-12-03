-- DeployShield Phase 3: Persistent Scan Jobs, Normalized Findings, Scan SSE Events, CycloneDX SBOM Metadata & Scanner Status

ALTER TABLE scans
    ADD COLUMN organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    ADD COLUMN lifecycle_state VARCHAR(24) NOT NULL DEFAULT 'QUEUED',
    ADD COLUMN current_stage VARCHAR(64),
    ADD COLUMN progress_percent INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN queued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN execution_started_at TIMESTAMPTZ,
    ADD COLUMN duration_ms BIGINT,
    ADD COLUMN scanner_version VARCHAR(80),
    ADD COLUMN db_version VARCHAR(120),
    ADD COLUMN db_updated_at TIMESTAMPTZ,
    ADD COLUMN source_sha256 VARCHAR(64),
    ADD COLUMN critical_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN high_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN medium_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN low_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN info_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN error_code VARCHAR(64),
    ADD COLUMN error_message VARCHAR(300),
    ADD COLUMN cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN heartbeat_at TIMESTAMPTZ;

UPDATE scans s
SET organization_id = p.organization_id
FROM projects p
WHERE s.project_id = p.id AND s.organization_id IS NULL;

ALTER TABLE scans
    ALTER COLUMN organization_id SET NOT NULL,
    ADD CONSTRAINT chk_scans_lifecycle CHECK (lifecycle_state IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED', 'TIMED_OUT')),
    ADD CONSTRAINT chk_scans_progress CHECK (progress_percent >= 0 AND progress_percent <= 100);

CREATE INDEX idx_scans_org_started ON scans(organization_id, started_at DESC);
CREATE INDEX idx_scans_lifecycle_heartbeat ON scans(lifecycle_state, heartbeat_at);
CREATE INDEX idx_scans_source_lifecycle ON scans(source_id, lifecycle_state);

ALTER TABLE findings
    DROP CONSTRAINT chk_findings_severity,
    ALTER COLUMN resource TYPE VARCHAR(512),
    ALTER COLUMN installed_version TYPE VARCHAR(160),
    ALTER COLUMN fixed_version TYPE VARCHAR(160),
    ADD COLUMN organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    ADD COLUMN source_id UUID REFERENCES project_sources(id) ON DELETE SET NULL,
    ADD COLUMN scanner_name VARCHAR(64) NOT NULL DEFAULT 'trivy',
    ADD COLUMN scanner_version VARCHAR(64),
    ADD COLUMN rule_id VARCHAR(120),
    ADD COLUMN original_severity VARCHAR(24),
    ADD COLUMN fingerprint VARCHAR(64) NOT NULL DEFAULT '',
    ADD COLUMN reference_urls_json TEXT,
    ADD COLUMN confidence_note VARCHAR(300),
    ADD COLUMN remediation TEXT;

UPDATE findings f
SET organization_id = p.organization_id
FROM projects p
WHERE f.project_id = p.id AND f.organization_id IS NULL;

ALTER TABLE findings
    ALTER COLUMN organization_id SET NOT NULL,
    ADD CONSTRAINT chk_findings_severity CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN'));

CREATE INDEX idx_findings_org_sev_status ON findings(organization_id, status, severity);
CREATE INDEX idx_findings_scan_fingerprint ON findings(scan_id, fingerprint);

ALTER TABLE sbom_components
    ALTER COLUMN name TYPE VARCHAR(255),
    ALTER COLUMN version TYPE VARCHAR(120),
    ALTER COLUMN ecosystem TYPE VARCHAR(64),
    ALTER COLUMN license TYPE VARCHAR(255),
    ALTER COLUMN parent_component TYPE VARCHAR(255);

CREATE TABLE scan_events (
    id UUID PRIMARY KEY,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    sequence_num BIGINT NOT NULL,
    event_type VARCHAR(32) NOT NULL,
    stage VARCHAR(64),
    progress INTEGER,
    message VARCHAR(400),
    finding_id UUID,
    occurred_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_scan_events_seq UNIQUE (scan_id, sequence_num),
    CONSTRAINT chk_scan_events_type CHECK (event_type IN (
        'SCAN_STARTED', 'STAGE_STARTED', 'STAGE_PROGRESS',
        'FINDING_DISCOVERED', 'STAGE_COMPLETED',
        'SCAN_COMPLETED', 'SCAN_FAILED', 'SCAN_CANCELLED'
    ))
);
CREATE INDEX idx_scan_events_scan_seq ON scan_events(scan_id, sequence_num ASC);

CREATE TABLE sbom_artifacts (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    format VARCHAR(32) NOT NULL,
    spec_version VARCHAR(24) NOT NULL,
    component_count INTEGER NOT NULL DEFAULT 0,
    sha256_digest VARCHAR(64) NOT NULL,
    scanner_version VARCHAR(80),
    storage_key VARCHAR(160) NOT NULL,
    generated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_sbom_artifacts_scan UNIQUE (scan_id)
);
CREATE INDEX idx_sbom_artifacts_project_gen ON sbom_artifacts(project_id, generated_at DESC);

CREATE TABLE scanner_status (
    id UUID PRIMARY KEY,
    scanner_key VARCHAR(48) NOT NULL,
    display_name VARCHAR(80) NOT NULL,
    available BOOLEAN NOT NULL DEFAULT FALSE,
    scanner_version VARCHAR(80),
    db_version VARCHAR(120),
    db_updated_at TIMESTAMPTZ,
    last_checked_at TIMESTAMPTZ,
    last_successful_scan_at TIMESTAMPTZ,
    last_error VARCHAR(300),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_scanner_status_key UNIQUE (scanner_key)
);

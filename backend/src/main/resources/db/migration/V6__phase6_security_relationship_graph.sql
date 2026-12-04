-- DeployShield Phase 6: Evidence-Based Security Relationship Graph & Defensive Path Intelligence

CREATE TABLE graph_generation_runs (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    risk_run_id UUID,
    trigger_type VARCHAR(32) NOT NULL,
    status VARCHAR(24) NOT NULL,
    triggered_by_email VARCHAR(254),
    algorithm_version VARCHAR(32) NOT NULL,
    duration_ms BIGINT,
    error_message VARCHAR(300),
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_graph_run_trigger CHECK (trigger_type IN ('INITIAL_SCAN', 'MANUAL_REGENERATE', 'RISK_REASSESS', 'ASSET_CONTEXT_UPDATE')),
    CONSTRAINT chk_graph_run_status CHECK (status IN ('RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED'))
);
CREATE INDEX idx_graph_runs_proj ON graph_generation_runs(project_id, created_at DESC);
CREATE INDEX idx_graph_runs_scan ON graph_generation_runs(scan_id, created_at DESC);

CREATE TABLE security_graph_snapshots (
    id UUID PRIMARY KEY,
    run_id UUID NOT NULL UNIQUE REFERENCES graph_generation_runs(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    risk_run_id UUID,
    source_revision VARCHAR(160),
    algorithm_version VARCHAR(32) NOT NULL,
    path_algorithm_version VARCHAR(32) NOT NULL,
    completeness_status VARCHAR(40) NOT NULL,
    evidence_coverage_percent NUMERIC(5,2) NOT NULL DEFAULT 0.00,
    node_count INTEGER NOT NULL DEFAULT 0,
    edge_count INTEGER NOT NULL DEFAULT 0,
    potential_path_count INTEGER NOT NULL DEFAULT 0,
    ambiguous_edge_count INTEGER NOT NULL DEFAULT 0,
    truncated_traversal BOOLEAN NOT NULL DEFAULT FALSE,
    missing_context_summary_json TEXT,
    failure_reason VARCHAR(300),
    generated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_graph_completeness CHECK (completeness_status IN ('COMPLETE_WITHIN_SUPPORTED_SCOPE', 'PARTIAL', 'INSUFFICIENT_CONTEXT', 'FAILED')),
    CONSTRAINT chk_graph_cov CHECK (evidence_coverage_percent >= 0 AND evidence_coverage_percent <= 100)
);
CREATE INDEX idx_graph_snap_proj ON security_graph_snapshots(project_id, generated_at DESC);
CREATE INDEX idx_graph_snap_scan ON security_graph_snapshots(scan_id, generated_at DESC);

CREATE TABLE security_graph_nodes (
    id UUID PRIMARY KEY,
    snapshot_id UUID NOT NULL REFERENCES security_graph_snapshots(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL,
    stable_key VARCHAR(255) NOT NULL,
    node_type VARCHAR(40) NOT NULL,
    display_label VARCHAR(255) NOT NULL,
    source_reference VARCHAR(512),
    evidence_state VARCHAR(24) NOT NULL,
    risk_level VARCHAR(24) NOT NULL,
    finding_id UUID,
    assessment_id UUID,
    original_severity VARCHAR(24),
    contextual_risk_score NUMERIC(5,2),
    lower_bound_score NUMERIC(5,2),
    upper_bound_score NUMERIC(5,2),
    evidence_coverage_percent NUMERIC(5,2),
    profile_version_label VARCHAR(40),
    dcrs_algorithm_version VARCHAR(32),
    assessed_at TIMESTAMPTZ,
    metadata_json TEXT,
    CONSTRAINT uq_graph_node_stable UNIQUE (snapshot_id, stable_key),
    CONSTRAINT chk_gn_type CHECK (node_type IN (
        'PROJECT', 'SOURCE_REVISION', 'DEPLOYMENT_WORKLOAD', 'CONTAINER', 'CONTAINER_IMAGE',
        'SERVICE', 'INGRESS', 'NETWORK_BOUNDARY', 'SOFTWARE_COMPONENT', 'VULNERABILITY',
        'CONFIGURATION_FINDING', 'SECRET_FINDING', 'SECURITY_CONTROL', 'PRIVILEGE_CONTEXT',
        'HOST_RESOURCE', 'ASSET_CONTEXT', 'POTENTIAL_EXPOSURE', 'UNKNOWN_CONTEXT'
    )),
    CONSTRAINT chk_gn_state CHECK (evidence_state IN ('KNOWN', 'UNKNOWN', 'NOT_APPLICABLE', 'STALE', 'CONFLICTING'))
);
CREATE INDEX idx_gn_snapshot ON security_graph_nodes(snapshot_id, node_type);

CREATE TABLE security_graph_edges (
    id UUID PRIMARY KEY,
    snapshot_id UUID NOT NULL REFERENCES security_graph_snapshots(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL,
    source_node_id UUID NOT NULL REFERENCES security_graph_nodes(id) ON DELETE CASCADE,
    target_node_id UUID NOT NULL REFERENCES security_graph_nodes(id) ON DELETE CASCADE,
    relationship_type VARCHAR(40) NOT NULL,
    traversable BOOLEAN NOT NULL DEFAULT FALSE,
    evidence_reference VARCHAR(512),
    evidence_certainty VARCHAR(24) NOT NULL,
    evidence_timestamp TIMESTAMPTZ NOT NULL,
    derivation_method VARCHAR(64) NOT NULL,
    algorithm_version VARCHAR(32) NOT NULL,
    explanation TEXT NOT NULL,
    canonical_key VARCHAR(320) NOT NULL,
    CONSTRAINT uq_graph_edge_canonical UNIQUE (snapshot_id, canonical_key),
    CONSTRAINT chk_ge_type CHECK (relationship_type IN (
        'CONTAINS', 'DECLARES', 'DEPENDS_ON', 'ASSOCIATED_WITH', 'HAS_FINDING',
        'AFFECTED_BY', 'EXPOSES_SERVICE', 'ROUTES_TO', 'HAS_PRIVILEGE_CONTEXT',
        'MOUNTS_RESOURCE', 'DECLARES_CONTROL', 'POTENTIALLY_MITIGATES',
        'HAS_ASSET_CONTEXT', 'POTENTIALLY_REACHABLE', 'AMBIGUOUS_ASSOCIATION'
    )),
    CONSTRAINT chk_ge_certainty CHECK (evidence_certainty IN ('CONFIRMED', 'POTENTIAL', 'INFERRED_DEFAULT', 'AMBIGUOUS', 'UNKNOWN'))
);
CREATE INDEX idx_ge_snapshot ON security_graph_edges(snapshot_id, relationship_type);

CREATE TABLE security_graph_evidence (
    id UUID PRIMARY KEY,
    snapshot_id UUID NOT NULL REFERENCES security_graph_snapshots(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    node_id UUID,
    edge_id UUID,
    source_file VARCHAR(512),
    line_start INTEGER,
    evidence_kind VARCHAR(64) NOT NULL,
    certainty VARCHAR(24) NOT NULL,
    summary VARCHAR(500) NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_gev_snapshot ON security_graph_evidence(snapshot_id);

CREATE TABLE potential_security_paths (
    id UUID PRIMARY KEY,
    snapshot_id UUID NOT NULL REFERENCES security_graph_snapshots(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL,
    scan_id UUID NOT NULL,
    canonical_path_key VARCHAR(128) NOT NULL,
    title VARCHAR(255) NOT NULL,
    start_node_id UUID NOT NULL REFERENCES security_graph_nodes(id) ON DELETE CASCADE,
    target_node_id UUID NOT NULL REFERENCES security_graph_nodes(id) ON DELETE CASCADE,
    hop_count INTEGER NOT NULL,
    overall_certainty VARCHAR(24) NOT NULL,
    missing_context_json TEXT,
    limitations_note VARCHAR(500) NOT NULL,
    explanation TEXT NOT NULL,
    CONSTRAINT uq_graph_path_canonical UNIQUE (snapshot_id, canonical_path_key)
);
CREATE INDEX idx_gpath_snapshot ON potential_security_paths(snapshot_id);

CREATE TABLE potential_security_path_steps (
    id UUID PRIMARY KEY,
    path_id UUID NOT NULL REFERENCES potential_security_paths(id) ON DELETE CASCADE,
    step_order INTEGER NOT NULL,
    node_id UUID NOT NULL REFERENCES security_graph_nodes(id) ON DELETE CASCADE,
    edge_id UUID REFERENCES security_graph_edges(id) ON DELETE CASCADE,
    step_summary VARCHAR(400) NOT NULL,
    CONSTRAINT uq_gpath_step_order UNIQUE (path_id, step_order)
);
CREATE INDEX idx_gpath_steps ON potential_security_path_steps(path_id, step_order);

CREATE TABLE path_risk_assessments (
    id UUID PRIMARY KEY,
    path_id UUID NOT NULL UNIQUE REFERENCES potential_security_paths(id) ON DELETE CASCADE,
    snapshot_id UUID NOT NULL REFERENCES security_graph_snapshots(id) ON DELETE CASCADE,
    algorithm_version VARCHAR(32) NOT NULL,
    priority_score NUMERIC(5,2) NOT NULL,
    priority_tier VARCHAR(24) NOT NULL,
    max_unique_finding_dcrs NUMERIC(5,2),
    unique_finding_count INTEGER NOT NULL DEFAULT 0,
    kev_finding_count INTEGER NOT NULL DEFAULT 0,
    has_exposure_evidence BOOLEAN NOT NULL DEFAULT FALSE,
    has_privilege_evidence BOOLEAN NOT NULL DEFAULT FALSE,
    asset_criticality_tier VARCHAR(32),
    relationship_coverage_percent NUMERIC(5,2) NOT NULL,
    tie_break_key VARCHAR(160) NOT NULL,
    priority_rationale TEXT NOT NULL,
    CONSTRAINT chk_pra_tier CHECK (priority_tier IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'MINIMAL', 'INSUFFICIENT_CONTEXT'))
);
CREATE INDEX idx_pra_snap_priority ON path_risk_assessments(snapshot_id, priority_score DESC);

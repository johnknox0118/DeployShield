-- DeployShield Phase 5: Context-Aware Risk Intelligence, Profiles, Asset Context & Explainable Assessments

CREATE TABLE risk_scoring_profiles (
    id UUID PRIMARY KEY,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    profile_key VARCHAR(64) NOT NULL,
    name VARCHAR(120) NOT NULL,
    description VARCHAR(500),
    system_baseline BOOLEAN NOT NULL DEFAULT FALSE,
    active_version_id UUID,
    created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX uq_risk_profile_global ON risk_scoring_profiles(profile_key) WHERE organization_id IS NULL;
CREATE UNIQUE INDEX uq_risk_profile_org ON risk_scoring_profiles(organization_id, profile_key) WHERE organization_id IS NOT NULL;

CREATE TABLE risk_profile_versions (
    id UUID PRIMARY KEY,
    profile_id UUID NOT NULL REFERENCES risk_scoring_profiles(id) ON DELETE CASCADE,
    version_number INTEGER NOT NULL,
    version_label VARCHAR(40) NOT NULL,
    algorithm_version VARCHAR(32) NOT NULL,
    weights_json TEXT NOT NULL,
    thresholds_json TEXT NOT NULL,
    category_applicability_json TEXT NOT NULL,
    min_evidence_coverage NUMERIC(5,2) NOT NULL DEFAULT 30.00,
    is_active BOOLEAN NOT NULL DEFAULT FALSE,
    immutable_baseline BOOLEAN NOT NULL DEFAULT FALSE,
    created_by_email VARCHAR(254),
    change_note VARCHAR(300),
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_risk_profile_version UNIQUE (profile_id, version_number)
);
CREATE INDEX idx_risk_profile_ver_active ON risk_profile_versions(profile_id, is_active);

CREATE TABLE asset_contexts (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL UNIQUE REFERENCES projects(id) ON DELETE CASCADE,
    environment_tier VARCHAR(24),
    business_criticality VARCHAR(24),
    data_sensitivity VARCHAR(24),
    service_importance VARCHAR(24),
    configured_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    configured_by_email VARCHAR(254),
    justification VARCHAR(500),
    configured_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_asset_env_tier CHECK (environment_tier IS NULL OR environment_tier IN ('DEVELOPMENT', 'TESTING', 'STAGING', 'PRODUCTION')),
    CONSTRAINT chk_asset_biz_crit CHECK (business_criticality IS NULL OR business_criticality IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    CONSTRAINT chk_asset_sensitivity CHECK (data_sensitivity IS NULL OR data_sensitivity IN ('RESTRICTED', 'CONFIDENTIAL', 'INTERNAL', 'PUBLIC')),
    CONSTRAINT chk_asset_importance CHECK (service_importance IS NULL OR service_importance IN ('TIER_1', 'TIER_2', 'TIER_3'))
);
CREATE INDEX idx_asset_contexts_org ON asset_contexts(organization_id);

CREATE TABLE asset_context_history (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    changed_by_user_id UUID,
    changed_by_email VARCHAR(254) NOT NULL,
    previous_json TEXT,
    current_json TEXT NOT NULL,
    justification VARCHAR(500),
    changed_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_asset_ctx_hist_proj ON asset_context_history(project_id, changed_at DESC);

CREATE TABLE deployment_evidence (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source_id UUID,
    evidence_domain VARCHAR(24) NOT NULL,
    service_name VARCHAR(180),
    file_path VARCHAR(512) NOT NULL,
    line_start INTEGER,
    line_end INTEGER,
    resource_kind VARCHAR(64) NOT NULL,
    evidence_key VARCHAR(80) NOT NULL,
    evidence_value VARCHAR(255) NOT NULL,
    certainty VARCHAR(24) NOT NULL,
    normalized_signal NUMERIC(5,4) NOT NULL,
    summary VARCHAR(400) NOT NULL,
    extracted_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_dep_ev_domain CHECK (evidence_domain IN ('EXPOSURE', 'PRIVILEGE', 'CONTROL')),
    CONSTRAINT chk_dep_ev_certainty CHECK (certainty IN ('CONFIRMED', 'POTENTIAL', 'INFERRED_DEFAULT', 'UNKNOWN')),
    CONSTRAINT chk_dep_ev_signal CHECK (normalized_signal >= 0 AND normalized_signal <= 1)
);
CREATE INDEX idx_dep_ev_scan ON deployment_evidence(scan_id, evidence_domain);

CREATE TABLE finding_context_correlations (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    sbom_component_id UUID,
    service_name VARCHAR(180),
    deployment_evidence_id UUID REFERENCES deployment_evidence(id) ON DELETE CASCADE,
    correlation_method VARCHAR(40) NOT NULL,
    confidence VARCHAR(24) NOT NULL,
    rationale VARCHAR(400) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_corr_confidence CHECK (confidence IN ('HIGH', 'MEDIUM', 'AMBIGUOUS'))
);
CREATE INDEX idx_corr_scan_finding ON finding_context_correlations(scan_id, finding_id);

CREATE TABLE risk_evaluation_runs (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    profile_id UUID NOT NULL,
    profile_version_id UUID NOT NULL,
    profile_key VARCHAR(64) NOT NULL,
    profile_version_label VARCHAR(40) NOT NULL,
    algorithm_version VARCHAR(32) NOT NULL,
    trigger_type VARCHAR(32) NOT NULL,
    status VARCHAR(24) NOT NULL,
    triggered_by_email VARCHAR(254),
    intel_snapshot_at TIMESTAMPTZ,
    findings_evaluated INTEGER NOT NULL DEFAULT 0,
    insufficient_context_count INTEGER NOT NULL DEFAULT 0,
    duration_ms BIGINT,
    error_message VARCHAR(300),
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_risk_run_trigger CHECK (trigger_type IN ('INITIAL_SCAN', 'MANUAL_REASSESS', 'ASSET_CONTEXT_UPDATE', 'INTELLIGENCE_UPDATE', 'PROFILE_UPDATE')),
    CONSTRAINT chk_risk_run_status CHECK (status IN ('COMPLETED', 'PARTIAL', 'FAILED'))
);
CREATE INDEX idx_risk_runs_proj ON risk_evaluation_runs(project_id, created_at DESC);
CREATE INDEX idx_risk_runs_scan ON risk_evaluation_runs(scan_id, created_at DESC);

CREATE TABLE finding_risk_assessments (
    id UUID PRIMARY KEY,
    run_id UUID NOT NULL REFERENCES risk_evaluation_runs(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL,
    scan_id UUID NOT NULL,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    algorithm_version VARCHAR(32) NOT NULL,
    profile_version_label VARCHAR(40) NOT NULL,
    intel_snapshot_at TIMESTAMPTZ,
    evidence_timestamp TIMESTAMPTZ NOT NULL,
    assessed_at TIMESTAMPTZ NOT NULL,
    original_severity VARCHAR(24) NOT NULL,
    finding_category VARCHAR(32) NOT NULL,
    contextual_risk_score NUMERIC(5,2),
    lower_bound_score NUMERIC(5,2) NOT NULL,
    upper_bound_score NUMERIC(5,2) NOT NULL,
    risk_classification VARCHAR(24) NOT NULL,
    uncertainty_band_span VARCHAR(80),
    evidence_coverage_percent NUMERIC(5,2) NOT NULL,
    insufficient_context BOOLEAN NOT NULL DEFAULT FALSE,
    kev_listed BOOLEAN NOT NULL DEFAULT FALSE,
    epss_probability NUMERIC(10,9),
    asset_criticality_score NUMERIC(5,4),
    factor_contributions_json TEXT NOT NULL,
    missing_factors_json TEXT,
    stale_factors_json TEXT,
    conflicting_factors_json TEXT,
    inapplicable_factors_json TEXT,
    explanation TEXT NOT NULL,
    CONSTRAINT uq_finding_risk_run UNIQUE (run_id, finding_id),
    CONSTRAINT chk_fra_class CHECK (risk_classification IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'MINIMAL', 'INSUFFICIENT_CONTEXT')),
    CONSTRAINT chk_fra_bounds CHECK (lower_bound_score >= 0 AND lower_bound_score <= 100 AND upper_bound_score >= lower_bound_score AND upper_bound_score <= 100),
    CONSTRAINT chk_fra_cov CHECK (evidence_coverage_percent >= 0 AND evidence_coverage_percent <= 100)
);
CREATE INDEX idx_fra_finding ON finding_risk_assessments(finding_id, assessed_at DESC);
CREATE INDEX idx_fra_proj_run ON finding_risk_assessments(project_id, run_id);

CREATE TABLE risk_factor_assessments (
    id UUID PRIMARY KEY,
    assessment_id UUID NOT NULL REFERENCES finding_risk_assessments(id) ON DELETE CASCADE,
    factor_key VARCHAR(40) NOT NULL,
    factor_label VARCHAR(80) NOT NULL,
    evidence_state VARCHAR(24) NOT NULL,
    normalized_value NUMERIC(6,4),
    weight NUMERIC(6,4) NOT NULL,
    weighted_contribution NUMERIC(7,4) NOT NULL,
    evidence_source VARCHAR(120),
    evidence_reference VARCHAR(512),
    evidence_timestamp TIMESTAMPTZ,
    reason TEXT NOT NULL,
    CONSTRAINT uq_risk_factor_row UNIQUE (assessment_id, factor_key),
    CONSTRAINT chk_rfa_state CHECK (evidence_state IN ('KNOWN', 'UNKNOWN', 'NOT_APPLICABLE', 'STALE', 'CONFLICTING'))
);
CREATE INDEX idx_rfa_assessment ON risk_factor_assessments(assessment_id);

CREATE TABLE project_risk_summaries (
    id UUID PRIMARY KEY,
    run_id UUID NOT NULL UNIQUE REFERENCES risk_evaluation_runs(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL,
    scan_id UUID NOT NULL,
    project_risk_index NUMERIC(5,2),
    highest_finding_score NUMERIC(5,2),
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    minimal_count INTEGER NOT NULL DEFAULT 0,
    insufficient_context_count INTEGER NOT NULL DEFAULT 0,
    accepted_excluded_count INTEGER NOT NULL DEFAULT 0,
    false_positive_excluded_count INTEGER NOT NULL DEFAULT 0,
    duplicate_group_count INTEGER NOT NULL DEFAULT 0,
    average_evidence_coverage NUMERIC(5,2) NOT NULL DEFAULT 0.00,
    kev_listed_count INTEGER NOT NULL DEFAULT 0,
    assessed_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_proj_risk_summary ON project_risk_summaries(project_id, assessed_at DESC);

-- Seed immutable research baseline profile v1.0.0
INSERT INTO risk_scoring_profiles (
    id, organization_id, profile_key, name, description, system_baseline, active_version_id, created_at, updated_at
) VALUES (
    '00000000-0000-4000-8000-000000005001',
    NULL,
    'default-research-v1',
    'Default DCRS Research Baseline (v1.0)',
    'Proposed research baseline profile combining vulnerability severity, exploitation intelligence, static deployment context, asset criticality, and security controls.',
    TRUE,
    '00000000-0000-4000-8000-000000005101',
    NOW(),
    NOW()
);

INSERT INTO risk_profile_versions (
    id, profile_id, version_number, version_label, algorithm_version, weights_json, thresholds_json,
    category_applicability_json, min_evidence_coverage, is_active, immutable_baseline, created_by_email, change_note, created_at
) VALUES (
    '00000000-0000-4000-8000-000000005101',
    '00000000-0000-4000-8000-000000005001',
    1,
    '1.0.0',
    'dcrs-v1.0',
    '{"VULNERABILITY_SEVERITY":0.25,"EPSS_PROBABILITY":0.15,"KEV_EVIDENCE":0.15,"DEPLOYMENT_EXPOSURE":0.15,"CONTAINER_PRIVILEGE":0.10,"DEPENDENCY_CONTEXT":0.05,"ASSET_CRITICALITY":0.10,"SECURITY_CONTROL_WEAKNESS":0.05}',
    '{"CRITICAL":80,"HIGH":60,"MEDIUM":40,"LOW":20,"MINIMAL":0}',
    '{"VULNERABILITY":["VULNERABILITY_SEVERITY","EPSS_PROBABILITY","KEV_EVIDENCE","DEPLOYMENT_EXPOSURE","CONTAINER_PRIVILEGE","DEPENDENCY_CONTEXT","ASSET_CRITICALITY","SECURITY_CONTROL_WEAKNESS"],"MISCONFIGURATION":["VULNERABILITY_SEVERITY","DEPLOYMENT_EXPOSURE","CONTAINER_PRIVILEGE","ASSET_CRITICALITY","SECURITY_CONTROL_WEAKNESS"],"POLICY":["VULNERABILITY_SEVERITY","DEPLOYMENT_EXPOSURE","CONTAINER_PRIVILEGE","ASSET_CRITICALITY","SECURITY_CONTROL_WEAKNESS"],"SECRET":["VULNERABILITY_SEVERITY","DEPLOYMENT_EXPOSURE","ASSET_CRITICALITY","SECURITY_CONTROL_WEAKNESS"],"LICENSE":["VULNERABILITY_SEVERITY","DEPENDENCY_CONTEXT","ASSET_CRITICALITY"]}',
    30.00,
    TRUE,
    TRUE,
    'system@deployshield.local',
    'Initial immutable Phase 5 DCRS v1.0 research baseline.',
    NOW()
);

-- DeployShield Phase 7: Evidence-Based Remediation, What-If Simulation, Planning & Verification

CREATE TABLE remediation_rules (
    id UUID PRIMARY KEY,
    rule_code VARCHAR(80) NOT NULL UNIQUE,
    finding_category VARCHAR(32) NOT NULL,
    name VARCHAR(200) NOT NULL,
    system_baseline BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE remediation_rule_versions (
    id UUID PRIMARY KEY,
    rule_id UUID NOT NULL REFERENCES remediation_rules(id) ON DELETE CASCADE,
    version_label VARCHAR(32) NOT NULL,
    scanner_rule_patterns_json TEXT NOT NULL,
    supported_technologies_json TEXT NOT NULL,
    applicability_conditions TEXT NOT NULL,
    action_type VARCHAR(48) NOT NULL,
    recommendation_title VARCHAR(255) NOT NULL,
    recommendation_description TEXT NOT NULL,
    corrective_action TEXT NOT NULL,
    required_evidence TEXT NOT NULL,
    prerequisites_json TEXT NOT NULL,
    compatibility_considerations TEXT NOT NULL,
    operational_impact TEXT NOT NULL,
    verification_method VARCHAR(255) NOT NULL,
    documentation_refs_json TEXT NOT NULL,
    limitations TEXT NOT NULL,
    default_effort VARCHAR(16) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_remed_rule_ver UNIQUE (rule_id, version_label)
);

CREATE TABLE remediation_recommendations (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source_revision VARCHAR(160),
    risk_run_id UUID,
    graph_snapshot_id UUID,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    rule_version_id UUID REFERENCES remediation_rule_versions(id) ON DELETE SET NULL,
    rule_code VARCHAR(80) NOT NULL,
    finding_category VARCHAR(32) NOT NULL,
    action_type VARCHAR(48) NOT NULL,
    applicability_status VARCHAR(40) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT NOT NULL,
    corrective_action TEXT NOT NULL,
    cve_id VARCHAR(64),
    component_name VARCHAR(255),
    ecosystem VARCHAR(64),
    installed_version VARCHAR(160),
    fixed_version VARCHAR(160),
    fix_source VARCHAR(120),
    fix_available BOOLEAN NOT NULL DEFAULT FALSE,
    dependency_depth INTEGER,
    dependency_type VARCHAR(24),
    dependency_path TEXT,
    kev_listed BOOLEAN NOT NULL DEFAULT FALSE,
    baseline_dcrs_score NUMERIC(5,2),
    evidence_coverage_percent NUMERIC(5,2) NOT NULL DEFAULT 0.00,
    simulation_supported BOOLEAN NOT NULL DEFAULT FALSE,
    manual_review_required BOOLEAN NOT NULL DEFAULT FALSE,
    effort VARCHAR(16) NOT NULL,
    priority_score NUMERIC(6,2) NOT NULL DEFAULT 0.00,
    priority_rank INTEGER NOT NULL DEFAULT 0,
    priority_rationale TEXT NOT NULL,
    algorithm_version VARCHAR(32) NOT NULL,
    affected_file VARCHAR(512),
    affected_line INTEGER,
    diff_available BOOLEAN NOT NULL DEFAULT FALSE,
    original_config_snippet TEXT,
    proposed_config_snippet TEXT,
    diff_preview TEXT,
    prerequisites_json TEXT,
    compatibility_notes TEXT,
    operational_impact TEXT,
    side_effects TEXT,
    verification_instructions TEXT NOT NULL,
    limitations TEXT NOT NULL,
    references_json TEXT,
    status VARCHAR(32) NOT NULL DEFAULT 'PROPOSED',
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_remed_rec_app CHECK (applicability_status IN ('APPLICABLE', 'CONDITIONALLY_APPLICABLE', 'MANUAL_REVIEW_REQUIRED', 'INSUFFICIENT_CONTEXT', 'FIX_NOT_AVAILABLE', 'UNSUPPORTED')),
    CONSTRAINT chk_remed_rec_effort CHECK (effort IN ('LOW', 'MEDIUM', 'HIGH')),
    CONSTRAINT chk_remed_rec_status CHECK (status IN ('PROPOSED', 'PLANNED', 'IN_PROGRESS', 'READY_FOR_VERIFICATION', 'VERIFIED', 'VERIFICATION_FAILED', 'DEFERRED', 'REJECTED'))
);
CREATE INDEX idx_remed_rec_proj_scan ON remediation_recommendations(project_id, scan_id, created_at DESC);
CREATE INDEX idx_remed_rec_finding ON remediation_recommendations(finding_id);
CREATE INDEX idx_remed_rec_org ON remediation_recommendations(organization_id, project_id);

CREATE TABLE remediation_recommendation_evidence (
    id UUID PRIMARY KEY,
    recommendation_id UUID NOT NULL REFERENCES remediation_recommendations(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    evidence_kind VARCHAR(64) NOT NULL,
    source_file VARCHAR(512),
    line_start INTEGER,
    certainty VARCHAR(24) NOT NULL,
    summary TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_remed_ev_rec ON remediation_recommendation_evidence(recommendation_id);

CREATE TABLE remediation_action_items (
    id UUID PRIMARY KEY,
    recommendation_id UUID NOT NULL REFERENCES remediation_recommendations(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL,
    action_type VARCHAR(48) NOT NULL,
    target_key VARCHAR(255) NOT NULL,
    target_kind VARCHAR(64) NOT NULL,
    preconditions_json TEXT,
    expected_state_change TEXT NOT NULL,
    effort VARCHAR(16) NOT NULL,
    operational_impact TEXT NOT NULL,
    verification_requirement TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_remed_ai_rec ON remediation_action_items(recommendation_id);

CREATE TABLE remediation_action_dependencies (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source_recommendation_id UUID NOT NULL REFERENCES remediation_recommendations(id) ON DELETE CASCADE,
    target_recommendation_id UUID NOT NULL REFERENCES remediation_recommendations(id) ON DELETE CASCADE,
    relation_type VARCHAR(32) NOT NULL,
    reason TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_remed_dep_type CHECK (relation_type IN ('REQUIRES', 'CONFLICTS_WITH', 'OVERLAPS_WITH', 'DUPLICATES'))
);
CREATE INDEX idx_remed_dep_scan ON remediation_action_dependencies(project_id, scan_id);

CREATE TABLE remediation_simulations (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    baseline_scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    baseline_risk_run_id UUID,
    baseline_graph_snapshot_id UUID,
    name VARCHAR(200) NOT NULL,
    simulation_algorithm_version VARCHAR(32) NOT NULL,
    dcrs_algorithm_version VARCHAR(32) NOT NULL,
    stale_baseline BOOLEAN NOT NULL DEFAULT FALSE,
    status VARCHAR(24) NOT NULL,
    baseline_risk_index NUMERIC(5,2),
    projected_risk_index NUMERIC(5,2),
    delta_risk NUMERIC(6,2),
    relative_reduction_percent NUMERIC(7,2),
    baseline_lower_bound NUMERIC(5,2),
    baseline_upper_bound NUMERIC(5,2),
    projected_lower_bound NUMERIC(5,2),
    projected_upper_bound NUMERIC(5,2),
    lower_reduction NUMERIC(6,2),
    upper_reduction NUMERIC(6,2),
    baseline_evidence_coverage NUMERIC(5,2) NOT NULL DEFAULT 0.00,
    projected_evidence_coverage NUMERIC(5,2) NOT NULL DEFAULT 0.00,
    baseline_path_count INTEGER NOT NULL DEFAULT 0,
    projected_path_count INTEGER NOT NULL DEFAULT 0,
    baseline_max_path_priority NUMERIC(5,2),
    projected_max_path_priority NUMERIC(5,2),
    graph_scope_compatible BOOLEAN NOT NULL DEFAULT TRUE,
    changed_relationships_json TEXT,
    conflicts_detected_json TEXT,
    assumptions_json TEXT,
    limitations_json TEXT,
    explanation TEXT NOT NULL,
    created_by_user_id UUID,
    created_by_email VARCHAR(254),
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_remed_sim_proj ON remediation_simulations(project_id, created_at DESC);

CREATE TABLE remediation_simulation_actions (
    id UUID PRIMARY KEY,
    simulation_id UUID NOT NULL REFERENCES remediation_simulations(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    recommendation_id UUID NOT NULL REFERENCES remediation_recommendations(id) ON DELETE CASCADE,
    execution_order INTEGER NOT NULL,
    action_type VARCHAR(48) NOT NULL,
    applied BOOLEAN NOT NULL DEFAULT TRUE,
    transformation_summary TEXT NOT NULL
);
CREATE INDEX idx_remed_sim_act ON remediation_simulation_actions(simulation_id, execution_order);

CREATE TABLE remediation_simulation_results (
    id UUID PRIMARY KEY,
    simulation_id UUID NOT NULL REFERENCES remediation_simulations(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    baseline_score NUMERIC(5,2),
    projected_score NUMERIC(5,2),
    baseline_lower NUMERIC(5,2) NOT NULL DEFAULT 0.00,
    baseline_upper NUMERIC(5,2) NOT NULL DEFAULT 100.00,
    projected_lower NUMERIC(5,2) NOT NULL DEFAULT 0.00,
    projected_upper NUMERIC(5,2) NOT NULL DEFAULT 100.00,
    baseline_classification VARCHAR(24) NOT NULL,
    projected_classification VARCHAR(24) NOT NULL,
    changed_factors_json TEXT,
    unchanged_factors_json TEXT,
    unknown_factors_json TEXT,
    explanation TEXT NOT NULL
);
CREATE INDEX idx_remed_sim_res ON remediation_simulation_results(simulation_id);

CREATE TABLE remediation_plans (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    baseline_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    source_simulation_id UUID REFERENCES remediation_simulations(id) ON DELETE SET NULL,
    title VARCHAR(200) NOT NULL,
    notes TEXT,
    status VARCHAR(32) NOT NULL DEFAULT 'PROPOSED',
    target_date DATE,
    created_by_user_id UUID,
    created_by_email VARCHAR(254),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_remed_plan_status CHECK (status IN ('PROPOSED', 'PLANNED', 'IN_PROGRESS', 'READY_FOR_VERIFICATION', 'VERIFIED', 'VERIFICATION_FAILED', 'DEFERRED', 'REJECTED', 'ARCHIVED'))
);
CREATE INDEX idx_remed_plans_proj ON remediation_plans(project_id, created_at DESC);

CREATE TABLE remediation_plan_items (
    id UUID PRIMARY KEY,
    plan_id UUID NOT NULL REFERENCES remediation_plans(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    recommendation_id UUID NOT NULL REFERENCES remediation_recommendations(id) ON DELETE CASCADE,
    display_order INTEGER NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'PROPOSED',
    assigned_to_user_id UUID,
    assigned_to_email VARCHAR(254),
    notes TEXT,
    target_date DATE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_remed_plan_rec UNIQUE (plan_id, recommendation_id),
    CONSTRAINT chk_remed_item_status CHECK (status IN ('PROPOSED', 'PLANNED', 'IN_PROGRESS', 'READY_FOR_VERIFICATION', 'VERIFIED', 'VERIFICATION_FAILED', 'DEFERRED', 'REJECTED'))
);
CREATE INDEX idx_remed_items_plan ON remediation_plan_items(plan_id, display_order);

CREATE TABLE remediation_verification_runs (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    plan_id UUID NOT NULL REFERENCES remediation_plans(id) ON DELETE CASCADE,
    baseline_scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    verification_scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    overall_outcome VARCHAR(40) NOT NULL,
    scope_compatible BOOLEAN NOT NULL DEFAULT TRUE,
    missing_files_json TEXT,
    verified_resolved_count INTEGER NOT NULL DEFAULT 0,
    still_present_count INTEGER NOT NULL DEFAULT 0,
    partially_addressed_count INTEGER NOT NULL DEFAULT 0,
    inconclusive_count INTEGER NOT NULL DEFAULT 0,
    manual_required_count INTEGER NOT NULL DEFAULT 0,
    baseline_risk_index NUMERIC(5,2),
    verified_risk_index NUMERIC(5,2),
    verified_delta_risk NUMERIC(6,2),
    projected_delta_risk NUMERIC(6,2),
    item_outcomes_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    triggered_by_email VARCHAR(254),
    verified_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_remed_ver_outcome CHECK (overall_outcome IN ('VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE', 'STILL_PRESENT', 'PARTIALLY_ADDRESSED', 'INCONCLUSIVE', 'MANUAL_VERIFICATION_REQUIRED'))
);
CREATE INDEX idx_remed_ver_plan ON remediation_verification_runs(plan_id, verified_at DESC);

CREATE TABLE remediation_status_history (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL,
    plan_id UUID,
    plan_item_id UUID,
    recommendation_id UUID,
    from_status VARCHAR(32),
    to_status VARCHAR(32) NOT NULL,
    changed_by_user_id UUID,
    changed_by_email VARCHAR(254) NOT NULL,
    note TEXT,
    changed_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_remed_hist_proj ON remediation_status_history(project_id, changed_at DESC);

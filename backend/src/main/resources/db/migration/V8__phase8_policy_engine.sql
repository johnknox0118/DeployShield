-- Phase 8: Context-Aware Security Policy Engine & Automated Deployment Risk Prevention
-- Preserves V1-V7 (including legacy Phase 1 policies and gate_evaluations) completely unchanged.

CREATE TABLE security_policies (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    policy_key VARCHAR(80) NOT NULL,
    name VARCHAR(160) NOT NULL,
    description TEXT,
    scope VARCHAR(24) NOT NULL,
    environment_scope VARCHAR(24) NOT NULL DEFAULT 'ALL',
    enforcement_mode VARCHAR(16) NOT NULL DEFAULT 'ENFORCE',
    status VARCHAR(20) NOT NULL DEFAULT 'DRAFT',
    mandatory BOOLEAN NOT NULL DEFAULT TRUE,
    active_version_id UUID,
    owner_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    owner_email VARCHAR(254),
    version_lock BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_sec_policies_org_key UNIQUE (organization_id, policy_key),
    CONSTRAINT chk_sec_policy_scope CHECK (scope IN ('ORGANIZATION', 'PROJECT', 'ENVIRONMENT')),
    CONSTRAINT chk_sec_policy_env CHECK (environment_scope IN ('ALL', 'DEVELOPMENT', 'TESTING', 'STAGING', 'PRODUCTION')),
    CONSTRAINT chk_sec_policy_mode CHECK (enforcement_mode IN ('ENFORCE', 'MONITOR', 'ADVISORY')),
    CONSTRAINT chk_sec_policy_status CHECK (status IN ('DRAFT', 'ACTIVE', 'INACTIVE', 'ARCHIVED'))
);
CREATE INDEX idx_sec_policies_org_status ON security_policies(organization_id, status, scope);

CREATE TABLE security_policy_versions (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    policy_id UUID NOT NULL REFERENCES security_policies(id) ON DELETE CASCADE,
    version_number INTEGER NOT NULL,
    version_label VARCHAR(40) NOT NULL,
    status VARCHAR(20) NOT NULL,
    change_description TEXT,
    rules_payload_json TEXT NOT NULL,
    immutable_checksum VARCHAR(64),
    effective_from TIMESTAMPTZ,
    created_by_email VARCHAR(254),
    activated_by_email VARCHAR(254),
    activated_at TIMESTAMPTZ,
    version_lock BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_sec_policy_ver_num UNIQUE (policy_id, version_number),
    CONSTRAINT chk_sec_policy_ver_status CHECK (status IN ('DRAFT', 'ACTIVE', 'INACTIVE', 'ARCHIVED'))
);
CREATE INDEX idx_sec_policy_versions_policy ON security_policy_versions(policy_id, version_number DESC);

CREATE TABLE security_policy_rules (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    policy_version_id UUID NOT NULL REFERENCES security_policy_versions(id) ON DELETE CASCADE,
    rule_order INTEGER NOT NULL,
    rule_code VARCHAR(80) NOT NULL,
    rule_type VARCHAR(64) NOT NULL,
    name VARCHAR(180) NOT NULL,
    category VARCHAR(32) NOT NULL,
    operator VARCHAR(24) NOT NULL,
    threshold_json TEXT NOT NULL,
    required_evidence_json TEXT NOT NULL,
    evaluation_scope VARCHAR(32) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    enforcement_mode VARCHAR(16) NOT NULL,
    missing_evidence_behavior VARCHAR(24) NOT NULL,
    exception_eligible BOOLEAN NOT NULL DEFAULT TRUE,
    explanation_template TEXT NOT NULL,
    standards_refs_json TEXT,
    CONSTRAINT chk_policy_rule_op CHECK (operator IN ('EQ', 'NEQ', 'LT', 'LTE', 'GT', 'GTE', 'CONTAINS', 'NOT_CONTAINS')),
    CONSTRAINT chk_policy_rule_mode CHECK (enforcement_mode IN ('ENFORCE', 'MONITOR', 'ADVISORY')),
    CONSTRAINT chk_policy_rule_missing CHECK (missing_evidence_behavior IN ('BLOCK', 'REVIEW_REQUIRED', 'ALLOW_WITH_WARNING'))
);
CREATE INDEX idx_sec_policy_rules_ver ON security_policy_rules(policy_version_id, rule_order);

CREATE TABLE security_policy_assignments (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    policy_id UUID NOT NULL REFERENCES security_policies(id) ON DELETE CASCADE,
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    environment_scope VARCHAR(24) NOT NULL,
    created_by_email VARCHAR(254),
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_policy_assign_env CHECK (environment_scope IN ('ALL', 'DEVELOPMENT', 'TESTING', 'STAGING', 'PRODUCTION'))
);
CREATE INDEX idx_sec_policy_assign_proj ON security_policy_assignments(organization_id, project_id, environment_scope);

CREATE TABLE deployment_candidates (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    source_id UUID REFERENCES project_sources(id) ON DELETE SET NULL,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source_label VARCHAR(255) NOT NULL,
    source_checksum VARCHAR(64),
    git_commit_sha VARCHAR(64),
    image_digest VARCHAR(128),
    artifact_type VARCHAR(32) NOT NULL DEFAULT 'SOURCE_REVISION',
    environment VARCHAR(24) NOT NULL,
    risk_run_id UUID,
    graph_snapshot_id UUID,
    created_by_email VARCHAR(254),
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_dep_cand_env CHECK (environment IN ('DEVELOPMENT', 'TESTING', 'STAGING', 'PRODUCTION'))
);
CREATE INDEX idx_dep_candidates_proj_env ON deployment_candidates(organization_id, project_id, environment, created_at DESC);

CREATE TABLE policy_evaluation_runs (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    candidate_id UUID REFERENCES deployment_candidates(id) ON DELETE SET NULL,
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    environment VARCHAR(24) NOT NULL,
    engine_version VARCHAR(32) NOT NULL,
    evidence_status VARCHAR(24) NOT NULL,
    policy_versions_json TEXT NOT NULL,
    evidence_snapshot_json TEXT NOT NULL,
    total_rules INTEGER NOT NULL,
    satisfied_count INTEGER NOT NULL,
    violated_count INTEGER NOT NULL,
    unknown_count INTEGER NOT NULL,
    not_applicable_count INTEGER NOT NULL,
    error_count INTEGER NOT NULL,
    advisory_count INTEGER NOT NULL,
    truncated_evaluation BOOLEAN NOT NULL DEFAULT FALSE,
    evaluation_ms BIGINT NOT NULL,
    evaluated_by_email VARCHAR(254),
    evaluated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_policy_eval_runs_proj ON policy_evaluation_runs(organization_id, project_id, evaluated_at DESC);

CREATE TABLE policy_rule_results (
    id UUID PRIMARY KEY,
    evaluation_run_id UUID NOT NULL REFERENCES policy_evaluation_runs(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    policy_version_id UUID NOT NULL,
    rule_id UUID,
    rule_code VARCHAR(80) NOT NULL,
    rule_type VARCHAR(64) NOT NULL,
    rule_name VARCHAR(180) NOT NULL,
    category VARCHAR(32) NOT NULL,
    enforcement_mode VARCHAR(16) NOT NULL,
    outcome VARCHAR(24) NOT NULL,
    operator VARCHAR(24) NOT NULL,
    observed_value VARCHAR(255),
    required_value VARCHAR(255),
    missing_evidence VARCHAR(255),
    exception_eligible BOOLEAN NOT NULL,
    exception_applied BOOLEAN NOT NULL DEFAULT FALSE,
    applied_exception_id UUID,
    explanation TEXT NOT NULL,
    standards_refs_json TEXT,
    CONSTRAINT chk_rule_result_outcome CHECK (outcome IN ('SATISFIED', 'VIOLATED', 'UNKNOWN', 'NOT_APPLICABLE', 'EVALUATION_ERROR'))
);
CREATE INDEX idx_policy_rule_results_run ON policy_rule_results(evaluation_run_id);

CREATE TABLE policy_violation_evidence (
    id UUID PRIMARY KEY,
    rule_result_id UUID NOT NULL REFERENCES policy_rule_results(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    evidence_kind VARCHAR(48) NOT NULL,
    finding_id UUID,
    source_file VARCHAR(512),
    line_start INTEGER,
    certainty VARCHAR(24) NOT NULL,
    summary TEXT NOT NULL
);
CREATE INDEX idx_policy_viol_ev_result ON policy_violation_evidence(rule_result_id);

CREATE TABLE policy_exceptions (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    policy_id UUID REFERENCES security_policies(id) ON DELETE SET NULL,
    rule_code VARCHAR(80) NOT NULL,
    candidate_id UUID,
    finding_id UUID,
    scope_label VARCHAR(160) NOT NULL,
    justification TEXT NOT NULL,
    compensating_controls TEXT,
    supporting_evidence TEXT,
    status VARCHAR(24) NOT NULL,
    requested_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    requested_by_email VARCHAR(254) NOT NULL,
    approved_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    approved_by_email VARCHAR(254),
    decision_comment TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_policy_exc_status CHECK (status IN ('REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'REVOKED'))
);
CREATE INDEX idx_policy_exceptions_proj ON policy_exceptions(organization_id, project_id, status, expires_at);

CREATE TABLE policy_exception_history (
    id UUID PRIMARY KEY,
    exception_id UUID NOT NULL REFERENCES policy_exceptions(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    from_status VARCHAR(24),
    to_status VARCHAR(24) NOT NULL,
    actor_email VARCHAR(254) NOT NULL,
    note TEXT,
    changed_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE policy_approval_requests (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    candidate_id UUID NOT NULL REFERENCES deployment_candidates(id) ON DELETE CASCADE,
    evaluation_run_id UUID REFERENCES policy_evaluation_runs(id) ON DELETE SET NULL,
    policy_versions_snapshot TEXT NOT NULL,
    reason TEXT NOT NULL,
    status VARCHAR(24) NOT NULL,
    requested_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    requested_by_email VARCHAR(254) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_policy_approval_status CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'REVOKED'))
);
CREATE INDEX idx_policy_approvals_cand ON policy_approval_requests(organization_id, candidate_id, status);

CREATE TABLE policy_approval_decisions (
    id UUID PRIMARY KEY,
    approval_request_id UUID NOT NULL REFERENCES policy_approval_requests(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    decision VARCHAR(24) NOT NULL,
    reviewer_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    reviewer_email VARCHAR(254) NOT NULL,
    comment TEXT,
    decided_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE policy_simulation_runs (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    policy_id UUID,
    draft_version_id UUID,
    baseline_version_id UUID,
    environment VARCHAR(24) NOT NULL,
    simulated_decision VARCHAR(24) NOT NULL,
    baseline_decision VARCHAR(24),
    violated_count INTEGER NOT NULL,
    unknown_count INTEGER NOT NULL,
    satisfied_count INTEGER NOT NULL,
    result_diff_json TEXT NOT NULL,
    limitations TEXT NOT NULL,
    simulated_by_email VARCHAR(254),
    simulated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE deployment_gate_evaluations (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    candidate_id UUID NOT NULL REFERENCES deployment_candidates(id) ON DELETE CASCADE,
    evaluation_run_id UUID NOT NULL REFERENCES policy_evaluation_runs(id) ON DELETE CASCADE,
    engine_version VARCHAR(32) NOT NULL,
    decision VARCHAR(24) NOT NULL,
    eligible BOOLEAN NOT NULL,
    blocking_violation_count INTEGER NOT NULL,
    review_requirement_count INTEGER NOT NULL,
    advisory_count INTEGER NOT NULL,
    unknown_evidence_count INTEGER NOT NULL,
    applied_exceptions_json TEXT,
    recommended_actions_json TEXT,
    explanation TEXT NOT NULL,
    evaluated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_dep_gate_decision CHECK (decision IN ('PASS', 'BLOCK', 'REVIEW_REQUIRED'))
);
CREATE INDEX idx_dep_gate_evals_cand ON deployment_gate_evaluations(organization_id, candidate_id, evaluated_at DESC);

CREATE TABLE deployment_gate_decisions (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    candidate_id UUID NOT NULL REFERENCES deployment_candidates(id) ON DELETE CASCADE,
    gate_evaluation_id UUID NOT NULL REFERENCES deployment_gate_evaluations(id) ON DELETE CASCADE,
    decision VARCHAR(24) NOT NULL,
    eligible BOOLEAN NOT NULL,
    validity_status VARCHAR(24) NOT NULL DEFAULT 'VALID',
    invalidation_reason TEXT,
    policy_versions_json TEXT NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_dep_decision CHECK (decision IN ('PASS', 'BLOCK', 'REVIEW_REQUIRED')),
    CONSTRAINT chk_dep_validity CHECK (validity_status IN ('VALID', 'STALE', 'INVALIDATED', 'EXPIRED'))
);
CREATE INDEX idx_dep_gate_decisions_proj ON deployment_gate_decisions(organization_id, project_id, candidate_id, decided_at DESC);

CREATE TABLE deployment_decision_history (
    id UUID PRIMARY KEY,
    decision_id UUID NOT NULL REFERENCES deployment_gate_decisions(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    from_validity VARCHAR(24),
    to_validity VARCHAR(24) NOT NULL,
    actor_email VARCHAR(254) NOT NULL,
    reason TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL
);

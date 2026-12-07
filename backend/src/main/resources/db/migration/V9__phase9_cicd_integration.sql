-- DeployShield Phase 9: Secure CI/CD Integration, Machine Authentication, Webhooks, and Source Gate Enforcement
-- Preserves V1-V8 tables, constraints, and historical evidence completely intact.

CREATE TABLE ci_integrations (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    integration_name VARCHAR(120) NOT NULL,
    provider_type VARCHAR(24) NOT NULL,
    canonical_repo_identity VARCHAR(255) NOT NULL,
    repository_url VARCHAR(500) NOT NULL,
    allowed_git_refs_json TEXT NOT NULL,
    allowed_environments_json TEXT NOT NULL,
    status VARCHAR(24) NOT NULL,
    connectivity_status VARCHAR(24) NOT NULL,
    connectivity_note VARCHAR(300),
    created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_by_email VARCHAR(254) NOT NULL,
    last_interaction_at TIMESTAMPTZ,
    version_lock BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_ci_int_provider CHECK (provider_type IN ('GITHUB_ACTIONS', 'GITLAB_CI', 'JENKINS', 'GENERIC_CI')),
    CONSTRAINT chk_ci_int_status CHECK (status IN ('ACTIVE', 'DISABLED', 'REVOKED')),
    CONSTRAINT chk_ci_int_conn CHECK (connectivity_status IN ('NOT_TESTED', 'VERIFIED', 'FAILED', 'UNKNOWN')),
    CONSTRAINT uq_ci_int_org_name UNIQUE (organization_id, integration_name)
);

CREATE INDEX idx_ci_int_org_proj ON ci_integrations(organization_id, project_id);
CREATE INDEX idx_ci_int_org_repo ON ci_integrations(organization_id, canonical_repo_identity);

CREATE TABLE ci_integration_credentials (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    integration_id UUID NOT NULL REFERENCES ci_integrations(id) ON DELETE CASCADE,
    public_credential_id VARCHAR(64) NOT NULL UNIQUE,
    label VARCHAR(120) NOT NULL,
    token_hash VARCHAR(128) NOT NULL UNIQUE,
    allowed_scopes_json TEXT NOT NULL,
    status VARCHAR(24) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoked_by_email VARCHAR(254),
    created_by_email VARCHAR(254) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_ci_cred_status CHECK (status IN ('ACTIVE', 'EXPIRED', 'REVOKED'))
);

CREATE INDEX idx_ci_cred_integration ON ci_integration_credentials(integration_id, status);
CREATE INDEX idx_ci_cred_expires ON ci_integration_credentials(status, expires_at);

CREATE TABLE ci_webhook_configs (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    integration_id UUID NOT NULL UNIQUE REFERENCES ci_integrations(id) ON DELETE CASCADE,
    provider_type VARCHAR(24) NOT NULL,
    encrypted_secret TEXT NOT NULL,
    secret_version INT NOT NULL DEFAULT 1,
    status VARCHAR(24) NOT NULL,
    activated_at TIMESTAMPTZ NOT NULL,
    rotated_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_ci_wh_status CHECK (status IN ('ACTIVE', 'DISABLED'))
);

CREATE TABLE ci_webhook_deliveries (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    integration_id UUID NOT NULL REFERENCES ci_integrations(id) ON DELETE CASCADE,
    provider_delivery_id VARCHAR(128) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    payload_sha256 VARCHAR(64) NOT NULL,
    repository_identity VARCHAR(255),
    git_ref VARCHAR(255),
    commit_sha VARCHAR(64),
    processing_status VARCHAR(24) NOT NULL,
    sanitized_reason VARCHAR(400),
    pipeline_execution_id UUID,
    received_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_ci_wh_delivery UNIQUE (integration_id, provider_delivery_id),
    CONSTRAINT chk_ci_wh_delivery_status CHECK (processing_status IN ('ACCEPTED', 'IGNORED', 'DUPLICATE', 'REJECTED', 'PROCESSED', 'FAILED'))
);

CREATE INDEX idx_ci_wh_deliv_int_time ON ci_webhook_deliveries(integration_id, received_at DESC);

CREATE TABLE ci_pipeline_executions (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    integration_id UUID NOT NULL REFERENCES ci_integrations(id) ON DELETE CASCADE,
    credential_id UUID REFERENCES ci_integration_credentials(id) ON DELETE SET NULL,
    trigger_type VARCHAR(24) NOT NULL,
    provider_type VARCHAR(24) NOT NULL,
    provider_run_id VARCHAR(128),
    provider_run_attempt INT NOT NULL DEFAULT 1,
    idempotency_key VARCHAR(128),
    repository_identity VARCHAR(255) NOT NULL,
    git_ref VARCHAR(255) NOT NULL,
    commit_sha VARCHAR(64) NOT NULL,
    source_id UUID REFERENCES project_sources(id) ON DELETE SET NULL,
    source_checksum VARCHAR(64),
    source_verification_status VARCHAR(32) NOT NULL,
    environment VARCHAR(24) NOT NULL,
    status VARCHAR(32) NOT NULL,
    cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    candidate_id UUID REFERENCES deployment_candidates(id) ON DELETE SET NULL,
    decision_id UUID REFERENCES deployment_gate_decisions(id) ON DELETE SET NULL,
    gate_decision VARCHAR(24),
    continuation_allowed BOOLEAN NOT NULL DEFAULT FALSE,
    authorization_scope VARCHAR(32) NOT NULL DEFAULT 'SOURCE_STAGE_ONLY',
    sanitized_failure_reason VARCHAR(400),
    correlation_id VARCHAR(64),
    triggered_by VARCHAR(254) NOT NULL,
    version_lock BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_ci_exec_trigger CHECK (trigger_type IN ('MACHINE_API', 'WEBHOOK_PUSH', 'MANUAL_RETRY')),
    CONSTRAINT chk_ci_exec_src_ver CHECK (source_verification_status IN ('PENDING', 'VERIFIED_COMMIT', 'UNVERIFIED_ARCHIVE', 'VERIFICATION_FAILED', 'MISMATCH')),
    CONSTRAINT chk_ci_exec_status CHECK (status IN ('RECEIVED', 'VALIDATING', 'SOURCE_INGESTION', 'SCAN_QUEUED', 'SCANNING', 'SECURITY_ANALYSIS', 'POLICY_EVALUATION', 'COMPLETED', 'FAILED', 'CANCELLED', 'TIMED_OUT')),
    CONSTRAINT chk_ci_exec_gate CHECK (gate_decision IS NULL OR gate_decision IN ('PASS', 'BLOCK', 'REVIEW_REQUIRED')),
    CONSTRAINT chk_ci_exec_scope CHECK (authorization_scope IN ('SOURCE_STAGE_ONLY'))
);

CREATE INDEX idx_ci_exec_org_created ON ci_pipeline_executions(organization_id, created_at DESC);
CREATE INDEX idx_ci_exec_proj_created ON ci_pipeline_executions(project_id, created_at DESC);
CREATE INDEX idx_ci_exec_status ON ci_pipeline_executions(status, created_at ASC);
CREATE UNIQUE INDEX uq_ci_exec_provider_run ON ci_pipeline_executions(integration_id, provider_run_id, provider_run_attempt)
    WHERE provider_run_id IS NOT NULL;
CREATE UNIQUE INDEX uq_ci_exec_idempotency ON ci_pipeline_executions(integration_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE ci_pipeline_execution_events (
    id UUID PRIMARY KEY,
    pipeline_execution_id UUID NOT NULL REFERENCES ci_pipeline_executions(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    event_sequence BIGINT NOT NULL,
    event_type VARCHAR(48) NOT NULL,
    previous_status VARCHAR(32),
    new_status VARCHAR(32) NOT NULL,
    details VARCHAR(400),
    occurred_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_ci_exec_event_seq UNIQUE (pipeline_execution_id, event_sequence)
);

CREATE INDEX idx_ci_exec_events_exec ON ci_pipeline_execution_events(pipeline_execution_id, event_sequence ASC);

CREATE TABLE ci_pipeline_gate_bindings (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    pipeline_execution_id UUID NOT NULL UNIQUE REFERENCES ci_pipeline_executions(id) ON DELETE CASCADE,
    candidate_id UUID REFERENCES deployment_candidates(id) ON DELETE SET NULL,
    evaluation_run_id UUID REFERENCES policy_evaluation_runs(id) ON DELETE SET NULL,
    decision_id UUID REFERENCES deployment_gate_decisions(id) ON DELETE SET NULL,
    source_checksum VARCHAR(64),
    environment VARCHAR(24) NOT NULL,
    gate_decision VARCHAR(24),
    eligible BOOLEAN NOT NULL DEFAULT FALSE,
    continuation_allowed BOOLEAN NOT NULL DEFAULT FALSE,
    authorization_scope VARCHAR(32) NOT NULL DEFAULT 'SOURCE_STAGE_ONLY',
    validity_state VARCHAR(24),
    denial_reason VARCHAR(400),
    evaluated_at TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_ci_gate_bind_org ON ci_pipeline_gate_bindings(organization_id, evaluated_at DESC);

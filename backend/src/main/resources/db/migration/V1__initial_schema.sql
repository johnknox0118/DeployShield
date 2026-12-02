-- DeployShield Phase 1 Initial PostgreSQL Schema
-- Aligned with frontend v2.2 API contract (src/types/index.ts & docs/BACKEND_API_CONTRACT.md)

CREATE TABLE organizations (
    id UUID PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    slug VARCHAR(80) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_organizations_slug UNIQUE (slug)
);

CREATE TABLE users (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    name VARCHAR(120) NOT NULL,
    email VARCHAR(254) NOT NULL,
    password_hash VARCHAR(120) NOT NULL,
    role VARCHAR(32) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_users_email UNIQUE (email),
    CONSTRAINT chk_users_role CHECK (role IN ('DEVELOPER', 'SECURITY_ANALYST', 'REVIEWER', 'ADMINISTRATOR'))
);
CREATE INDEX idx_users_org_id ON users(organization_id);

CREATE TABLE projects (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    created_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    name VARCHAR(80) NOT NULL,
    environment VARCHAR(24) NOT NULL,
    repo_type VARCHAR(24) NOT NULL,
    technology VARCHAR(80) NOT NULL,
    latest_scan_at TIMESTAMPTZ,
    risk_score INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    gate_result VARCHAR(16) NOT NULL DEFAULT 'PASS',
    status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_projects_org_name UNIQUE (organization_id, name),
    CONSTRAINT chk_projects_env CHECK (environment IN ('DEVELOPMENT', 'TESTING', 'PRODUCTION')),
    CONSTRAINT chk_projects_repo_type CHECK (repo_type IN ('ZIP', 'LOCAL', 'GIT', 'CONTAINER')),
    CONSTRAINT chk_projects_gate CHECK (gate_result IN ('PASS', 'WARN', 'FAIL')),
    CONSTRAINT chk_projects_status CHECK (status IN ('ACTIVE', 'ARCHIVED')),
    CONSTRAINT chk_projects_risk_score CHECK (risk_score >= 0 AND risk_score <= 100)
);
CREATE INDEX idx_projects_org_updated ON projects(organization_id, updated_at DESC);

CREATE TABLE project_sources (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    type VARCHAR(16) NOT NULL,
    label VARCHAR(512) NOT NULL,
    size_bytes BIGINT,
    storage_path VARCHAR(512),
    sha256_digest VARCHAR(64),
    status VARCHAR(16) NOT NULL DEFAULT 'RECEIVED',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_project_sources_type CHECK (type IN ('ZIP', 'GIT')),
    CONSTRAINT chk_project_sources_status CHECK (status IN ('RECEIVED', 'READY', 'REJECTED'))
);
CREATE INDEX idx_project_sources_project ON project_sources(project_id, created_at DESC);

CREATE TABLE scans (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    source_id UUID REFERENCES project_sources(id) ON DELETE SET NULL,
    triggered_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    status VARCHAR(16) NOT NULL DEFAULT 'RUNNING',
    environment VARCHAR(24) NOT NULL,
    policy_profile VARCHAR(60) NOT NULL,
    scanners_csv VARCHAR(255) NOT NULL,
    findings_count INTEGER NOT NULL DEFAULT 0,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    version_tag VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_scans_status CHECK (status IN ('COMPLETED', 'RUNNING', 'FAILED', 'CANCELLED')),
    CONSTRAINT chk_scans_env CHECK (environment IN ('DEVELOPMENT', 'TESTING', 'PRODUCTION'))
);
CREATE INDEX idx_scans_project_started ON scans(project_id, started_at DESC);

CREATE TABLE findings (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    type VARCHAR(32) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    source VARCHAR(80) NOT NULL,
    resource VARCHAR(255),
    file_path VARCHAR(512),
    line_start INTEGER,
    line_end INTEGER,
    cve VARCHAR(64),
    policy_code VARCHAR(64),
    package_name VARCHAR(180),
    installed_version VARCHAR(80),
    fixed_version VARCHAR(80),
    context_score INTEGER,
    status VARCHAR(24) NOT NULL DEFAULT 'OPEN',
    fix_available BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    environment VARCHAR(24),
    evidence TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_findings_type CHECK (type IN ('VULNERABILITY', 'MISCONFIGURATION', 'SECRET', 'LICENSE', 'POLICY')),
    CONSTRAINT chk_findings_severity CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    CONSTRAINT chk_findings_status CHECK (status IN ('OPEN', 'ACCEPTED', 'RESOLVED', 'FALSE_POSITIVE')),
    CONSTRAINT chk_findings_context_score CHECK (context_score IS NULL OR (context_score >= 0 AND context_score <= 100))
);
CREATE INDEX idx_findings_project_status_sev ON findings(project_id, status, severity);
CREATE INDEX idx_findings_scan_id ON findings(scan_id);

CREATE TABLE sbom_components (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    name VARCHAR(180) NOT NULL,
    version VARCHAR(80) NOT NULL,
    ecosystem VARCHAR(40) NOT NULL,
    dependency_type VARCHAR(16) NOT NULL,
    license VARCHAR(80) NOT NULL,
    vulnerabilities_count INTEGER NOT NULL DEFAULT 0,
    fix_status VARCHAR(32) NOT NULL,
    parent_component VARCHAR(180),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_sbom_dep_type CHECK (dependency_type IN ('DIRECT', 'TRANSITIVE'))
);
CREATE INDEX idx_sbom_project_scan ON sbom_components(project_id, scan_id);

CREATE TABLE risk_assessments (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    base_risk INTEGER NOT NULL,
    contextual_risk INTEGER NOT NULL,
    exposure_score INTEGER NOT NULL,
    privilege_score INTEGER NOT NULL,
    sensitivity_score INTEGER NOT NULL,
    environment_score INTEGER NOT NULL,
    fix_availability_score INTEGER NOT NULL,
    policy_importance_score INTEGER NOT NULL,
    explanation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_risk_finding UNIQUE (finding_id)
);
CREATE INDEX idx_risk_project ON risk_assessments(project_id);

CREATE TABLE graph_nodes (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    node_key VARCHAR(120) NOT NULL,
    label VARCHAR(180) NOT NULL,
    type VARCHAR(24) NOT NULL,
    risk VARCHAR(16) NOT NULL,
    detail VARCHAR(500),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_graph_nodes_project_key UNIQUE (project_id, node_key),
    CONSTRAINT chk_graph_node_type CHECK (type IN ('INTERNET', 'ENDPOINT', 'SERVICE', 'CONTAINER', 'DEPENDENCY', 'SECRET', 'IDENTITY', 'DATABASE', 'FILE', 'FINDING')),
    CONSTRAINT chk_graph_node_risk CHECK (risk IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'))
);

CREATE TABLE graph_edges (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    source_node_id UUID NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    target_node_id UUID NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    type VARCHAR(24) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_graph_edge_type CHECK (type IN ('EXPOSES', 'CONTAINS', 'DEPENDS_ON', 'CONNECTS_TO', 'USES_SECRET', 'HAS_PERMISSION', 'AFFECTED_BY'))
);
CREATE INDEX idx_graph_edges_project ON graph_edges(project_id);

CREATE TABLE remediation_actions (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    recommendation TEXT NOT NULL,
    score_delta INTEGER NOT NULL,
    effort VARCHAR(16) NOT NULL,
    policy_name VARCHAR(120) NOT NULL,
    verification VARCHAR(255) NOT NULL,
    state VARCHAR(24) NOT NULL DEFAULT 'PRIORITIZED',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_remediation_effort CHECK (effort IN ('LOW', 'MEDIUM', 'HIGH')),
    CONSTRAINT chk_remediation_state CHECK (state IN ('PRIORITIZED', 'PLANNED', 'COMPLETED'))
);
CREATE INDEX idx_remediation_project_state ON remediation_actions(project_id, state);

CREATE TABLE policies (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    policy_code VARCHAR(64) NOT NULL,
    name VARCHAR(160) NOT NULL,
    description TEXT NOT NULL,
    severity VARCHAR(16) NOT NULL,
    blocking BOOLEAN NOT NULL DEFAULT FALSE,
    environment_scope VARCHAR(24) NOT NULL,
    threshold INTEGER NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_policies_org_code UNIQUE (organization_id, policy_code),
    CONSTRAINT chk_policies_threshold CHECK (threshold >= 0)
);

CREATE TABLE gate_evaluations (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    environment VARCHAR(24) NOT NULL,
    result VARCHAR(16) NOT NULL,
    explanation TEXT NOT NULL,
    rules_json TEXT NOT NULL,
    evaluated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_gate_eval_result CHECK (result IN ('PASS', 'WARN', 'FAIL'))
);
CREATE INDEX idx_gate_eval_project_env ON gate_evaluations(project_id, environment, evaluated_at DESC);

CREATE TABLE reports (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    created_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    name VARCHAR(160) NOT NULL,
    format VARCHAR(16) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_reports_format CHECK (format IN ('PDF', 'JSON', 'CSV'))
);

CREATE TABLE notifications (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    recipient_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    message TEXT NOT NULL,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    notified_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_notifications_recipient_unread ON notifications(recipient_user_id, is_read, notified_at DESC);

CREATE TABLE audit_events (
    id UUID PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL,
    organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_email VARCHAR(254) NOT NULL,
    action VARCHAR(120) NOT NULL,
    resource VARCHAR(180) NOT NULL,
    project_name VARCHAR(120) NOT NULL,
    result VARCHAR(16) NOT NULL,
    source_ip VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_audit_result CHECK (result IN ('SUCCESS', 'DENIED'))
);
CREATE INDEX idx_audit_org_occurred ON audit_events(organization_id, occurred_at DESC);

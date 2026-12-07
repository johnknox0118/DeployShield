-- DeployShield Phase 10: Container Artifact Security, Cosign Trust Policies,
-- Provenance Verification, ARTIFACT_DEPLOYMENT Authorization, Real Kubernetes Admission
-- Control, Scheduled Scanning, Continuous Reassessment, and Security/Compliance Reporting.
-- Strictly additive migration: V1-V9 tables and historical evidence remain untouched.

CREATE TABLE artifact_registries (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(120) NOT NULL,
    registry_host VARCHAR(255) NOT NULL,
    registry_type VARCHAR(24) NOT NULL,
    base_url VARCHAR(500) NOT NULL,
    tls_verify BOOLEAN NOT NULL DEFAULT TRUE,
    allow_private_network BOOLEAN NOT NULL DEFAULT FALSE,
    ca_certificate_pem TEXT,
    auth_mode VARCHAR(24) NOT NULL,
    encrypted_username TEXT,
    encrypted_secret TEXT,
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    connectivity_status VARCHAR(24) NOT NULL DEFAULT 'NOT_TESTED',
    connectivity_message VARCHAR(300),
    last_verified_at TIMESTAMPTZ,
    created_by_email VARCHAR(254) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_art_reg_org_name UNIQUE (organization_id, name),
    CONSTRAINT chk_art_reg_type CHECK (registry_type IN ('OCI_V2', 'DOCKER_HUB', 'GHCR', 'ECR', 'GAR', 'ACR', 'LOCAL_DEV')),
    CONSTRAINT chk_art_reg_auth CHECK (auth_mode IN ('ANONYMOUS', 'BASIC_TOKEN', 'BEARER')),
    CONSTRAINT chk_art_reg_status CHECK (status IN ('ACTIVE', 'DISABLED')),
    CONSTRAINT chk_art_reg_conn CHECK (connectivity_status IN ('NOT_TESTED', 'VERIFIED', 'FAILED'))
);
CREATE INDEX idx_art_reg_org_host ON artifact_registries(organization_id, registry_host);

CREATE TABLE artifact_trust_policies (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    name VARCHAR(160) NOT NULL,
    description TEXT,
    signer_type VARCHAR(24) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    active_version_id UUID,
    created_by_email VARCHAR(254) NOT NULL,
    version_lock BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_trust_pol_org_name UNIQUE (organization_id, name),
    CONSTRAINT chk_trust_pol_signer CHECK (signer_type IN ('COSIGN_KEY', 'COSIGN_KEYLESS')),
    CONSTRAINT chk_trust_pol_status CHECK (status IN ('ACTIVE', 'INACTIVE', 'REVOKED'))
);
CREATE INDEX idx_trust_pol_org_proj ON artifact_trust_policies(organization_id, project_id, status);

CREATE TABLE artifact_trust_policy_versions (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    trust_policy_id UUID NOT NULL REFERENCES artifact_trust_policies(id) ON DELETE CASCADE,
    version_number INTEGER NOT NULL,
    status VARCHAR(24) NOT NULL,
    public_key_pem TEXT,
    key_fingerprint_sha256 VARCHAR(64),
    oidc_issuer VARCHAR(300),
    subject_pattern VARCHAR(300),
    allowed_builder_ids_json TEXT,
    require_rekor BOOLEAN NOT NULL DEFAULT FALSE,
    immutable_checksum VARCHAR(64) NOT NULL,
    activated_by_email VARCHAR(254),
    activated_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_trust_pol_ver_num UNIQUE (trust_policy_id, version_number),
    CONSTRAINT chk_trust_ver_status CHECK (status IN ('ACTIVE', 'INACTIVE', 'REVOKED'))
);
CREATE INDEX idx_trust_pol_ver_pol ON artifact_trust_policy_versions(trust_policy_id, version_number DESC);

CREATE TABLE container_artifacts (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    registry_id UUID REFERENCES artifact_registries(id) ON DELETE SET NULL,
    pipeline_execution_id UUID REFERENCES ci_pipeline_executions(id) ON DELETE SET NULL,
    source_id UUID REFERENCES project_sources(id) ON DELETE SET NULL,
    source_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    registry_host VARCHAR(255) NOT NULL,
    repository_name VARCHAR(255) NOT NULL,
    requested_tag VARCHAR(128),
    requested_ref VARCHAR(512) NOT NULL,
    manifest_digest VARCHAR(128),
    digest_algorithm VARCHAR(24),
    manifest_media_type VARCHAR(160),
    architecture VARCHAR(32),
    os_name VARCHAR(32),
    is_multi_platform_index BOOLEAN NOT NULL DEFAULT FALSE,
    config_digest VARCHAR(128),
    config_media_type VARCHAR(160),
    layer_digests_json TEXT,
    compressed_size_bytes BIGINT,
    source_commit_sha VARCHAR(64),
    source_repo_url VARCHAR(500),
    digest_verification_status VARCHAR(32) NOT NULL,
    verification_error VARCHAR(400),
    immutable_reference VARCHAR(600),
    created_by_email VARCHAR(254) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_art_digest_status CHECK (digest_verification_status IN ('PENDING', 'VERIFIED', 'FAILED', 'MISMATCH', 'TAG_ONLY_UNPINNED'))
);
CREATE INDEX idx_artifacts_org_proj ON container_artifacts(organization_id, project_id, created_at DESC);
CREATE INDEX idx_artifacts_digest ON container_artifacts(organization_id, manifest_digest);

CREATE TABLE artifact_scan_jobs (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    artifact_id UUID NOT NULL REFERENCES container_artifacts(id) ON DELETE CASCADE,
    status VARCHAR(24) NOT NULL,
    scanner_version VARCHAR(80),
    trivy_db_version VARCHAR(120),
    archive_sha256 VARCHAR(64),
    finding_count INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    secret_count INTEGER NOT NULL DEFAULT 0,
    misconfig_count INTEGER NOT NULL DEFAULT 0,
    storage_rel_path VARCHAR(260),
    cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
    error_code VARCHAR(64),
    error_message VARCHAR(400),
    triggered_by_email VARCHAR(254) NOT NULL,
    queued_at TIMESTAMPTZ NOT NULL,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_art_scan_status CHECK (status IN ('QUEUED', 'ACQUIRING', 'VERIFYING', 'SCANNING', 'ANALYZING', 'COMPLETED', 'FAILED', 'CANCELLED', 'TIMED_OUT'))
);
CREATE INDEX idx_art_scan_jobs_art ON artifact_scan_jobs(artifact_id, queued_at DESC);
CREATE INDEX idx_art_scan_jobs_org ON artifact_scan_jobs(organization_id, status, queued_at DESC);

CREATE TABLE artifact_findings (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    artifact_id UUID NOT NULL REFERENCES container_artifacts(id) ON DELETE CASCADE,
    artifact_scan_id UUID NOT NULL REFERENCES artifact_scan_jobs(id) ON DELETE CASCADE,
    dedup_key VARCHAR(128) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    type VARCHAR(32) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    layer_digest VARCHAR(128),
    target VARCHAR(260),
    package_name VARCHAR(180),
    installed_version VARCHAR(80),
    fixed_version VARCHAR(80),
    cve VARCHAR(64),
    purl VARCHAR(320),
    fix_available BOOLEAN NOT NULL DEFAULT FALSE,
    kev_listed BOOLEAN NOT NULL DEFAULT FALSE,
    epss_score DOUBLE PRECISION,
    cvss_score DOUBLE PRECISION,
    contextual_score DOUBLE PRECISION,
    uncertainty_upper DOUBLE PRECISION,
    evidence_redacted TEXT,
    raw_source VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_art_finding_type CHECK (type IN ('VULNERABILITY', 'MISCONFIGURATION', 'SECRET', 'LICENSE', 'POLICY')),
    CONSTRAINT chk_art_finding_sev CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'))
);
CREATE INDEX idx_art_findings_scan ON artifact_findings(artifact_scan_id, severity);
CREATE INDEX idx_art_findings_art ON artifact_findings(artifact_id, created_at DESC);

CREATE TABLE artifact_sbom_records (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    artifact_id UUID NOT NULL REFERENCES container_artifacts(id) ON DELETE CASCADE,
    artifact_scan_id UUID NOT NULL UNIQUE REFERENCES artifact_scan_jobs(id) ON DELETE CASCADE,
    source_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    format VARCHAR(32) NOT NULL,
    spec_version VARCHAR(24) NOT NULL,
    component_count INTEGER NOT NULL DEFAULT 0,
    sha256_digest VARCHAR(64) NOT NULL,
    storage_key VARCHAR(260) NOT NULL,
    components_summary_json TEXT NOT NULL,
    source_diff_json TEXT,
    generated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_art_sbom_art ON artifact_sbom_records(artifact_id, generated_at DESC);

CREATE TABLE artifact_signature_verifications (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    artifact_id UUID NOT NULL REFERENCES container_artifacts(id) ON DELETE CASCADE,
    trust_policy_id UUID REFERENCES artifact_trust_policies(id) ON DELETE SET NULL,
    trust_policy_version_id UUID REFERENCES artifact_trust_policy_versions(id) ON DELETE SET NULL,
    verification_status VARCHAR(32) NOT NULL,
    signer_type VARCHAR(24),
    signer_identity VARCHAR(300),
    key_fingerprint_sha256 VARCHAR(64),
    signature_digest VARCHAR(128),
    rekor_verified BOOLEAN NOT NULL DEFAULT FALSE,
    verifier_version VARCHAR(80),
    diagnostic_message VARCHAR(400),
    raw_evidence_json TEXT,
    verified_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_art_sig_status CHECK (verification_status IN ('VERIFIED', 'MISSING', 'INVALID_SIGNATURE', 'UNTRUSTED_SIGNER', 'REVOKED', 'ERROR'))
);
CREATE INDEX idx_art_sig_art ON artifact_signature_verifications(artifact_id, verified_at DESC);

CREATE TABLE artifact_provenance_verifications (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    artifact_id UUID NOT NULL REFERENCES container_artifacts(id) ON DELETE CASCADE,
    trust_policy_id UUID REFERENCES artifact_trust_policies(id) ON DELETE SET NULL,
    trust_policy_version_id UUID REFERENCES artifact_trust_policy_versions(id) ON DELETE SET NULL,
    verification_status VARCHAR(32) NOT NULL,
    predicate_type VARCHAR(240),
    subject_digest VARCHAR(128),
    subject_matches_artifact BOOLEAN NOT NULL DEFAULT FALSE,
    builder_id VARCHAR(300),
    source_repository VARCHAR(500),
    source_commit_sha VARCHAR(64),
    source_commit_matches BOOLEAN NOT NULL DEFAULT FALSE,
    source_stage_decision VARCHAR(24),
    verifier_version VARCHAR(80),
    diagnostic_message VARCHAR(400),
    raw_predicate_json TEXT,
    verified_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_art_prov_status CHECK (verification_status IN ('VERIFIED', 'MISSING', 'INVALID_ATTESTATION', 'DIGEST_MISMATCH', 'UNTRUSTED_BUILDER', 'SOURCE_MISMATCH', 'ERROR'))
);
CREATE INDEX idx_art_prov_art ON artifact_provenance_verifications(artifact_id, verified_at DESC);

CREATE TABLE artifact_risk_assessments (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    artifact_id UUID NOT NULL REFERENCES container_artifacts(id) ON DELETE CASCADE,
    artifact_scan_id UUID NOT NULL REFERENCES artifact_scan_jobs(id) ON DELETE CASCADE,
    environment VARCHAR(24) NOT NULL,
    engine_version VARCHAR(32) NOT NULL,
    risk_index DOUBLE PRECISION NOT NULL,
    max_finding_score DOUBLE PRECISION NOT NULL,
    max_uncertainty_upper DOUBLE PRECISION NOT NULL,
    evidence_coverage_pct DOUBLE PRECISION NOT NULL,
    graph_risk_summary_json TEXT NOT NULL,
    score_breakdown_json TEXT NOT NULL,
    explanation TEXT NOT NULL,
    assessed_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_art_risk_art ON artifact_risk_assessments(artifact_id, assessed_at DESC);

CREATE TABLE kubernetes_clusters (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(120) NOT NULL,
    cluster_identifier VARCHAR(120) NOT NULL,
    environment VARCHAR(24) NOT NULL,
    enforcement_mode VARCHAR(16) NOT NULL DEFAULT 'ENFORCE',
    protect_unregistered_namespaces BOOLEAN NOT NULL DEFAULT TRUE,
    excluded_namespaces_json TEXT NOT NULL,
    webhook_token_hash VARCHAR(128) NOT NULL UNIQUE,
    webhook_token_prefix VARCHAR(32) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    fail_policy VARCHAR(16) NOT NULL DEFAULT 'Fail',
    last_admission_at TIMESTAMPTZ,
    created_by_email VARCHAR(254) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_k8s_cluster_org_name UNIQUE (organization_id, name),
    CONSTRAINT uq_k8s_cluster_org_ident UNIQUE (organization_id, cluster_identifier),
    CONSTRAINT chk_k8s_cluster_env CHECK (environment IN ('DEVELOPMENT', 'TESTING', 'STAGING', 'PRODUCTION')),
    CONSTRAINT chk_k8s_cluster_mode CHECK (enforcement_mode IN ('ENFORCE', 'AUDIT')),
    CONSTRAINT chk_k8s_cluster_status CHECK (status IN ('ACTIVE', 'DISABLED')),
    CONSTRAINT chk_k8s_cluster_fail CHECK (fail_policy IN ('Fail', 'Ignore'))
);
CREATE INDEX idx_k8s_cluster_org ON kubernetes_clusters(organization_id, status);

CREATE TABLE cluster_namespace_bindings (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id UUID NOT NULL REFERENCES kubernetes_clusters(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    namespace_name VARCHAR(128) NOT NULL,
    environment VARCHAR(24) NOT NULL,
    enforcement_override VARCHAR(16) NOT NULL DEFAULT 'INHERIT',
    created_by_email VARCHAR(254) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_cluster_ns_bind UNIQUE (cluster_id, namespace_name),
    CONSTRAINT chk_ns_bind_env CHECK (environment IN ('DEVELOPMENT', 'TESTING', 'STAGING', 'PRODUCTION')),
    CONSTRAINT chk_ns_bind_mode CHECK (enforcement_override IN ('INHERIT', 'ENFORCE', 'AUDIT'))
);
CREATE INDEX idx_cluster_ns_proj ON cluster_namespace_bindings(organization_id, project_id);

CREATE TABLE artifact_policy_evaluations (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    artifact_id UUID NOT NULL REFERENCES container_artifacts(id) ON DELETE CASCADE,
    artifact_scan_id UUID REFERENCES artifact_scan_jobs(id) ON DELETE SET NULL,
    environment VARCHAR(24) NOT NULL,
    cluster_id UUID REFERENCES kubernetes_clusters(id) ON DELETE SET NULL,
    namespace_name VARCHAR(128),
    engine_version VARCHAR(32) NOT NULL,
    decision VARCHAR(24) NOT NULL,
    eligible BOOLEAN NOT NULL,
    blocking_violation_count INTEGER NOT NULL,
    review_requirement_count INTEGER NOT NULL,
    advisory_count INTEGER NOT NULL,
    unknown_evidence_count INTEGER NOT NULL,
    policy_versions_json TEXT NOT NULL,
    rule_results_json TEXT NOT NULL,
    explanation TEXT NOT NULL,
    evaluated_by_email VARCHAR(254) NOT NULL,
    evaluated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_art_pol_decision CHECK (decision IN ('PASS', 'BLOCK', 'REVIEW_REQUIRED'))
);
CREATE INDEX idx_art_pol_eval_art ON artifact_policy_evaluations(artifact_id, evaluated_at DESC);

CREATE TABLE artifact_deployment_authorizations (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    artifact_id UUID NOT NULL REFERENCES container_artifacts(id) ON DELETE CASCADE,
    policy_evaluation_id UUID NOT NULL REFERENCES artifact_policy_evaluations(id) ON DELETE CASCADE,
    artifact_scan_id UUID REFERENCES artifact_scan_jobs(id) ON DELETE SET NULL,
    signature_verification_id UUID REFERENCES artifact_signature_verifications(id) ON DELETE SET NULL,
    provenance_verification_id UUID REFERENCES artifact_provenance_verifications(id) ON DELETE SET NULL,
    manifest_digest VARCHAR(128),
    immutable_reference VARCHAR(600),
    cluster_id UUID REFERENCES kubernetes_clusters(id) ON DELETE SET NULL,
    namespace_name VARCHAR(128),
    environment VARCHAR(24) NOT NULL,
    authorization_scope VARCHAR(32) NOT NULL DEFAULT 'ARTIFACT_DEPLOYMENT',
    decision VARCHAR(24) NOT NULL,
    eligible BOOLEAN NOT NULL,
    validity_status VARCHAR(24) NOT NULL DEFAULT 'VALID',
    invalidation_reason TEXT,
    policy_versions_json TEXT NOT NULL,
    trust_policy_version_checksum VARCHAR(64),
    valid_until TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_art_auth_scope CHECK (authorization_scope IN ('ARTIFACT_DEPLOYMENT')),
    CONSTRAINT chk_art_auth_dec CHECK (decision IN ('PASS', 'BLOCK', 'REVIEW_REQUIRED')),
    CONSTRAINT chk_art_auth_val CHECK (validity_status IN ('VALID', 'STALE', 'INVALIDATED', 'EXPIRED'))
);
CREATE INDEX idx_art_auth_lookup ON artifact_deployment_authorizations(organization_id, manifest_digest, environment, validity_status, decided_at DESC);
CREATE INDEX idx_art_auth_art ON artifact_deployment_authorizations(artifact_id, decided_at DESC);

CREATE TABLE kubernetes_admission_events (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cluster_id UUID NOT NULL REFERENCES kubernetes_clusters(id) ON DELETE CASCADE,
    project_id UUID REFERENCES projects(id) ON DELETE SET NULL,
    artifact_id UUID REFERENCES container_artifacts(id) ON DELETE SET NULL,
    authorization_id UUID REFERENCES artifact_deployment_authorizations(id) ON DELETE SET NULL,
    admission_uid VARCHAR(128) NOT NULL,
    operation VARCHAR(32) NOT NULL,
    resource_kind VARCHAR(64) NOT NULL,
    namespace_name VARCHAR(128) NOT NULL,
    resource_name VARCHAR(255) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT FALSE,
    allowed BOOLEAN NOT NULL,
    enforcement_mode VARCHAR(16) NOT NULL,
    decision_outcome VARCHAR(48) NOT NULL,
    latency_ms BIGINT NOT NULL,
    images_inspected_json TEXT NOT NULL,
    denial_reasons_json TEXT NOT NULL,
    authorization_status VARCHAR(64),
    evaluated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_k8s_adm_events_org ON kubernetes_admission_events(organization_id, evaluated_at DESC);
CREATE INDEX idx_k8s_adm_events_cluster ON kubernetes_admission_events(cluster_id, evaluated_at DESC);

CREATE TABLE report_jobs (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    artifact_id UUID REFERENCES container_artifacts(id) ON DELETE SET NULL,
    report_type VARCHAR(32) NOT NULL,
    format VARCHAR(16) NOT NULL,
    status VARCHAR(24) NOT NULL,
    title VARCHAR(200) NOT NULL,
    filename VARCHAR(200) NOT NULL,
    content_type VARCHAR(80) NOT NULL,
    byte_size BIGINT NOT NULL DEFAULT 0,
    sha256_digest VARCHAR(64) NOT NULL,
    storage_key VARCHAR(260) NOT NULL,
    compliance_summary_json TEXT NOT NULL,
    generated_by_email VARCHAR(254) NOT NULL,
    generated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_rep_job_type CHECK (report_type IN ('PROJECT_SECURITY', 'ARTIFACT_SECURITY', 'COMPLIANCE_MAPPING', 'AUDIT_EVIDENCE', 'PORTFOLIO_SUMMARY')),
    CONSTRAINT chk_rep_job_fmt CHECK (format IN ('PDF', 'CSV', 'JSON', 'CYCLONEDX')),
    CONSTRAINT chk_rep_job_status CHECK (status IN ('COMPLETED', 'FAILED'))
);
CREATE INDEX idx_rep_jobs_org ON report_jobs(organization_id, generated_at DESC);

CREATE TABLE scan_schedules (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target_type VARCHAR(24) NOT NULL,
    artifact_id UUID REFERENCES container_artifacts(id) ON DELETE CASCADE,
    name VARCHAR(160) NOT NULL,
    cadence VARCHAR(24) NOT NULL,
    cron_expression VARCHAR(80),
    environment VARCHAR(24) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at TIMESTAMPTZ,
    next_run_at TIMESTAMPTZ NOT NULL,
    last_run_status VARCHAR(32),
    last_run_ref_id UUID,
    created_by_email VARCHAR(254) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_sched_target CHECK (target_type IN ('PROJECT_SOURCE', 'CONTAINER_ARTIFACT')),
    CONSTRAINT chk_sched_cadence CHECK (cadence IN ('DAILY', 'WEEKLY', 'CRON'))
);
CREATE INDEX idx_scan_sched_due ON scan_schedules(enabled, next_run_at ASC);

CREATE TABLE reassessment_jobs (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    trigger_reason VARCHAR(64) NOT NULL,
    trigger_ref VARCHAR(160),
    artifacts_evaluated INTEGER NOT NULL DEFAULT 0,
    authorizations_invalidated INTEGER NOT NULL DEFAULT 0,
    notifications_emitted INTEGER NOT NULL DEFAULT 0,
    status VARCHAR(24) NOT NULL,
    summary TEXT NOT NULL,
    executed_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_reassess_status CHECK (status IN ('COMPLETED', 'FAILED'))
);
CREATE INDEX idx_reassess_org ON reassessment_jobs(organization_id, executed_at DESC);

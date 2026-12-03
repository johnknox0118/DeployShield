-- DeployShield Phase 2: Project descriptions, source lifecycle metadata, static file inventory, and audit extensions

ALTER TABLE projects
    ADD COLUMN description VARCHAR(500);

ALTER TABLE project_sources
    ADD COLUMN created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN original_filename VARCHAR(255),
    ADD COLUMN repository_url VARCHAR(512),
    ADD COLUMN commit_sha VARCHAR(64),
    ADD COLUMN file_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN extracted_size_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN storage_key VARCHAR(128),
    ADD COLUMN lifecycle_state VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    ADD COLUMN failure_reason VARCHAR(300),
    ADD CONSTRAINT chk_project_sources_lifecycle
        CHECK (lifecycle_state IN ('PENDING', 'PROCESSING', 'READY', 'FAILED', 'DELETING'));

CREATE INDEX idx_project_sources_lifecycle ON project_sources(lifecycle_state);

CREATE TABLE source_files (
    id UUID PRIMARY KEY,
    source_id UUID NOT NULL REFERENCES project_sources(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    relative_path VARCHAR(512) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    file_extension VARCHAR(32),
    category VARCHAR(48) NOT NULL,
    size_bytes BIGINT NOT NULL,
    sha256_digest VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_source_files_source_path UNIQUE (source_id, relative_path),
    CONSTRAINT chk_source_files_category CHECK (
        category IN ('CONTAINER', 'DEPENDENCY', 'CI_CD', 'IAC', 'ENV_CONFIG', 'SBOM', 'OTHER')
    ),
    CONSTRAINT chk_source_files_size CHECK (size_bytes >= 0)
);

CREATE INDEX idx_source_files_source_cat ON source_files(source_id, category);
CREATE INDEX idx_source_files_project ON source_files(project_id);

ALTER TABLE audit_events
    ADD COLUMN target_resource_id UUID,
    ADD COLUMN correlation_id VARCHAR(64),
    ADD COLUMN metadata_json TEXT;

CREATE INDEX idx_audit_org_action_result ON audit_events(organization_id, action, result, occurred_at DESC);

-- Standalone academic evaluation schema (never imported by production Flyway migrations)

CREATE TABLE IF NOT EXISTS research_samples (
    sample_id VARCHAR(64) PRIMARY KEY,
    scenario_name VARCHAR(128) NOT NULL,
    record_origin VARCHAR(32) NOT NULL CHECK (record_origin = 'SYNTHETIC_CONTROLLED'),
    fixture_path VARCHAR(256) NOT NULL,
    expected_ecosystem VARCHAR(32),
    expected_cycles BOOLEAN NOT NULL DEFAULT FALSE,
    expected_incomplete_graph BOOLEAN NOT NULL DEFAULT FALSE,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS research_finding_vectors (
    vector_id VARCHAR(64) PRIMARY KEY,
    sample_id VARCHAR(64) NOT NULL REFERENCES research_samples(sample_id),
    comparison_key VARCHAR(128) NOT NULL,
    synthetic_cve VARCHAR(32),
    severity VARCHAR(16) NOT NULL,
    cvss_base_score NUMERIC(4,1),
    epss_probability NUMERIC(6,5),
    kev_status VARCHAR(24) NOT NULL,
    expected_fix_state VARCHAR(24) NOT NULL
);

CREATE TABLE IF NOT EXISTS research_sbom_vectors (
    component_vector_id VARCHAR(64) PRIMARY KEY,
    sample_id VARCHAR(64) NOT NULL REFERENCES research_samples(sample_id),
    purl VARCHAR(256),
    name VARCHAR(128) NOT NULL,
    version VARCHAR(64) NOT NULL,
    ecosystem VARCHAR(32) NOT NULL,
    dependency_type VARCHAR(16) NOT NULL CHECK (dependency_type IN ('direct', 'transitive', 'unknown')),
    dependency_depth INTEGER
);

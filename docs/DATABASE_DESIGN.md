# DeployShield Database Design (Phase 1)

## 1. Database Engine & Migration Strategy

- **Engine**: PostgreSQL 16 (`UTC` JDBC timezone)
- **Migration tool**: Flyway (`classpath:db/migration`), `baseline-on-migrate: false`
- **Hibernate validation**: `spring.jpa.hibernate.ddl-auto: validate` ensures JPA entity mappings match the Flyway schema on startup (`open-in-view: false`).
- **Primary keys**: Application-generated UUIDs (`GenerationType.UUID`), avoiding sequential ID enumeration across tenants.

## 2. Tenancy & Ownership Model

Every customer-owned resource sits inside an **`Organization`** boundary:
- `users.organization_id -> organizations(id)` (`ON DELETE RESTRICT`)
- `projects.organization_id -> organizations(id)` (`ON DELETE CASCADE`)
- `policies.organization_id -> organizations(id)` (`ON DELETE CASCADE`)
- Project child tables (`project_sources`, `scans`, `findings`, `sbom_components`, `risk_assessments`, `graph_nodes`, `graph_edges`, `remediation_actions`, `gate_evaluations`, `reports`, `notifications`) carry `project_id -> projects(id) ON DELETE CASCADE`.

Server-side authorization (`ProjectAccessGuard`) checks `projects.existsByIdAndOrganizationId(projectId, principal.organizationId)` so users cannot access or mutate resources outside their organization even if they guess a UUID.

## 3. Entity-Relationship Overview

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ USERS : contains
    ORGANIZATIONS ||--o{ PROJECTS : owns
    ORGANIZATIONS ||--o{ POLICIES : defines
    ORGANIZATIONS ||--o{ AUDIT_EVENTS : logs
    USERS ||--o{ PROJECTS : creates
    USERS ||--o{ SCANS : triggers
    USERS ||--o{ REPORTS : creates
    USERS ||--o{ NOTIFICATIONS : receives
    PROJECTS ||--o{ PROJECT_SOURCES : has
    PROJECTS ||--o{ SCANS : runs
    PROJECTS ||--o{ FINDINGS : tracks
    PROJECTS ||--o{ SBOM_COMPONENTS : inventories
    PROJECTS ||--o{ RISK_ASSESSMENTS : scores
    PROJECTS ||--o{ GRAPH_NODES : models
    PROJECTS ||--o{ GRAPH_EDGES : links
    PROJECTS ||--o{ REMEDIATION_ACTIONS : plans
    PROJECTS ||--o{ GATE_EVALUATIONS : gates
    PROJECTS ||--o{ REPORTS : exports
    PROJECTS ||--o{ NOTIFICATIONS : alerts
    PROJECT_SOURCES ||--o{ SCANS : supplies
    SCANS ||--o{ FINDINGS : discovers
    SCANS ||--o{ SBOM_COMPONENTS : generates
    SCANS ||--o{ GATE_EVALUATIONS : informs
    FINDINGS ||--o| RISK_ASSESSMENTS : evaluated_by
    FINDINGS ||--o{ REMEDIATION_ACTIONS : addressed_by
    GRAPH_NODES ||--o{ GRAPH_EDGES : connects
```

## 4. Tables, Constraints, and Indexes (`V1` + `V2` + `V3__phase3_scanner_findings_sbom.sql`)

Phase 2 added `V2__phase2_project_sources_and_inventory.sql` without modifying `V1`.
Phase 3 added `V3__phase3_scanner_findings_sbom.sql` without modifying `V1` or `V2`:
- `scans`: added `organization_id`, `lifecycle_state` (`QUEUED|RUNNING|COMPLETED|FAILED|CANCELLED|TIMED_OUT`), `current_stage`, `progress_percent`, `queued_at`, `execution_started_at`, `duration_ms`, `scanner_version`, `db_version`, `db_updated_at`, `source_sha256`, `critical_count`, `high_count`, `medium_count`, `low_count`, `info_count`, `error_code`, `error_message`, `cancel_requested`, `heartbeat_at`, plus indexes (`idx_scans_org_started`, `idx_scans_lifecycle_heartbeat`, `idx_scans_source_lifecycle`).
- `findings`: extended severity check constraint to include `UNKNOWN`, widened `resource`/`installed_version`/`fixed_version`, added `organization_id`, `source_id`, `scanner_name`, `scanner_version`, `rule_id`, `original_severity`, `fingerprint`, `reference_urls_json`, `confidence_note`, `remediation`, and indexes (`idx_findings_org_sev_status`, `idx_findings_scan_fingerprint`).
- `scan_events`: monotonic `sequence_num` event store supporting authenticated SSE `Last-Event-ID` replay.
- `sbom_artifacts` & widened `sbom_components`: CycloneDX metadata (`format`, `spec_version`, `component_count`, `sha256_digest`, `scanner_version`, `storage_key`) and extracted component rows.
- `scanner_status`: persistent health and cache timestamps per scanner worker.

| Table | Purpose | Key Constraints | Primary Indexes |
|---|---|---|---|
| `organizations` | Multi-tenant boundary | `uq_organizations_slug` | PK `id` |
| `users` | Accounts & RBAC roles | `uq_users_email`, `chk_users_role` | `idx_users_org_id` |
| `projects` | Monitored services/apps | `uq_projects_org_name`, `chk_projects_env`, `chk_projects_repo_type`, `chk_projects_gate`, `chk_projects_status`, `chk_projects_risk_score` (`0..100`) | `idx_projects_org_updated` |
| `project_sources` | ZIP/Git source metadata | `chk_project_sources_type`, `chk_project_sources_status` | `idx_project_sources_project` |
| `scans` | Scan executions | `chk_scans_status`, `chk_scans_env` | `idx_scans_project_started` |
| `findings` | Normalized security issues | `chk_findings_type`, `chk_findings_severity`, `chk_findings_status`, `chk_findings_context_score` | `idx_findings_project_status_sev`, `idx_findings_scan_id` |
| `sbom_components` | CycloneDX components | `chk_sbom_dep_type` | `idx_sbom_project_scan` |
| `risk_assessments` | Contextual risk breakdown | `uq_risk_finding` (`1:1` with `findings`) | `idx_risk_project` |
| `graph_nodes` | Security topology nodes | `uq_graph_nodes_project_key`, `chk_graph_node_type`, `chk_graph_node_risk` | PK `id` |
| `graph_edges` | Topology relationships | `chk_graph_edge_type` | `idx_graph_edges_project` |
| `remediation_actions` | Fix plans & score deltas | `chk_remediation_effort`, `chk_remediation_state` | `idx_remediation_project_state` |
| `policies` | Organization gate rules | `uq_policies_org_code`, `chk_policies_threshold` (`>= 0`) | PK `id` |
| `gate_evaluations` | Pass/Warn/Fail gate decisions | `chk_gate_eval_result` | `idx_gate_eval_project_env` |
| `reports` | Report configurations | `chk_reports_format` | PK `id` |
| `notifications` | User security alerts | FK to `projects` & `users` | `idx_notifications_recipient_unread` |
| `audit_events` | Immutable security audit trail | `chk_audit_result` | `idx_audit_org_occurred` |

## 4b. Phase 4 Supply-Chain Intelligence & Comparison Schema (`V4__phase4_supply_chain_intelligence.sql`)

| Table | Purpose | Key Constraints / Indexes |
|---|---|---|
| `vulnerability_metadata` | Global NVD/OSV/EPSS/KEV cache | `uq_vuln_meta_cve_provider`, `idx_vuln_meta_cve` |
| `vulnerability_aliases` | Canonical CVE <-> GHSA/OSV mappings | `uq_vuln_alias_entry`, `idx_vuln_alias_lookup` |
| `kev_catalog_entries` | Synced CISA KEV catalog records | PK `cve_id` |
| `intelligence_provider_status` | Per-provider health, version & errors | PK `provider_key` |
| `intelligence_sync_history` | Manual/scheduled sync audit runs | `idx_intel_sync_provider` |
| `finding_review_history` | Immutable review/acceptance transitions | `idx_finding_review_finding` |
| `package_identities` | Normalized cross-ecosystem PURL/coord registry | `uq_package_identities_canonical_key` |
| `sbom_dependency_edges` | Persisted CycloneDX dependency DAG edges | `idx_sbom_edges_scan` |
| `component_vulnerabilities` | Finding <-> SBOM component provenance links | `uq_comp_vuln_finding_comp`, `idx_comp_vuln_scan` |
| `scan_comparisons` | Persisted deterministic cross-scan diff snapshots | `uq_scan_compare_pair` |

Phase 4 also extends `findings` (`comparison_key`, `purl`, CVSS metadata, CWEs, aliases, `fix_state`, `advisory_status`) and `sbom_components` / `sbom_artifacts` (`package_identity_id`, `bom_ref`, `purl`, `cpe`, `hashes_json`, `external_refs_json`, `relationship_confidence`, `dependency_depth`, `serial_number`, `incomplete_graph`).

## 5. Credential & Environment Handling

- Credentials are supplied exclusively via environment variables (`DB_URL`, `DB_USERNAME`, `DB_PASSWORD`).
- `backend/src/main/resources/application.yml` intentionally omits any default value for `DB_PASSWORD` so the application cannot accidentally boot with a hardcoded secret.
- Local PostgreSQL runs via root `docker-compose.yml` using `.env` (gitignored).

## Phase 5 Schema Extension (`V5__phase5_contextual_risk_engine.sql`)
- `risk_scoring_profiles` & `risk_profile_versions` (seeded with immutable `default-research-v1` baseline `1.0.0`, `dcrs-v1.0`)
- `asset_contexts` & `asset_context_history` (owner-configured environment tier, criticality, sensitivity, and service tier with strict NULL/`UNKNOWN` semantics)
- `deployment_evidence` & `finding_context_correlations` (static Dockerfile/Compose/K8s evidence & attribution confidence)
- `risk_evaluation_runs`, `finding_risk_assessments`, `risk_factor_assessments`, and `project_risk_summaries` (immutable historical DCRS runs, bounds, coverage, and per-factor provenance)

## Phase 6 Schema Extension (`V6__phase6_security_relationship_graph.sql`)
- `graph_generation_runs` & `security_graph_snapshots` (immutable snapshot metadata, `completeness_status`, `evidence_coverage_percent`, `ambiguous_edge_count`, `truncated_traversal`, missing context JSON)
- `security_graph_nodes` & `security_graph_edges` (deduplicated nodes by `stable_key` and directed edges by SHA-256 `canonical_key` with certainty, derivation method, and `Persistable<UUID>` batch inserts)
- `security_graph_evidence` (line-level static file/BOM provenance records)
- `potential_security_paths`, `potential_security_path_steps`, & `path_risk_assessments` (bounded JGraphT paths, ordered step traces, and `pp-v1.0` priority rationales)

## Phase 7 Schema Additions (`V7__phase7_remediation_engine.sql`)
- `remediation_rules` & `remediation_rule_versions` (`rk-v1.0` versioned remediation guidance)
- `remediation_recommendations`, `remediation_recommendation_evidence`, `remediation_action_items`, & `remediation_action_dependencies` (evidence-backed recommendations, diffs, and `CONFLICTS_WITH` / `DUPLICATES` / `OVERLAPS_WITH` / `REQUIRES` graph)
- `remediation_simulations`, `remediation_simulation_actions`, & `remediation_simulation_results` (hypothetical isolated DCRS + JGraphT simulations cleanly separated from baseline findings & risk runs)
- `remediation_plans`, `remediation_plan_items`, `remediation_verification_runs`, & `remediation_status_history` (auditable remediation plans, rescan verification records, and immutable workflow status transitions)
- **Phase 8 Policy Engine Schema (`V8__phase8_policy_engine.sql`)** (16 tables; preserves `V1–V7` incl. V1 `policies`/`gate_evaluations` untouched):
  - `security_policies`, `security_policy_versions` (SHA-256 `immutable_checksum`), `security_policy_rules`, & `security_policy_assignments`
  - `deployment_candidates` (bound to organization, project, scan, source checksum, environment; optional commit/image digest without fabrication)
  - `policy_evaluation_runs`, `policy_rule_results`, & `policy_violation_evidence` (redacted rule evidence citations)
  - `policy_exceptions`, `policy_exception_history`, `policy_approval_requests`, & `policy_approval_decisions`
  - `policy_simulation_runs` (`authoritative = false` dry-run baseline comparison records)
  - `deployment_gate_evaluations`, `deployment_gate_decisions`, & `deployment_decision_history` (immutable historical gate outcomes plus live validity/invalidation transition tracking)

### Phase 9 CI/CD Automation Tables (`V9__phase9_cicd_integration.sql`)
- `ci_integrations` (project- and org-scoped canonical repo identity, branch/env allowlists, connectivity status)
- `ci_integration_credentials` (SHA-256 hashed 256-bit machine bearer tokens, scopes, expiry, revocation metadata)
- `ci_webhook_configs` (AES-256-GCM encrypted webhook secrets with rotation versioning)
- `ci_webhook_deliveries` (unique `(integration_id, provider_delivery_id)` durable replay protection)
- `ci_pipeline_executions` & `ci_pipeline_execution_events` (persistent pipeline state timeline, verified commit SHA & checksum binding)
- `ci_pipeline_gate_bindings` (immutable candidate/decision link enforcing `SOURCE_STAGE_ONLY` continuation rules)

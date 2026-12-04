# Phase 6 Implementation Plan: Evidence-Based Security Relationship Graph & Defensive Path Intelligence

## 1. Existing Foundations & Phase 4 vs Phase 6 Distinction

| Aspect | Phase 4 Software Dependency Graph (`com.deployshield.sbom`) | Phase 6 Security Relationship Graph (`com.deployshield.graph`) |
| :--- | :--- | :--- |
| **Scope** | Software libraries & transitive package dependencies from CycloneDX SBOMs (`sbom_components`, `sbom_dependency_edges`). | Full deployment-to-vulnerability defensive topology unifying sources, Kubernetes/Compose/Dockerfile workloads, exposures, privileges, controls, host mounts, assets, SBOM packages, findings, and DCRS scores. |
| **Uncertainty Model** | `incompleteGraph`, `hasCycles`, `DependencyType.UNKNOWN`. | Inherited Phase 5 evidence certainty (`KNOWN`, `STALE`, `CONFLICTING`, `UNKNOWN`) + `CONFIRMED`/`POTENTIAL`/`INFERRED_DEFAULT`/`AMBIGUOUS` edge states + snapshot completeness status (`COMPLETE_WITHIN_SUPPORTED_SCOPE`, `PARTIAL`, `INSUFFICIENT_CONTEXT`, `FAILED`). |
| **Lifecycle** | Computed on read from latest SBOM artifact. | Persisted immutably per snapshot in PostgreSQL (`Flyway V6`), automatically built after scan/risk completion, regenerable, historical, and diffable (`GraphComparisonService`). |
| **Outputs** | Shortest hop depth from `__APPLICATION_ROOT__` & vulnerable package highlights. | Bounded simple defensive potential paths (`potential_security_paths`, `potential_security_path_steps`), `path_risk_assessments` (`pp-v1.0`), deterministic explanations, and Cytoscape + accessible tabular visualization. |

## 2. Backend Graph Subsystem Architecture (`com.deployshield.graph`)

- **`GraphTopologyExtractor` / `SecurityGraphBuilder`**: Combines static deployment manifests (Dockerfile `FROM`/`USER`/`EXPOSE`, Docker Compose services/ports/volumes/networks/`depends_on`/privileges/controls, Kubernetes Deployments/Pods/StatefulSets/DaemonSets/Services/Ingress/NetworkPolicies + label-selector matching), Phase 4 `SbomComponent`/`SbomDependencyEdgeEntity` data, normalized `Finding` records (with redacted secrets), `AssetContextEntity`, and latest Phase 5 `RiskEvaluationRunEntity` / `FindingRiskAssessmentEntity` snapshots.
- **`GraphNodeFactory` & `GraphEdgeFactory`**: Assign deterministic canonical snapshot identities (`stableKey`) preventing duplicate nodes/edges while capturing `evidenceState`, `certainty`, `evidenceReference`, and redacted metadata.
- **`GraphValidationService`**: Audits structural integrity, dangling/unresolved selectors (e.g., Kubernetes Service selector matching zero Workloads -> `UNKNOWN_CONTEXT` warning), multi-service ambiguity (`AMBIGUOUS_ASSOCIATION`), and completeness classification.
- **`PotentialPathAnalysisService`**: Uses JGraphT bounded simple-path traversal (`maxDepth=7`, `maxPaths=50`, `timeoutMs=1500`) over **traversable security edges only** (never traversing defensive mitigations or non-causal annotations).
- **`PathPriorityService` (`pp-v1.0`) & `PathExplanationService`**: Avoids double-counting DCRS factors—primary score anchors on the **maximum unique finding contextual risk score** along the path (with fallback ordinal estimation + uncertainty range when finding score is `INSUFFICIENT_CONTEXT`), ordered deterministically by `(priorityScore DESC, uniqueKevCount DESC, meanEdgeCertainty DESC, stepCount ASC, canonicalPathKey ASC)`. Never multiplies DCRS scores or interprets paths as verified compromise probabilities.
- **`GraphSnapshotService`**, **`GraphComparisonService`**, **`GraphAnalyticsService`**, and **`GraphController`**.

## 3. Flyway V6 Schema (`V6__phase6_security_relationship_graph.sql`)

Preserves `V1`–`V5` untouched and adds 8 tables:
1. `graph_generation_runs`: Tracks generation triggers (`INITIAL_SCAN`, `MANUAL_REGENERATE`, `RISK_REASSESS`, `ASSET_CONTEXT_UPDATE`), status, duration, failure reason, and concurrency control.
2. `security_graph_snapshots`: Immutable snapshot metadata (`organization_id`, `project_id`, `scan_id`, `risk_run_id`, `source_revision`, `algorithm_version`, `completeness_status`, `evidence_coverage_percent`, `node_count`, `edge_count`, `potential_path_count`, `missing_context_summary_json`).
3. `security_graph_nodes`: Typed nodes (`PROJECT`, `SOURCE_REVISION`, `DEPLOYMENT_WORKLOAD`, `CONTAINER`, `CONTAINER_IMAGE`, `SERVICE`, `INGRESS`, `NETWORK_BOUNDARY`, `SOFTWARE_COMPONENT`, `VULNERABILITY`, `CONFIGURATION_FINDING`, `SECRET_FINDING`, `SECURITY_CONTROL`, `PRIVILEGE_CONTEXT`, `HOST_RESOURCE`, `ASSET_CONTEXT`, `POTENTIAL_EXPOSURE`, `UNKNOWN_CONTEXT`), `stable_key`, `finding_id`, `assessment_id`, severity, DCRS score & bounds, `evidence_state`, redacted metadata.
4. `security_graph_edges`: Typed directed relationships (`CONTAINS`, `DECLARES`, `DEPENDS_ON`, `ASSOCIATED_WITH`, `HAS_FINDING`, `AFFECTED_BY`, `EXPOSES_SERVICE`, `ROUTES_TO`, `HAS_PRIVILEGE_CONTEXT`, `MOUNTS_RESOURCE`, `DECLARES_CONTROL`, `POTENTIALLY_MITIGATES`, `HAS_ASSET_CONTEXT`, `POTENTIALLY_REACHABLE`, `AMBIGUOUS_ASSOCIATION`) with certainty, source reference, derivation method, explanation, and `traversable` flag.
5. `security_graph_evidence`: Normalized evidence items linked to nodes/edges (`source_file`, `line_start`, `evidence_summary`, never storing raw secret values).
6. `potential_security_paths` & `potential_security_path_steps`: Bounded deduplicated potential risk paths, ordered step references, canonical path hash, missing context list, static analysis limitations, and deterministic narrative explanation.
7. `path_risk_assessments`: Versioned path priority score (`pp-v1.0`), `max_unique_finding_dcrs`, `unique_finding_count`, `kev_finding_count`, `relationship_coverage_percent`, certainty summary, and priority rationale.

## 4. API Endpoints & Frontend Integration

- `GET /api/v1/projects/{projectId}/security-graph` (latest full graph + paths + snapshot metadata, bounded nodes/edges/paths) & `/projects/{projectId}/graph` (upgraded compatibility DTO in backend mode)
- `GET /api/v1/scans/{scanId}/security-graph`, `GET /api/v1/projects/{projectId}/security-graphs` (snapshot list + history)
- `GET /api/v1/security-graphs/{graphId}/nodes/{nodeId}`, `/edges/{edgeId}`, `/paths`, `/paths/{pathId}`
- `GET /api/v1/projects/{projectId}/security-graphs/compare?baselineGraphId=...&targetGraphId=...`
- `GET /api/v1/projects/{projectId}/security-graph/analytics` & `GET /api/v1/security-graph/analytics`
- `POST /api/v1/projects/{projectId}/security-graph/regenerate`
- **Frontend (`GraphPage.tsx`, `GraphCanvas.tsx`, `DashboardPage.tsx`)**: Full Cytoscape interactive graph with solid vs dashed edges for certainty, node/edge/path drawers, Potential Path Explorer highlighting selected nodes & edges on the canvas, Snapshot Selector & Graph Comparison panel, accessible tabular fallback, search/risk/certainty/type filters, and Dashboard security graph metrics.

## 5. Verification, Security & Research Evaluation

- Safe YAML parsing (`SafeYamlParser`), zero secret leakage (`SecretRedactor`), strict organization/project ownership guards on every snapshot/node/edge/path/compare endpoint, and non-blocking lifecycle hooks in `ScanWorker` & `RiskAssessmentService`.
- Controlled ground-truth fixtures & `GraphResearchEvaluationTest` computing node/edge precision, recall, F1, unsupported relationship rate, path relevance@K, and `100 / 500 / 1,000 / 5,000`-node backend scalability benchmarks.

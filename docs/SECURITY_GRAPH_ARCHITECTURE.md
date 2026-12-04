# Security Relationship Graph Architecture (Phase 6)

## 1. Distinction From Phase 4 Dependency Graph

- **Phase 4 Dependency Graph** (`com.deployshield.sbom.DependencyGraphService`, `GET /projects/{projectId}/dependency-graph`) models software package DAG hierarchy strictly from CycloneDX `components` and `dependencies`.
- **Phase 6 Security Relationship Graph** (`com.deployshield.graph.*`, `GET /projects/{projectId}/security-graph`) builds a snapshot-immutable security topology uniting source revisions, deployment manifests (Dockerfiles, Compose stacks, Kubernetes Ingress/Service/Deployment/NetworkPolicy), privilege contexts, host mounts, authorized `AssetContext`, SBOM components, normalized findings, and Phase 5 DCRS contextual risk assessments.

## 2. Backend Module Pipeline (`com.deployshield.graph`)

1. `GraphTopologyExtractor` — Safe static extraction of workloads, containers, K8s Services, Ingresses, and NetworkPolicies using `SafeYamlParser` and `SourceStorageService` path containment (`<= 512 KB` per file, unresolved template detection).
2. `SecurityGraphBuilder` (using `GraphNodeFactory` + `GraphEdgeFactory`) — Constructs deduplicated nodes (keyed by deterministic `stableKey`) and directed edges (keyed by SHA-256 canonical hash of `source->type->target`), enforcing secret redaction (`SecretRedactor.redactText`) and uncertainty preservation (`AMBIGUOUS`, `INFERRED_DEFAULT`, `POTENTIAL`, `UNKNOWN`).
3. `PotentialPathAnalysisService` — Projects traversable edges into JGraphT `DefaultDirectedGraph` and executes cycle-safe bounded DFS (`MAX_DEPTH = 7`, `MAX_PATHS = 50`, `MAX_TIME_MS = 1500`).
4. `PathPriorityService` (`pp-v1.0`) & `PathExplanationService` — Anchors path priority on the highest unique finding DCRS score (preventing factor double-counting), records KEV/exposure/privilege flags, coverage percentage, overall certainty, and explicit non-reachability disclaimers.
5. `GraphValidationService` — Evaluates `GraphCompletenessStatus` (`COMPLETE_WITHIN_SUPPORTED_SCOPE`, `PARTIAL`, `INSUFFICIENT_CONTEXT`) and composite `evidenceCoveragePercent`.
6. `SecurityGraphService`, `GraphComparisonService`, `GraphAnalyticsService`, and `GraphController` — Persist immutable snapshots (`Flyway V6`, `Persistable<UUID>` fast batch inserts), hook into `ScanWorker` (`INITIAL_SCAN`), `RiskAssessmentService` (`RISK_REASSESS`), manual regeneration (`MANUAL_REGENERATE`), snapshot comparisons, and analytics endpoints.

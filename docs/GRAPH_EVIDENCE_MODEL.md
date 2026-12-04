# Graph Evidence & Provenance Model (`Phase 6`)

Every node and directed edge inside a persisted `security_graph_snapshots` instance carries explicit evidence metadata in `security_graph_nodes`, `security_graph_edges`, and `security_graph_evidence`:

- **Certainty Classification (`evidenceCertainty`)**:
  - `CONFIRMED`: Direct static declaration or verified correlation (e.g., matching K8s selector labels, explicit Compose `depends_on`, exact PURL vulnerability match, explicit `privileged: true`).
  - `INFERRED_DEFAULT`: Implicit container default when manifest omits `USER` / `runAsNonRoot` (UID 0 assumption) or single-workload SBOM attribution.
  - `POTENTIAL`: Weak static hints such as `EXPOSE` listener ports without Ingress/host binding, or path-matched static findings across multiple workloads.
  - `AMBIGUOUS`: Package attribution across a multi-workload project lacking binary-to-container BOM mapping; rendered with dashed links in Cytoscape and flagged on any path crossing it.
  - `UNKNOWN`: Unresolved template variables (`${VAR}` / `{{ }}`) or K8s selectors matching zero parsed workloads (anchored on `UNKNOWN_CONTEXT` rather than fabricating workload links).

- **Evidence Traceability (`security_graph_evidence`)**: Records `source_file`, `line_start`, `evidence_kind`, `certainty`, redacted `summary`, and `recorded_at`, exposed cleanly in the frontend Node and Edge Inspection Drawers.

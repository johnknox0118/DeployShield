# Graph Completeness & Evidence Coverage Model

`GraphValidationService` evaluates structural completeness before persisting every `SecurityGraphSnapshotEntity`:

- **`COMPLETE_WITHIN_SUPPORTED_SCOPE`**: Zero missing context reasons across manifests, asset context, CycloneDX dependency graph, templates, selector resolution, DCRS risk assessments, traversal bounds, and ambiguous attribution.
- **`PARTIAL`**: Graph constructed with one or more explicit gaps documented in `missing_context_summary_json` (e.g., missing asset context, incomplete SBOM graph, unresolved selectors, unresolved template substitutions, multi-workload SBOM ambiguity, or capped traversal).
- **`INSUFFICIENT_CONTEXT`**: Zero graph nodes OR zero parsed deployment manifests combined with unconfigured asset context.

`evidence_coverage_percent` blends node evidence state coverage (`KNOWN` ratio, weight `0.55`) and edge certainty coverage (`CONFIRMED` ratio, weight `0.45`), giving analysts immediate visibility into structural confidence before interpreting paths.

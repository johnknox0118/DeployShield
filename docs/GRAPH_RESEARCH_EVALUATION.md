# Graph Research Evaluation Report (`phase6_graph_vectors.json`)

## 1. Controlled Benchmark Scope & Provenance

`GraphResearchEvaluationTest` evaluates Phase 6 topology extraction, graph construction, bounded traversal, and validation logic deterministically against 6 isolated `SYNTHETIC_CONTROLLED` scenarios defined in [research-dataset/phase6_graph_vectors.json](../research-dataset/phase6_graph_vectors.json), writing reproducible metrics to [research-dataset/results/phase6_evaluation_results.json](../research-dataset/results/phase6_evaluation_results.json). Live intelligence feeds are disabled (`liveIntelligenceMixed = false`).

## 2. Observed Metrics (`SYNTHETIC_CONTROLLED_PHASE6`)

- **Scenario Count**: `6` (`GSCN-01`..`GSCN-06`)
- **Node Recall**: `1.000`
- **Edge Precision / Recall / F1**: `1.000` / `1.000` / `1.000`
- **Relationship Type Agreement Rate**: `1.000`
- **Unsupported Relationship Fabrication Rate**: `0.000` (`forbiddenEdgeViolations = 0`)
- **Ambiguous / Uncertain Relationships Verified**: `4`
- **Completeness Classification Accuracy**: `1.000` (`6 / 6`)
- **Path Relevance@K**: `1.000`
- **Total Batch Runtime**: `227.15 ms`

## 3. Honest Limitations

These metrics validate deterministic behavior against 6 independently specified synthetic reference fixtures covering Kubernetes selector matching/mismatch, Compose host mounts/implicit root, multi-service SBOM ambiguity, hardened workloads, KEV single-service attribution, and manifest-free degradation; they are not measurements of real-world production runtime traffic.

# Graph Snapshot Comparison Design

`GraphComparisonService` computes deterministic structural diffs between two distinct immutable `security_graph_snapshots` rows (`baselineGraphId` vs `targetGraphId`) within the same project and organization:

1. **Snapshot Integrity & Guards**: Rejects identical snapshot IDs (`SAME_GRAPH_SNAPSHOT`) and enforces cross-project/cross-organization scoping (`ResourceNotFoundException`).
2. **Compatibility Warnings**: Sets `comparisonWarning = true` whenever `algorithmVersion`, `pathAlgorithmVersion`, or `completenessStatus` differs across baseline and target snapshots so analysts interpret structural changes accurately.
3. **Entity-Level Diffs**:
   - Nodes matched by deterministic `stableKey` (`ADDED`, `REMOVED`, `RISK_OR_DCRS_CHANGED`).
   - Edges matched by SHA-256 `canonicalKey` (`ADDED`, `REMOVED`, `CERTAINTY_CHANGED`).
   - Potential security paths matched by `canonicalPathKey` (`NEW_PATH_IDENTIFIED`, `PRIORITY_CHANGED`, `NO_LONGER_IDENTIFIED` — explicitly noting that omitted paths may result from resolved findings OR incomplete/changed manifests).

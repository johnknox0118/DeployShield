# Potential Path Analysis Design (`PotentialPathAnalysisService`)

## 1. Bounded Graph Traversal Algorithm

DeployShield uses JGraphT `DefaultDirectedGraph<UUID, SecurityGraphEdgeEntity>` constructed strictly from edges marked `traversable = true`:

- **Start Vertices** (ordered deterministically): `INGRESS`, `POTENTIAL_EXPOSURE`, `SERVICE`, `DEPLOYMENT_WORKLOAD`, `CONTAINER`.
- **Target Vertices**: `VULNERABILITY`, `CONFIGURATION_FINDING`, `SECRET_FINDING`, `PRIVILEGE_CONTEXT`, `HOST_RESOURCE`.
- **Execution Safeguards**:
  - Cycle safety via per-recursion `onPath` vertex set (`Set<UUID>`).
  - Hard depth bound: `MAX_DEPTH = 7` edges.
  - Hard unique path cap: `MAX_PATHS = 50` candidate paths per snapshot.
  - Hard monotonic wall-clock budget: `MAX_TIME_MS = 1500 ms`.
  - Duplicate path elimination via deterministic SHA-256 hash (`canonical_path_key`) of ordered node `stableKey` sequence + `relationshipType` sequence.

## 2. Semantic Boundaries

All discovered paths carry explicit `limitations_note` text stating that they represent **static structural candidate paths** built from manifests, SBOMs, and Phase 5 assessments—never runtime eBPF/network reachability or verified exploitability.

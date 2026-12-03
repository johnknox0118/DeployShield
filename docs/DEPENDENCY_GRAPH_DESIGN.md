# Software Dependency Graph Design (Phase 4)

## Backend Graph Engine (`DependencyGraphService` + JGraphT)

- Uses **`org.jgrapht:jgrapht-core:1.5.3`** (`DefaultDirectedGraph`, `CycleDetector`, `BFSShortestPath`) over persisted `sbom_components` and `sbom_dependency_edges` (`ROOT_DEPENDS_ON`, `DEPENDS_ON`).
- **Cycle Safety**: `CycleDetector` inspects cyclic BOM relationships (`alpha -> beta -> alpha`) without infinite recursion; `BFSShortestPath` computes shortest acyclic paths from `__APPLICATION_ROOT__` in finite hops.
- **No Edge Fabrication**: When CycloneDX `dependencies` are absent or partial, `DependencyType.UNKNOWN` is preserved and both `incompleteGraph = true` and an explicit `limitationsNote` are returned.
- **Shared Dependency & Truncation**: Flags multi-parent dependencies (`inDegree > 1` -> `sharedDependency = true`) and respects `maxNodes` caps with an explicit `truncated` indicator.

## Frontend Visualization (`DependencyGraphCanvas.tsx` + Cytoscape.js)

- Uses **`cytoscape@3.30.2`** inside `/app/dependencies` and `/app/projects/:projectId/dependencies` with `breadthfirst` / `grid` layout, zoom in/out/fit controls, search filtering, and vulnerable-only path highlighting.
- Accessible fallback list and node inspector display `dependencyType`, hop `depth`, license, `sharedDependency`, correlated vulnerabilities, and `shortestPathFromRoot`.
- Strictly models **software package relationships** from SBOM artifacts; full runtime/infrastructure attack graphs remain scoped for Phase 5.

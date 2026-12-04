# Security Graph Visualization Design (`Cytoscape.js` & Accessible Fallbacks)

- **Dual-Mode Architecture (`GraphPage.tsx`)**:
  - **Demo Mode** (`isDemoMode() === true`): Renders the frozen illustrative topology (`DemoGraphPage`) cleanly without calling backend snapshot endpoints.
  - **Backend Mode** (`isDemoMode() === false`): Renders `BackendSecurityGraphView.tsx` querying real PostgreSQL snapshots, node/edge evidence endpoints, path explorer, and snapshot comparisons.
- **Cytoscape Styling (`GraphCanvas.tsx`)**:
  - Distinct geometric node shapes per asset type (`internet`, `service`, `container`, `dependency`, `secret`, `identity`, `database`, `finding`) colored by DCRS risk/classification tokens (`--critical`, `--high`, `--medium`, `--low`, `--text-secondary`).
  - Solid directed edges for `CONFIRMED` declarations; **dashed edges** (`[6, 3]`) for `AMBIGUOUS`, `UNKNOWN`, `POTENTIAL`, and `INFERRED_DEFAULT` relationships.
  - Clicking a path in **Potential Path Explorer** dims unrelated elements and highlights path nodes/edges (`pathHighlight`, `.path`).
- **Accessible & Keyboard-Navigable Alternatives**: Every backend graph view includes searchable/sortable `DataTable` relationships, keyboard `Select a node` pills, and full Node/Edge Evidence Inspection Drawers linking directly to Findings and DCRS Risk Breakdown views.

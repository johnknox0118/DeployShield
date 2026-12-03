# Known limitations and deferred features

## Deferred by design (Phase 5–7 backend engines; shown disabled or clearly labelled)
- Local folder and container image sources ("Coming after backend support").
- **Contextual risk scoring** (`contextScore`), full runtime/cloud **attack graph construction** (`/projects/{id}/graph`), **remediation simulation / optimization**, **policy gate enforcement engine** (`/policy-gates/evaluate`), **report export generation** (PDF/CSV/JSON reports), and **CI/CD webhook token generation** are deferred to Phases 5–7. Phase 4 purposefully stops after intelligence enrichment, SBOM component/license/dependency-graph analysis, governed finding review, scan comparison, and real supply-chain analytics.
- Zero-finding scan outcomes indicate no matched detections under the configured static rules and offline vulnerability database snapshot and do not certify an artifact risk-free.
- When external intelligence providers (`CISA_KEV`, `FIRST_EPSS`, `NVD`, `OSV`) are disabled or offline (`DEPLOYSHIELD_INTEL_SYNC_ENABLED=false`), intelligence states explicitly report `UNAVAILABLE`, `NOT_LISTED`, or stale cache timestamps rather than synthetic fallback numbers.
- If a CycloneDX SBOM lacks a `dependencies` graph, affected packages are preserved as `dependencyType = "unknown"` and `incompleteGraph = true` rather than inventing edges.
- Private Git credentials and SSH Git URLs remain excluded pending dedicated credential vaulting.
- Dependency notes: `npm audit --omit=dev` reports **0 production vulnerabilities** (`react-router-dom` `7.18.7`, `zod` `4.6.7`, `@hookform/resolvers` `7.0.10`, `cytoscape` `3.30.2`). Six `devDependencies`-only advisories (`vitest`, `tinypool`, `vite`, `esbuild`) affect local test/build tooling only and are absent from production bundles.

- **Backend dependency note**: Scanning the resolved 100-component Phase 4 Maven CycloneDX BOM (including `org.jgrapht:jgrapht-core:1.5.3`) with offline Trivy `0.77.0` confirms **0 new CVEs** introduced in Phase 4. Only the 2 previously documented Spring Framework `6.2.19` advisories remain (`CVE-2026-47884` on `XsltView`, `CVE-2026-47890` on SSE HTML view fragments), both fixed upstream only in Spring Framework `7.0.9` (Spring Boot `4.x`) and unused in DeployShield's JSON REST APIs.
- **Not verified in this validation**: Real GPU performance of the 3D hero (tested on software WebGL only); Firefox, Safari, mobile browsers, real touch input; assistive-technology testing beyond automated ARIA checks.

## Known gaps / debt
- Graph has no mini-map; SBOM tree and remediation/policy pages are lists/cards but not specially restructured for phones (they pass the no-overflow audit).
- Glass* primitives (`components/glass`) are design-system API and currently unused by pages (pages use the `.glass`/`.card` classes); they are tree-shaken out of the bundle.
- Demo state (projects, findings status, policies) resets on reload; only the demo user survives a refresh.
- `npm audit --omit=dev` reports 3 findings whose fixes require **major** upgrades that were intentionally not done: `react-router`/`react-router-dom` 6.x (open redirect via backslash in `<Link>`/`useNavigate`, fix in 7.x) and `zod` 3.x (memory exhaustion on oversized constrained collections, fix in 4.x). Exposure here is low: no user-controlled URL is passed to `Link`/`navigate`, and Zod validates only short scalar strings. Plan the upgrades together with the backend phase.
- Recharts 2.x prints an npm deprecation notice (3.x exists). Main vendor chunks are 350–530 kB each (gzip 100–150 kB); route-level code splitting was not added.
- The demo user is stored in `sessionStorage` for refresh persistence (mock adapter only, no secrets).

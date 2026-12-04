# Known limitations and deferred features

## Deferred by design (Phase 5–7 backend engines; shown disabled or clearly labelled)
- Local folder and container image sources ("Coming after backend support").
- Full runtime/cloud **remediation optimization / simulation**, **policy gate enforcement engine** (`/policy-gates/evaluate`), **report export generation** (PDF/CSV/JSON reports), and **CI/CD webhook token generation** remain deferred to Phase 7. Phase 5 delivers deterministic DCRS v1.0 contextual risk scoring (`docs/PHASE_5_VALIDATION.md`), and Phase 6 delivers evidence-based **static security relationship graph construction & bounded potential path prioritization** (`/projects/{id}/security-graph`, `/projects/{id}/graph`, `docs/PHASE_6_VALIDATION.md`).
- **Static Relationship & Potential Path Scope Note**: Phase 6 security graphs and potential paths (`srg-v1.0` / `pp-v1.0`) are strictly static configuration and SBOM relationships bounded by `MAX_DEPTH = 7`, `MAX_PATHS = 50`, and `MAX_TIME_MS = 1500`. They prioritize manual security review and do *not* assert runtime network reachability, kernel eBPF state, live cluster ingress DNS routing, or proven exploitability. When traversals hit deterministic caps (`truncatedTraversal = true`), additional paths may exist.
- **DCRS Score Scope Note**: DCRS v1.0 is a deterministic multi-factor prioritization heuristic (`0–100`), not a calibrated statistical compromise probability or ML model. Static manifest extraction analyzes declarative Dockerfiles, Compose, and Kubernetes manifests only; runtime eBPF/network reachability is unverified.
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

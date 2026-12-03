# Known limitations and deferred features

## Deferred by design (Phase 3–5 backend engines; shown disabled or clearly labelled)
- Local folder and container image sources ("Coming after backend support"); no real scan executes in backend mode yet (`Scan available in Phase 3`).
- Vulnerability/misconfiguration/secret scanning (Trivy), live SSE `/scans/{id}/events`, findings persistence, CycloneDX SBOM export, contextual risk scoring, security graph generation, policy gate evaluation, report export/generation, and CI/CD token generation.
- Scanner versions/last-update (all scanners report "Not connected" until Phase 3).
- Private Git credentials and SSH Git URLs (only public `https://` allowlisted providers are supported in Phase 2).
- Policy create/delete, remediation task persistence, risk acceptance workflows, comments/collaboration, compliance frameworks, custom dashboard layout, graph query builder (stretch features).
- What-if remediation is a client-side illustration; the contextual score is illustrative until the backend computes it.

## Not verified in this validation
- Spring Boot adapter was tested only against mocked `fetch`/`EventSource`, never a real server (none exists yet). CORS/CSRF/cookie behaviour must be verified during backend integration.
- Real GPU performance of the 3D hero (tested on software WebGL only); Firefox, Safari, mobile browsers, real touch input.
- Assistive-technology testing (NVDA/JAWS/VoiceOver). Keyboard behaviour and ARIA relationships are covered by automated tests only.
- Contrast was computed on solid token pairs; text over translucent glass + ambient gradient was not measured per pixel (AA margins are ≥ 5.1:1 on tokens, so the effect should be small).

## Known gaps / debt
- Graph has no mini-map; SBOM tree and remediation/policy pages are lists/cards but not specially restructured for phones (they pass the no-overflow audit).
- Glass* primitives (`components/glass`) are design-system API and currently unused by pages (pages use the `.glass`/`.card` classes); they are tree-shaken out of the bundle.
- Demo state (projects, findings status, policies) resets on reload; only the demo user survives a refresh.
- `npm audit --omit=dev` reports 3 findings whose fixes require **major** upgrades that were intentionally not done: `react-router`/`react-router-dom` 6.x (open redirect via backslash in `<Link>`/`useNavigate`, fix in 7.x) and `zod` 3.x (memory exhaustion on oversized constrained collections, fix in 4.x). Exposure here is low: no user-controlled URL is passed to `Link`/`navigate`, and Zod validates only short scalar strings. Plan the upgrades together with the backend phase.
- Recharts 2.x prints an npm deprecation notice (3.x exists). Main vendor chunks are 350–530 kB each (gzip 100–150 kB); route-level code splitting was not added.
- The demo user is stored in `sessionStorage` for refresh persistence (mock adapter only, no secrets).

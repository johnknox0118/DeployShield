# Known limitations and deferred features

## Deferred by design (Phase 4–5 backend engines; shown disabled or clearly labelled)
- Local folder and container image sources ("Coming after backend support").
- Contextual risk scoring, security graph generation, remediation simulation/planning persistence, policy gate evaluation, report export/generation, and CI/CD token generation belong to Phases 4 and 5. In Phase 3, `contextScore` remains unset and findings reflect raw scanner or rule severities.
- Zero-finding scan outcomes indicate no matched detections under the configured static rules and offline vulnerability database snapshot and do not certify an artifact risk-free.
- Private Git credentials and SSH Git URLs remain excluded pending dedicated credential vaulting.
- Dependency notes: `npm audit --omit=dev` now reports **0 production vulnerabilities** after upgrading `react-router-dom` (`7.18.7`) and `zod` (`4.6.7`). Six `devDependencies`-only advisories (`vitest`, `tinypool`, `vite`, `esbuild`) affect local test/build tooling only and are not included in production bundles.

- **Backend dependency note**: After upgrading `spring-boot-starter-parent` to `3.5.16` and pinning maintained transitive patches (Tomcat `10.1.62`, Jackson `2.21.9`, pgjdbc `42.7.15`, `commons-lang3` `3.20.0`, `log4j2` `2.25.6`, JGit `7.8.1.202611041320-r`), offline Trivy `0.77.0` BOM scan retains only 2 Spring Framework `6.2.19` advisories (`CVE-2026-47884` on `XsltView` and `CVE-2026-47890` on SSE HTML view fragments) whose upstream fix exists only in Spring Framework `7.0.9` (Spring Boot `4.x`). Neither component is enabled in DeployShield.
- **Not verified in this validation**: Real GPU performance of the 3D hero (tested on software WebGL only); Firefox, Safari, mobile browsers, real touch input; assistive-technology testing beyond automated ARIA checks.

## Known gaps / debt
- Graph has no mini-map; SBOM tree and remediation/policy pages are lists/cards but not specially restructured for phones (they pass the no-overflow audit).
- Glass* primitives (`components/glass`) are design-system API and currently unused by pages (pages use the `.glass`/`.card` classes); they are tree-shaken out of the bundle.
- Demo state (projects, findings status, policies) resets on reload; only the demo user survives a refresh.
- `npm audit --omit=dev` reports 3 findings whose fixes require **major** upgrades that were intentionally not done: `react-router`/`react-router-dom` 6.x (open redirect via backslash in `<Link>`/`useNavigate`, fix in 7.x) and `zod` 3.x (memory exhaustion on oversized constrained collections, fix in 4.x). Exposure here is low: no user-controlled URL is passed to `Link`/`navigate`, and Zod validates only short scalar strings. Plan the upgrades together with the backend phase.
- Recharts 2.x prints an npm deprecation notice (3.x exists). Main vendor chunks are 350–530 kB each (gzip 100–150 kB); route-level code splitting was not added.
- The demo user is stored in `sessionStorage` for refresh persistence (mock adapter only, no secrets).

# Frontend validation (v2.1 → freeze)

Environment: Node v22.23.5, npm 10.9.9, Linux sandbox, Chromium 158 (see "E2E browser" below). Date of run: 2 Dec 2026.

## Commands executed and results
| Command | Result |
|---|---|
| `node -v` / `npm -v` | v22.23.5 / 10.9.9 |
| `rm -rf node_modules && npm ci` | **PASS** (365 packages) |
| `npm run typecheck` (`tsc --noEmit`, with `noUnusedLocals` + `noUnusedParameters` now enabled) | **PASS** |
| `npm test` (Vitest) | **PASS: 4 files, 37 tests** |
| `npm run build` | **PASS** (main bundle 350 kB / 101 kB gz; Three.js chunk 899 kB lazy) |
| `npx playwright install chromium` | **FAILED**: `getaddrinfo ENOTFOUND cdn.playwright.dev` (sandbox cannot reach the Playwright CDN; environment limitation, not an app defect) |
| `npm run e2e` | **PASS: 20/20** on a substitute Chromium (see below) |

### E2E browser (honest note)
Because the Playwright CDN is unreachable here, E2E ran on Chromium 158.0.8127.0 obtained from the npm package `@sparticuz/chromium` and supplied through `PW_CHROMIUM_PATH=/tmp/chromium` (an optional override added to `playwright.config.ts`; ignored when unset). On a normal machine: `npx playwright install chromium && npm run e2e`. Firefox/WebKit were not run.

## E2E results (20 tests)
- `flow.spec.ts` A–F (required): A demo workflow (project → ZIP source → scan → progress → finding → graph → remediation → gate), B mobile navigation, C unauthorized admin access, D ZIP source UI, E Git source UI, F keyboard dialog focus trap/restore: **6/6 pass**.
- `interactions.spec.ts` (9): forms and validation, findings filters/search/empty state/sort/pagination/drawer tabs/status actions, projects filters and grid/table toggle, graph modes/filters/zoom/fullscreen/node drawer, remediation/SBOM/policies/gate/history/risk, notifications/reports/settings/CI-CD/theme/sign-out, sidebar reaching every primary page + collapse + role guards, scan cancel: **9/9 pass**.
- `audit.spec.ts` (5): every one of 45 routes renders an `<h1>` with zero console/page errors; no horizontal overflow at 360/375/390/768/1024/1280/1440/1920 px on 13 key routes in dark **and** light; theme switch persists; reduced-motion shows the static hero with no `<canvas>`; app pages never request Three.js: **5/5 pass**.

## Defects found and fixed (root causes)
| # | Type | Finding | Fix |
|---|---|---|---|
| 1 | App | Demo session lost on page refresh (mock auth only in memory) → every reload returned to /login | Mock adapter persists only the fictional demo user in `sessionStorage` (no token) |
| 2 | App | Top bar overflowed the viewport at 360 px (+30 px) and 375 px (+15 px) | Narrower project selector, help icon hidden < sm, truncated user button |
| 3 | App | Light theme: small teal/blue text 3.3:1 and 4.1:1 (< WCAG AA 4.5:1); dark `danger`/`critical` text 4.2–4.3:1 on elevated surfaces | Text-only variants in `tokens.css` (≥ 5.1:1); fills/borders/charts keep spec tokens |
| 4 | App | 3D hero: pipeline nodes/labels overlapped the shield | Two-column layout beside the shield, smaller labels |
| 5 | App | SSE client could reconnect after a finished scan and accepted any JSON | Closes on terminal events, validates event types, ignores malformed data |
| 6 | App | A 200 response with a non-JSON body threw a raw `SyntaxError` | Converted to `ApiError("The server returned an unreadable response.")` |
| 7 | App | Demo login button shown in backend mode (would reject, unhandled) | Hidden unless the mock adapter is active |
| 8 | App | Scan "Cancel" promise had no catch | Caught and surfaced in the status badge |
| 9 | Code | ~60 unused imports left by the `ui/index.tsx` split | Removed; `noUnused*` compiler flags now enforce it |
| 10 | Test | Ambiguous locators (`getByLabel("Password")` also matched "Show password", `getByLabel("To")` matched "Switch to light", `button "ID"` matched "Collapse sidebar", hidden `<option>` matched project name, two `role=status` regions) | Locators made exact/specific; **no assertion was removed or weakened** |
| 11 | Test | Three.js check regex matched the tiny `LazyHeroScene.tsx` wrapper | Regex targets `HeroScene.tsx` and the `three`/`@react-three` packages |

## Visual / performance checks (production build, software-rendered Chromium)
- `backdrop-filter: blur(18px) saturate(1.35)` is applied to glass surfaces on every page (landing and app). Solid fallback exists inside `@supports`.
- Landing: 1 WebGL canvas (software WebGL), Three.js chunk fetched only there; app pages: 0 Three requests, 0 console errors.
- Load 0.63–0.86 s, FCP 0.30–0.64 s, DOM 255–696 nodes. These are sandbox numbers (no GPU); they are not a substitute for a profile on a real laptop.
- Screenshots: `docs/screenshots/` (landing dark/light/mobile, dashboard dark/light/mobile, findings mobile, graph, policy gate, scan wizard).

## Not verified (see KNOWN_LIMITATIONS.md)
Real GPU frame rate, Firefox/Safari, real touch devices, screen-reader testing (NVDA/VoiceOver), and any real Spring Boot backend.

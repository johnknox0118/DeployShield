# Frontend Phase 9 Reconciliation

## Purpose

Reconcile existing Phase 1–8 CI/CD and Notifications placeholder views in `src/features/settings/MiscPages.tsx` with real backend-persisted integration, machine credential, webhook delivery, pipeline execution, and notification workflows while strictly preserving demo mode (`isDemoMode()`), glassmorphism visual design, and light/dark themes.

## Changes Applied

1. **Routes Preserved**:
   - `/app/cicd` and `/app/integrations` continue to mount `CicdPage` cleanly in `src/app/router.tsx`.
   - `/app/notifications` continues to mount `NotificationsPage`.
2. **Demo Mode Integrity**:
   - When `isDemoMode()` evaluates true (`mode === "demo"`), `CicdPage` continues rendering the original static template walkthrough (`DemoBanner` + 5 steps + YAML template) and `NotificationsPage` shows the illustrative mock notifications cleanly.
3. **Backend Mode Live Views (`!isDemoMode()`)**:
   - `CicdPage` renders `BackendCicdView.tsx`, providing:
     - Overview KPIs (`Total Integrations`, `Verified Integrations`, `Authorized Continuations (SOURCE_STAGE_ONLY)`, `Blocked / Review Required`) + Recharts bar visualizations of gate outcomes & environments.
     - Integrations tab: create/edit RHF+Zod validated integration modal, canonical repo identity & branch/environment policies, enable/disable/delete actions, connectivity verification state (`NOT_TESTED`, `VERIFIED`, `FAILED`), one-time scoped machine token generation/rotation/revocation (plaintext cleared strictly on close), webhook HMAC secret configuration + recent signed deliveries table, and copy-ready GitHub Actions (`FIRST_CLASS`), GitLab CI (`TEMPLATE_AVAILABLE`), and Jenkins (`TEMPLATE_AVAILABLE`) setup tabs.
     - Pipeline History & Detail Drawer: filterable execution table (`MACHINE_API`, `WEBHOOK_PUSH`), live polling for non-terminal runs, cancel action, and 9-stage chronological event timeline with direct navigation links to Scans, Findings, Graph, Remediation, and Policy Gates.
   - `NotificationsPage` displays real PostgreSQL notifications via `/api/v1/notifications` without misleading demo banners in backend mode, plus a `Mark all read` action alongside existing per-notification `Mark read`.
   - `DashboardPage` adds a compact live `CI/CD Automation` summary card (`api.cicd.analytics()`) in backend mode linking directly to `/app/cicd`.

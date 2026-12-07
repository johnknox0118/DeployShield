# DeployShield Final Frontend Reconciliation (Phases 1–10)

All Phases 1–10 security, container artifact, Cosign trust policy, Kubernetes admission enforcement, scheduled scanning, continuous reassessment, and reporting features are cleanly integrated while preserving Cyber Glass theming, system/dark/light theme support, and Demo vs Backend isolation.

## Sidebar & Route Coverage

| Route | Component | Demo Behavior | Backend Behavior |
|---|---|---|---|
| `/app/dashboard` | `DashboardPage` | Mock posture + trend charts | Live PostgreSQL metrics, CVE intelligence, DCRS, Graph, Remediation, Policy, CI/CD & Artifact/Kubernetes admission summary cards |
| `/app/projects` | `ProjectsPage` | Mock projects | Real PostgreSQL project & ZIP/Git source ingestion |
| `/app/scans/new`, `/app/scans/:scanId` | `ScanWizardPage`, `ScanProgressPage` | Mock stages | Live isolated Trivy + 27 Java rules + SSE replay |
| `/app/findings`, `/app/findings/:id` | `FindingsPage`, `FindingDetailPage` | Mock findings | Live KEV/EPSS intelligence, DCRS breakdown & governance |
| `/app/risk`, `/app/graph`, `/app/sbom`, `/app/dependencies` | Phase 4–6 pages | Mock visualizations | Live DCRS v1.0, SRG attack-path graph & CycloneDX explorer |
| `/app/remediation`, `/app/policies`, `/app/policy-gates` | Phase 7–8 pages | Mock simulator/gates | Live optimizer, simulation, exception & review approval workflows |
| `/app/artifacts`, `/app/artifacts/:id` | `ArtifactsPage`, `ArtifactDetailPage` | Honest notice that OCI registry/signing requires live backend | Live OCI artifact registration, isolated Trivy image scan & SBOM diff, Cosign signature/provenance verification, `ARTIFACT_DEPLOYMENT` gates |
| `/app/registries` | `RegistriesAndTrustPage` | Honest backend-required notice | SSRF-guarded OCI registry config + connectivity probe + Cosign PEM/keyless trust policies & revocation |
| `/app/clusters`, `/app/admissions` | `ClustersPage`, `AdmissionsPage` | Honest backend-required notice | Kubernetes cluster registration, one-time webhook bearer token, `ENFORCE`/`AUDIT` toggle, `ValidatingWebhookConfiguration` YAML, live AdmissionReview audit log |
| `/app/cicd`, `/app/reports`, `/app/settings` | `CicdPage`, `ReportsPage`, `SettingsPage` | Mock templates / preview | Live machine credentials, HMAC webhooks, downloadable PDF/CSV/JSON/CycloneDX reports + compliance controls, scheduled scans & reassessment |

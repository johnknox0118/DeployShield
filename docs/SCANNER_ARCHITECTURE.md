# DeployShield Scanner Architecture (Phase 3)

## 1. Overview

DeployShield executes real, non-executing security analysis against validated `READY` project sources (`ZIP` uploads and shallow `GIT` clones) through a modular scanner orchestration layer under `com.deployshield.scanner`, `com.deployshield.finding`, and `com.deployshield.sbom`.

## 2. Core Components

| Component | Responsibility |
|---|---|
| `ScanController` | Authenticated REST + SSE surface (`/api/v1/scans`, `/cancel`, `/events`, `/health`) |
| `ScanService` | Request validation, `READY` source verification, queue limits, duplicate prevention, enqueueing |
| `ScanJobDispatcher` | Bounded virtual-thread worker pool (`maxConcurrentScans`) + startup abandoned-job recovery |
| `ScanWorker` | End-to-end pipeline: claim job -> source verification -> custom rules -> Trivy offline scan -> normalization/dedup -> CycloneDX SBOM -> cleanup |
| `ScannerAdapter` / `TrivyScannerAdapter` | Restricted ephemeral container invocation of pinned `aquasec/trivy:0.77.0` |
| `StaticRuleScanner` | Non-executing Java rule engine covering Dockerfile, Docker Compose, and Kubernetes manifests |
| `FindingNormalizerAndDeduplicator` | Unified finding normalization, SHA-256 fingerprinting, conservative cross-scanner dedup, and secret redaction |
| `SbomService` | CycloneDX validation, SHA-256 artifact storage, component extraction, and CVE cross-referencing |
| `ScanEventService` | Sequence-numbered PostgreSQL persistence (`scan_events`) + live `SseEmitter` broadcasting with heartbeats |
| `ScannerHealthService` / `ScannerDbUpdateService` | Live runtime probe, cache `metadata.json` inspection, and separated DB/checks updates |

## 3. Scan Execution Pipeline

```mermaid
flowchart LR
    API["POST /api/v1/scans"] --> QUEUE["PostgreSQL Scan (QUEUED)"]
    QUEUE --> DISPATCH["ScanJobDispatcher (Bounded Semaphore)"]
    DISPATCH --> VERIFY["Verify READY Source + File Inventory"]
    VERIFY --> STATIC["StaticRuleScanner (Java AST/YAML)"]
    STATIC --> TRIVY["TrivyScannerAdapter (Isolated Container --network=none)"]
    TRIVY --> NORM["Normalize + Deduplicate + Redact Secrets"]
    NORM --> SBOM["CycloneDX SBOM Generation & Cross-Ref"]
    SBOM --> PERSIST["Persist Findings + Counts + Audit + SCAN_COMPLETED SSE"]
```

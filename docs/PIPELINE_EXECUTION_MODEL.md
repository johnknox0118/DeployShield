# Pipeline Execution Model & Gate Enforcement

## Asynchronous Pipeline States

`RECEIVED -> VALIDATING -> SOURCE_INGESTION -> SCAN_QUEUED -> SCANNING -> SECURITY_ANALYSIS -> POLICY_EVALUATION -> COMPLETED | FAILED | CANCELLED | TIMED_OUT`

Each state transition appends an ordered `CiPipelineExecutionEventEntity` row in PostgreSQL (`ci_pipeline_execution_events`). `PipelineJobDispatcher` executes queued pipelines with bounded worker concurrency (`maxConcurrentPipelines`), deadline watchdogs, and startup recovery of abandoned runs.

## Authoritative Continuation Decision (`POST /api/v1/ci/pipelines/{id}/revalidate`)

`PipelineGateEnforcementService.revalidateAndGetGateStatus` refuses continuation (`continuationAllowed = false`) unless ALL invariants hold simultaneously at revalidation time:
1. Integration status is `ACTIVE`.
2. `sourceVerificationStatus == VERIFIED_COMMIT` (checked-out Git commit SHA matches `commitSha`, reachable from `gitRef`, no `UNVERIFIED_ARCHIVE`).
3. Pipeline execution completed with Phase 8 `DeploymentGateDecisionType.PASS` and `eligible == true`.
4. `DeploymentDecisionService.verifyFreshnessAndInvalidateIfStale` confirms `validityState == VALID` (not expired, no policy drift, no newer scan, no revoked exception or approval).
5. Zero unresolved blocking violations or manual review requirements.
6. Caller context matches `repository`, `gitRef`, `commitSha`, and `environment`.
7. Authorization remains strictly `authorizationScope = SOURCE_STAGE_ONLY`.

package com.deployshield.scanner;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingNormalizerAndDeduplicator;
import com.deployshield.finding.FindingRepository;
import com.deployshield.finding.NormalizedFindingCandidate;
import com.deployshield.finding.Severity;
import com.deployshield.graph.SecurityGraphService;
import com.deployshield.intelligence.VulnerabilityEnrichmentService;
import com.deployshield.intelligence.VulnerabilityIntelligenceService;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.ProjectSourceRepository;
import com.deployshield.project.SourceFile;
import com.deployshield.project.SourceFileRepository;
import com.deployshield.project.SourceLifecycleState;
import com.deployshield.project.SourceStorageService;
import com.deployshield.remediation.RemediationRecommendationService;
import com.deployshield.risk.RiskAssessmentService;
import com.deployshield.sbom.SbomArtifact;
import com.deployshield.sbom.SbomArtifactRepository;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.sbom.SbomComponentRepository;
import com.deployshield.sbom.SbomService;
import com.deployshield.scanner.rules.StaticRuleScanner;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class ScanWorker {

    private static final Logger log = LoggerFactory.getLogger(ScanWorker.class);

    private final ScanRepository scanRepository;
    private final ProjectRepository projectRepository;
    private final ProjectSourceRepository projectSourceRepository;
    private final SourceFileRepository sourceFileRepository;
    private final SourceStorageService storageService;
    private final ScannerAdapter scannerAdapter;
    private final StaticRuleScanner staticRuleScanner;
    private final FindingNormalizerAndDeduplicator normalizer;
    private final FindingRepository findingRepository;
    private final SbomService sbomService;
    private final SbomArtifactRepository sbomArtifactRepository;
    private final SbomComponentRepository sbomComponentRepository;
    private final VulnerabilityIntelligenceService intelligenceService;
    private final VulnerabilityEnrichmentService enrichmentService;
    private final ScanEventService eventService;
    private final ScanCancellationService cancellationService;
    private final AuditService auditService;
    private final RiskAssessmentService riskAssessmentService;
    private final SecurityGraphService securityGraphService;
    private final RemediationRecommendationService remediationService;
    private final TransactionTemplate txTemplate;

    public ScanWorker(
            ScanRepository scanRepository,
            ProjectRepository projectRepository,
            ProjectSourceRepository projectSourceRepository,
            SourceFileRepository sourceFileRepository,
            SourceStorageService storageService,
            ScannerAdapter scannerAdapter,
            StaticRuleScanner staticRuleScanner,
            FindingNormalizerAndDeduplicator normalizer,
            FindingRepository findingRepository,
            SbomService sbomService,
            SbomArtifactRepository sbomArtifactRepository,
            SbomComponentRepository sbomComponentRepository,
            VulnerabilityIntelligenceService intelligenceService,
            VulnerabilityEnrichmentService enrichmentService,
            ScanEventService eventService,
            ScanCancellationService cancellationService,
            AuditService auditService,
            RiskAssessmentService riskAssessmentService,
            PlatformTransactionManager transactionManager
    ) {
        this(
                scanRepository, projectRepository, projectSourceRepository, sourceFileRepository,
                storageService, scannerAdapter, staticRuleScanner, normalizer, findingRepository,
                sbomService, sbomArtifactRepository, sbomComponentRepository,
                intelligenceService, enrichmentService, eventService, cancellationService,
                auditService, riskAssessmentService, null, null, transactionManager
        );
    }

    @Autowired
    public ScanWorker(
            ScanRepository scanRepository,
            ProjectRepository projectRepository,
            ProjectSourceRepository projectSourceRepository,
            SourceFileRepository sourceFileRepository,
            SourceStorageService storageService,
            ScannerAdapter scannerAdapter,
            StaticRuleScanner staticRuleScanner,
            FindingNormalizerAndDeduplicator normalizer,
            FindingRepository findingRepository,
            SbomService sbomService,
            SbomArtifactRepository sbomArtifactRepository,
            SbomComponentRepository sbomComponentRepository,
            VulnerabilityIntelligenceService intelligenceService,
            VulnerabilityEnrichmentService enrichmentService,
            ScanEventService eventService,
            ScanCancellationService cancellationService,
            AuditService auditService,
            RiskAssessmentService riskAssessmentService,
            SecurityGraphService securityGraphService,
            @Lazy RemediationRecommendationService remediationService,
            PlatformTransactionManager transactionManager
    ) {
        this.scanRepository = scanRepository;
        this.projectRepository = projectRepository;
        this.projectSourceRepository = projectSourceRepository;
        this.sourceFileRepository = sourceFileRepository;
        this.storageService = storageService;
        this.scannerAdapter = scannerAdapter;
        this.staticRuleScanner = staticRuleScanner;
        this.normalizer = normalizer;
        this.findingRepository = findingRepository;
        this.sbomService = sbomService;
        this.sbomArtifactRepository = sbomArtifactRepository;
        this.sbomComponentRepository = sbomComponentRepository;
        this.intelligenceService = intelligenceService;
        this.enrichmentService = enrichmentService;
        this.eventService = eventService;
        this.cancellationService = cancellationService;
        this.auditService = auditService;
        this.riskAssessmentService = riskAssessmentService;
        this.securityGraphService = securityGraphService;
        this.remediationService = remediationService;
        this.txTemplate = new TransactionTemplate(transactionManager);
    }

    public void executeScanJob(UUID scanId) {
        ClaimedScanContext ctx = claimScanJob(scanId);
        if (ctx == null) {
            return;
        }

        cancellationService.register(scanId);
        Path workDir = null;
        try {
            eventService.emit(scanId, ctx.organizationId(), ScanEventType.SCAN_STARTED,
                    "Initialize", 5, "Scan job started in isolated worker boundary.", null);
            auditService.record(
                    ctx.organizationId(), ctx.triggeredByUserId(), ctx.triggeredByEmail(), scanId,
                    "SCAN_STARTED", "/api/v1/scans/" + scanId, ctx.projectName(),
                    AuditResult.SUCCESS, null, Map.of("sourceId", ctx.sourceId().toString())
            );

            checkCancelled(scanId);
            updateProgress(scanId, "Source verification", 15);
            eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_STARTED,
                    "Source verification", 15, "Verifying source integrity and file inventory.", null);

            SourceSnapshot snapshot = loadAndVerifySource(ctx);
            eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_COMPLETED,
                    "Source verification", 25,
                    "Verified READY source with " + snapshot.inventory().size() + " files.", null);

            workDir = storageService.allocateScanWorkDir(scanId);

            // Stage: Custom static rules (non-executing Java engine)
            List<NormalizedFindingCandidate> allCandidates = new ArrayList<>();
            checkCancelled(scanId);
            if (ctx.runMisconfig() || ctx.runSecrets()) {
                updateProgress(scanId, "Custom static rules", 35);
                eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_STARTED,
                        "Custom static rules", 35, "Evaluating Dockerfile, Compose, and Kubernetes static rules.", null);
                List<NormalizedFindingCandidate> customHits = staticRuleScanner.scanSourceTree(
                        snapshot.sourceDir(), snapshot.inventory());
                allCandidates.addAll(customHits);
                eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_COMPLETED,
                        "Custom static rules", 45,
                        "Static rule evaluation completed (" + customHits.size() + " raw matches).", null);
            }

            // Stage: Isolated Trivy filesystem scan
            checkCancelled(scanId);
            String scannerVersion = "static-only";
            String dbVersion = null;
            Instant dbUpdatedAt = null;

            Set<String> trivyScanners = ctx.trivyScanners();
            if (!trivyScanners.isEmpty()) {
                updateProgress(scanId, "Trivy filesystem scan", 55);
                eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_STARTED,
                        "Trivy filesystem scan", 55,
                        "Running offline Trivy scan (" + String.join(", ", trivyScanners) + ").", null);

                ScannerAdapter.TrivyScanResult trivyResult = scannerAdapter.scanFilesystem(
                        scanId,
                        snapshot.sourceDir(),
                        workDir,
                        trivyScanners,
                        () -> isCancelled(scanId)
                );
                scannerVersion = trivyResult.scannerVersion();
                dbVersion = trivyResult.dbVersion();
                dbUpdatedAt = trivyResult.dbUpdatedAt();
                allCandidates.addAll(trivyResult.candidates());

                eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_COMPLETED,
                        "Trivy filesystem scan", 75,
                        "Trivy filesystem scan finished (" + trivyResult.candidates().size() + " raw matches).", null);
            }

            // Stage: Normalize, deduplicate, redact secrets, persist findings
            checkCancelled(scanId);
            updateProgress(scanId, "Normalize & persist findings", 80);
            eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_STARTED,
                    "Normalize & persist findings", 80, "Normalizing findings, redacting secrets, and persisting results.", null);

            Instant detectedAt = Instant.now();
            intelligenceService.recordTrivyScanMetadata(allCandidates, scannerVersion, detectedAt);
            List<Finding> savedFindings = persistNormalizedFindings(
                    ctx, detectedAt, allCandidates
            );
            for (int i = 0; i < Math.min(20, savedFindings.size()); i++) {
                Finding f = savedFindings.get(i);
                eventService.emit(scanId, ctx.organizationId(), ScanEventType.FINDING_DISCOVERED,
                        "Normalize & persist findings", 85,
                        f.getSeverity() + ": " + f.getTitle(), f.getId());
            }
            eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_COMPLETED,
                    "Normalize & persist findings", 88,
                    "Persisted " + savedFindings.size() + " deduplicated finding(s).", null);

            // Stage: CycloneDX SBOM generation (if requested)
            checkCancelled(scanId);
            if (ctx.runSbom()) {
                updateProgress(scanId, "CycloneDX SBOM", 90);
                eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_STARTED,
                        "CycloneDX SBOM", 90, "Generating offline CycloneDX SBOM artifact.", null);

                byte[] sbomBytes = scannerAdapter.generateCycloneDxSbom(
                        scanId,
                        snapshot.sourceDir(),
                        workDir,
                        () -> isCancelled(scanId)
                );
                if ("static-only".equals(scannerVersion)) {
                    scannerVersion = scannerAdapter.probeVersion();
                }
                int componentCount = persistCycloneDxSbom(ctx, sbomBytes, scannerVersion, savedFindings);
                eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_COMPLETED,
                        "CycloneDX SBOM", 96,
                        "Generated CycloneDX SBOM (" + componentCount + " components).", null);
            }

            checkCancelled(scanId);
            if (riskAssessmentService != null) {
                updateProgress(scanId, "Contextual risk scoring", 97);
                eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_STARTED,
                        "Contextual risk scoring", 97, "Evaluating DCRS v1.0 contextual risk factors and uncertainty intervals.", null);
                try {
                    var riskSummary = riskAssessmentService.evaluateScanRisk(
                            ctx.organizationId(), ctx.projectId(), ctx.scanId(), ctx.sourceId(),
                            "INITIAL_SCAN", ctx.triggeredByEmail(), null);
                    eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_COMPLETED,
                            "Contextual risk scoring", 99,
                            "Computed DCRS Project Risk Index " + riskSummary.projectRiskIndex()
                                    + " (" + riskSummary.averageEvidenceCoverage() + "% avg evidence coverage).", null);
                } catch (Exception riskEx) {
                    log.warn("Non-fatal Phase 5 contextual risk evaluation failure for scan {}: {}", scanId, riskEx.getMessage());
                    eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_COMPLETED,
                            "Contextual risk scoring", 99,
                            "Scan findings saved; contextual risk scoring deferred due to non-fatal context evaluation issue.", null);
                }
            }

            if (securityGraphService != null) {
                updateProgress(scanId, "Security relationship graph", 99);
                eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_STARTED,
                        "Security relationship graph", 99,
                        "Constructing evidence-backed security relationship graph and potential path analysis.", null);
                try {
                    var graphResp = securityGraphService.generateForScan(
                            ctx.organizationId(), ctx.projectId(), ctx.scanId(), ctx.sourceId(),
                            "INITIAL_SCAN", ctx.triggeredByEmail());
                    eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_COMPLETED,
                            "Security relationship graph", 99,
                            "Generated security graph (" + graphResp.totalNodesInSnapshot() + " nodes, "
                                    + graphResp.totalEdgesInSnapshot() + " edges, "
                                    + graphResp.paths().size() + " potential paths).", null);
                } catch (Exception graphEx) {
                    log.warn("Non-fatal Phase 6 security graph generation failure for scan {}: {}", scanId, graphEx.getMessage());
                    eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_COMPLETED,
                            "Security relationship graph", 99,
                            "Scan findings saved; security relationship graph generation deferred due to non-fatal issue.", null);
                }
            }

            if (remediationService != null) {
                updateProgress(scanId, "Remediation planning & simulation previews", 99);
                eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_STARTED,
                        "Remediation planning", 99,
                        "Generating evidence-backed remediation guidance and priority previews.", null);
                try {
                    var remList = remediationService.generateForScan(
                            ctx.organizationId(), ctx.projectId(), ctx.scanId(), ctx.sourceId());
                    eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_COMPLETED,
                            "Remediation planning", 99,
                            "Generated " + remList.size() + " prioritized remediation recommendations.", null);
                } catch (Exception remEx) {
                    log.warn("Non-fatal Phase 7 remediation generation failure for scan {}: {}", scanId, remEx.getMessage());
                    eventService.emit(scanId, ctx.organizationId(), ScanEventType.STAGE_COMPLETED,
                            "Remediation planning", 99,
                            "Scan findings saved; remediation generation deferred due to non-fatal issue.", null);
                }
            }

            checkCancelled(scanId);
            finalizeCompleted(ctx, savedFindings, scannerVersion, dbVersion, dbUpdatedAt);

        } catch (ScanCancelledException ex) {
            finalizeFailureOrCancel(ctx, ScanLifecycleState.CANCELLED, "SCAN_CANCELLED",
                    "Scan was cancelled by user request.", ScanEventType.SCAN_CANCELLED, "SCAN_CANCELLED");
        } catch (ScanTimedOutException ex) {
            finalizeFailureOrCancel(ctx, ScanLifecycleState.TIMED_OUT, "SCAN_TIMED_OUT",
                    "Scan exceeded configured execution timeout.", ScanEventType.SCAN_FAILED, "SCAN_TIMED_OUT");
        } catch (ScannerExecutionException ex) {
            finalizeFailureOrCancel(ctx, ScanLifecycleState.FAILED, ex.getErrorCode(),
                    sanitizeError(ex.getMessage()), ScanEventType.SCAN_FAILED, "SCAN_FAILED");
        } catch (Exception ex) {
            log.error("Unexpected failure in scan worker for {}: {}", scanId, ex.getMessage());
            finalizeFailureOrCancel(ctx, ScanLifecycleState.FAILED, "SCAN_INTERNAL_ERROR",
                    "Scan failed due to an internal worker error.", ScanEventType.SCAN_FAILED, "SCAN_FAILED");
        } finally {
            cancellationService.clear(scanId);
            if (workDir != null) {
                storageService.deleteDirectoryQuietly(workDir);
            }
        }
    }

    private ClaimedScanContext claimScanJob(UUID scanId) {
        return txTemplate.execute(status -> {
            Scan scan = scanRepository.findByIdForUpdate(scanId).orElse(null);
            if (scan == null || scan.getLifecycleState() != ScanLifecycleState.QUEUED) {
                return null;
            }
            if (scan.isCancelRequested()) {
                scan.transitionTo(ScanLifecycleState.CANCELLED);
                scan.setCompletedAt(Instant.now());
                scan.setCurrentStage("Cancelled");
                scanRepository.save(scan);
                return null;
            }
            Instant now = Instant.now();
            scan.transitionTo(ScanLifecycleState.RUNNING);
            scan.setExecutionStartedAt(now);
            scan.setHeartbeatAt(now);
            scan.setCurrentStage("Initialize");
            scan.setProgressPercent(5);
            scanRepository.saveAndFlush(scan);

            Set<String> selected = parseScanners(scan.getScannersCsv());
            return new ClaimedScanContext(
                    scan.getId(),
                    scan.getOrganizationId(),
                    scan.getProjectId(),
                    scan.getProject().getName(),
                    scan.getSourceId(),
                    scan.getTriggeredBy().getId(),
                    scan.getTriggeredBy().getEmail(),
                    scan.getEnvironment(),
                    scan.getExecutionStartedAt(),
                    selected
            );
        });
    }

    private SourceSnapshot loadAndVerifySource(ClaimedScanContext ctx) {
        return txTemplate.execute(status -> {
            ProjectSource source = projectSourceRepository
                    .findOwnedSource(ctx.sourceId(), ctx.projectId(), ctx.organizationId())
                    .orElseThrow(() -> new ScannerExecutionException("SOURCE_NOT_FOUND", "Target source no longer exists."));
            if (source.getLifecycleState() != SourceLifecycleState.READY) {
                throw new ScannerExecutionException("SOURCE_NOT_READY", "Target source is not in READY state.");
            }
            Path sourceDir = storageService.resolveSourceDir(ctx.organizationId(), ctx.projectId(), ctx.sourceId());
            if (!Files.isDirectory(sourceDir)) {
                throw new ScannerExecutionException("SOURCE_STORAGE_MISSING", "Managed source files are missing on disk.");
            }
            List<SourceFile> inventory = sourceFileRepository
                    .findAllBySourceIdAndProjectIdOrderByRelativePathAsc(ctx.sourceId(), ctx.projectId());
            if (inventory.isEmpty()) {
                throw new ScannerExecutionException("SOURCE_EMPTY", "Target source has no inventoried files to scan.");
            }
            return new SourceSnapshot(sourceDir, inventory);
        });
    }

    private List<Finding> persistNormalizedFindings(
            ClaimedScanContext ctx,
            Instant detectedAt,
            List<NormalizedFindingCandidate> rawCandidates
    ) {
        return txTemplate.execute(status -> {
            Project project = projectRepository.findByIdAndOrganizationId(ctx.projectId(), ctx.organizationId())
                    .orElseThrow(() -> new ScannerExecutionException("PROJECT_NOT_FOUND", "Project not found."));
            Scan scan = scanRepository.findById(ctx.scanId())
                    .orElseThrow(() -> new ScannerExecutionException("SCAN_NOT_FOUND", "Scan record not found."));

            List<String> preliminaryFingerprints = rawCandidates.stream()
                    .map(c -> normalizer.computeFingerprint(ctx.sourceId(), c))
                    .distinct()
                    .toList();

            Map<String, Instant> earliestMap = new HashMap<>();
            if (!preliminaryFingerprints.isEmpty()) {
                for (Object[] row : findingRepository.findEarliestFirstSeenByProjectAndFingerprints(
                        ctx.projectId(), preliminaryFingerprints)) {
                    earliestMap.put((String) row[0], (Instant) row[1]);
                }
            }

            List<Finding> entities = normalizer.deduplicateAndBuild(
                    project,
                    scan,
                    ctx.sourceId(),
                    ctx.environment(),
                    detectedAt,
                    rawCandidates,
                    earliestMap
            );
            enrichmentService.enrichFindingsFromStoredMetadata(entities);
            return findingRepository.saveAll(entities);
        });
    }

    private int persistCycloneDxSbom(
            ClaimedScanContext ctx,
            byte[] sbomBytes,
            String scannerVersion,
            List<Finding> savedFindings
    ) {
        Integer count = txTemplate.execute(status -> {
            Project project = projectRepository.findByIdAndOrganizationId(ctx.projectId(), ctx.organizationId())
                    .orElseThrow(() -> new ScannerExecutionException("PROJECT_NOT_FOUND", "Project not found."));
            Scan scan = scanRepository.findById(ctx.scanId())
                    .orElseThrow(() -> new ScannerExecutionException("SCAN_NOT_FOUND", "Scan record not found."));
            try {
                SbomArtifact artifact = sbomService.validateStoreAndPersistAll(
                        project, scan, sbomBytes, scannerVersion, savedFindings
                );
                return artifact.getComponentCount();
            } catch (Exception ex) {
                throw new ScannerExecutionException("SBOM_PERSIST_FAILED", "Failed to validate and store CycloneDX SBOM.", ex);
            }
        });
        return count != null ? count : 0;
    }

    private void finalizeCompleted(
            ClaimedScanContext ctx,
            List<Finding> savedFindings,
            String scannerVersion,
            String dbVersion,
            Instant dbUpdatedAt
    ) {
        int critical = 0;
        int high = 0;
        int medium = 0;
        int low = 0;
        int info = 0;
        for (Finding f : savedFindings) {
            switch (f.getSeverity()) {
                case CRITICAL -> critical++;
                case HIGH -> high++;
                case MEDIUM -> medium++;
                case LOW -> low++;
                case INFO, UNKNOWN -> info++;
            }
        }
        int total = savedFindings.size();
        Instant now = Instant.now();
        long durationMs = Math.max(0L, Duration.between(ctx.executionStartedAt(), now).toMillis());

        int finalCritical = critical;
        int finalHigh = high;
        int finalMedium = medium;
        int finalLow = low;
        int finalInfo = info;

        txTemplate.executeWithoutResult(status -> {
            Scan scan = scanRepository.findByIdForUpdate(ctx.scanId()).orElseThrow();
            scan.transitionTo(ScanLifecycleState.COMPLETED);
            scan.setCurrentStage("Completed");
            scan.setProgressPercent(100);
            scan.setFindingsCount(total);
            scan.setCriticalCount(finalCritical);
            scan.setHighCount(finalHigh);
            scan.setMediumCount(finalMedium);
            scan.setLowCount(finalLow);
            scan.setInfoCount(finalInfo);
            scan.setCompletedAt(now);
            scan.setDurationMs(durationMs);
            scan.setHeartbeatAt(now);
            scan.setScannerVersion(scannerVersion);
            scan.setDbVersion(dbVersion);
            scan.setDbUpdatedAt(dbUpdatedAt);
            scanRepository.save(scan);

            Project project = projectRepository.findByIdAndOrganizationId(ctx.projectId(), ctx.organizationId())
                    .orElse(null);
            if (project != null) {
                project.updateScanSeveritySummary(now, finalCritical, finalHigh, finalMedium, finalLow);
                projectRepository.save(project);
            }
        });

        eventService.emit(ctx.scanId(), ctx.organizationId(), ScanEventType.SCAN_COMPLETED,
                "Completed", 100,
                "Scan completed (" + total + " finding(s) persisted in " + durationMs + " ms).", null);

        auditService.record(
                ctx.organizationId(), ctx.triggeredByUserId(), ctx.triggeredByEmail(), ctx.scanId(),
                "SCAN_COMPLETED", "/api/v1/scans/" + ctx.scanId(), ctx.projectName(),
                AuditResult.SUCCESS, null,
                Map.of("findings", total, "critical", critical, "high", high, "durationMs", durationMs)
        );
    }

    private void finalizeFailureOrCancel(
            ClaimedScanContext ctx,
            ScanLifecycleState state,
            String errorCode,
            String sanitizedMessage,
            ScanEventType eventType,
            String auditAction
    ) {
        Instant now = Instant.now();
        long durationMs = ctx.executionStartedAt() != null
                ? Math.max(0L, Duration.between(ctx.executionStartedAt(), now).toMillis()) : 0L;
        txTemplate.executeWithoutResult(status -> {
            Scan scan = scanRepository.findByIdForUpdate(ctx.scanId()).orElse(null);
            if (scan == null || scan.getLifecycleState().isTerminal()) {
                return;
            }
            scan.transitionTo(state);
            scan.setCurrentStage(state == ScanLifecycleState.CANCELLED ? "Cancelled" : "Failed");
            scan.setCompletedAt(now);
            scan.setDurationMs(durationMs);
            scan.setHeartbeatAt(now);
            scan.setErrorCode(errorCode);
            scan.setErrorMessage(sanitizedMessage);
            scanRepository.save(scan);
        });

        eventService.emit(ctx.scanId(), ctx.organizationId(), eventType,
                state == ScanLifecycleState.CANCELLED ? "Cancelled" : "Failed", null, sanitizedMessage, null);

        auditService.record(
                ctx.organizationId(), ctx.triggeredByUserId(), ctx.triggeredByEmail(), ctx.scanId(),
                auditAction, "/api/v1/scans/" + ctx.scanId(), ctx.projectName(),
                AuditResult.SUCCESS, null,
                Map.of("errorCode", errorCode)
        );
    }

    private void updateProgress(UUID scanId, String stage, int percent) {
        txTemplate.executeWithoutResult(status -> scanRepository.findByIdForUpdate(scanId).ifPresent(scan -> {
            if (!scan.getLifecycleState().isTerminal()) {
                scan.setCurrentStage(stage);
                scan.setProgressPercent(percent);
                scan.setHeartbeatAt(Instant.now());
                scanRepository.save(scan);
            }
        }));
    }

    private void checkCancelled(UUID scanId) {
        if (isCancelled(scanId)) {
            throw new ScanCancelledException("Scan cancelled by request.");
        }
    }

    private boolean isCancelled(UUID scanId) {
        if (cancellationService.isCancellationRequested(scanId)) {
            return true;
        }
        return scanRepository.findById(scanId).map(Scan::isCancelRequested).orElse(false);
    }

    private static Set<String> parseScanners(String csv) {
        Set<String> set = new LinkedHashSet<>();
        if (csv != null) {
            for (String s : csv.split(",")) {
                String clean = s.trim();
                if (!clean.isEmpty()) {
                    set.add(clean);
                }
            }
        }
        return set;
    }

    private static String sanitizeError(String raw) {
        if (raw == null || raw.isBlank()) {
            return "Scan failed.";
        }
        String single = raw.replaceAll("[\\r\\n]+", " ").trim();
        return single.length() <= 290 ? single : single.substring(0, 287) + "...";
    }

    private record SourceSnapshot(Path sourceDir, List<SourceFile> inventory) {}

    private record ClaimedScanContext(
            UUID scanId,
            UUID organizationId,
            UUID projectId,
            String projectName,
            UUID sourceId,
            UUID triggeredByUserId,
            String triggeredByEmail,
            com.deployshield.common.Environment environment,
            Instant executionStartedAt,
            Set<String> selectedScanners
    ) {
        boolean runVulns() {
            return selectedScanners.stream().anyMatch(s -> "Vulnerabilities".equalsIgnoreCase(s));
        }

        boolean runMisconfig() {
            return selectedScanners.stream().anyMatch(s -> "Misconfigurations".equalsIgnoreCase(s));
        }

        boolean runSecrets() {
            return selectedScanners.stream().anyMatch(s -> "Secrets".equalsIgnoreCase(s));
        }

        boolean runSbom() {
            return selectedScanners.stream().anyMatch(s -> "SBOM".equalsIgnoreCase(s));
        }

        Set<String> trivyScanners() {
            Set<String> set = new LinkedHashSet<>();
            if (runVulns()) {
                set.add("vuln");
            }
            if (runMisconfig()) {
                set.add("misconfig");
            }
            if (runSecrets()) {
                set.add("secret");
            }
            return set;
        }
    }
}

package com.deployshield.risk;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.graph.SecurityGraphService;
import com.deployshield.intelligence.IntelligenceProviderStatusEntity;
import com.deployshield.intelligence.IntelligenceProviderStatusRepository;
import com.deployshield.intelligence.KevCatalogEntryEntity;
import com.deployshield.intelligence.KevCatalogEntryRepository;
import com.deployshield.intelligence.VulnerabilityMetadataEntity;
import com.deployshield.intelligence.VulnerabilityMetadataRepository;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.sbom.DependencyGraphDto;
import com.deployshield.sbom.DependencyGraphService;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.sbom.SbomComponentRepository;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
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
import org.springframework.transaction.annotation.Transactional;

/**
 * Orchestrates Phase 5 context-aware risk evaluation runs, immutable assessment persistence,
 * prioritization queries, reassessment workflows, and legacy endpoint compatibility.
 */
@Service
public class RiskAssessmentService {

    private static final Logger log = LoggerFactory.getLogger(RiskAssessmentService.class);

    private final RiskEvaluationRunRepository runRepository;
    private final FindingRiskAssessmentRepository assessmentRepository;
    private final RiskFactorAssessmentRepository factorAssessmentRepository;
    private final ProjectRiskSummaryRepository summaryRepository;
    private final DeploymentEvidenceRepository evidenceRepository;
    private final FindingContextCorrelationRepository correlationRepository;
    private final FindingRepository findingRepository;
    private final ProjectRepository projectRepository;
    private final ScanRepository scanRepository;
    private final SbomComponentRepository sbomComponentRepository;
    private final VulnerabilityMetadataRepository metadataRepository;
    private final KevCatalogEntryRepository kevRepository;
    private final IntelligenceProviderStatusRepository providerStatusRepository;
    private final RiskProfileService profileService;
    private final AssetContextService assetContextService;
    private final StaticDeploymentContextExtractor staticContextExtractor;
    private final ContextCorrelationService correlationService;
    private final DependencyGraphService dependencyGraphService;
    private final RiskFactorExtractor factorExtractor;
    private final ContextualRiskEngine contextualRiskEngine;
    private final RiskAggregationService aggregationService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final SecurityGraphService securityGraphService;

    public RiskAssessmentService(
            RiskEvaluationRunRepository runRepository,
            FindingRiskAssessmentRepository assessmentRepository,
            RiskFactorAssessmentRepository factorAssessmentRepository,
            ProjectRiskSummaryRepository summaryRepository,
            DeploymentEvidenceRepository evidenceRepository,
            FindingContextCorrelationRepository correlationRepository,
            FindingRepository findingRepository,
            ProjectRepository projectRepository,
            ScanRepository scanRepository,
            SbomComponentRepository sbomComponentRepository,
            VulnerabilityMetadataRepository metadataRepository,
            KevCatalogEntryRepository kevRepository,
            IntelligenceProviderStatusRepository providerStatusRepository,
            RiskProfileService profileService,
            AssetContextService assetContextService,
            StaticDeploymentContextExtractor staticContextExtractor,
            ContextCorrelationService correlationService,
            DependencyGraphService dependencyGraphService,
            RiskFactorExtractor factorExtractor,
            ContextualRiskEngine contextualRiskEngine,
            RiskAggregationService aggregationService,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this(
                runRepository, assessmentRepository, factorAssessmentRepository, summaryRepository,
                evidenceRepository, correlationRepository, findingRepository, projectRepository,
                scanRepository, sbomComponentRepository, metadataRepository, kevRepository,
                providerStatusRepository, profileService, assetContextService, staticContextExtractor,
                correlationService, dependencyGraphService, factorExtractor, contextualRiskEngine,
                aggregationService, auditService, objectMapper, null
        );
    }

    @Autowired
    public RiskAssessmentService(
            RiskEvaluationRunRepository runRepository,
            FindingRiskAssessmentRepository assessmentRepository,
            RiskFactorAssessmentRepository factorAssessmentRepository,
            ProjectRiskSummaryRepository summaryRepository,
            DeploymentEvidenceRepository evidenceRepository,
            FindingContextCorrelationRepository correlationRepository,
            FindingRepository findingRepository,
            ProjectRepository projectRepository,
            ScanRepository scanRepository,
            SbomComponentRepository sbomComponentRepository,
            VulnerabilityMetadataRepository metadataRepository,
            KevCatalogEntryRepository kevRepository,
            IntelligenceProviderStatusRepository providerStatusRepository,
            RiskProfileService profileService,
            AssetContextService assetContextService,
            StaticDeploymentContextExtractor staticContextExtractor,
            ContextCorrelationService correlationService,
            DependencyGraphService dependencyGraphService,
            RiskFactorExtractor factorExtractor,
            ContextualRiskEngine contextualRiskEngine,
            RiskAggregationService aggregationService,
            AuditService auditService,
            ObjectMapper objectMapper,
            @Lazy SecurityGraphService securityGraphService
    ) {
        this.runRepository = runRepository;
        this.assessmentRepository = assessmentRepository;
        this.factorAssessmentRepository = factorAssessmentRepository;
        this.summaryRepository = summaryRepository;
        this.evidenceRepository = evidenceRepository;
        this.correlationRepository = correlationRepository;
        this.findingRepository = findingRepository;
        this.projectRepository = projectRepository;
        this.scanRepository = scanRepository;
        this.sbomComponentRepository = sbomComponentRepository;
        this.metadataRepository = metadataRepository;
        this.kevRepository = kevRepository;
        this.providerStatusRepository = providerStatusRepository;
        this.profileService = profileService;
        this.assetContextService = assetContextService;
        this.staticContextExtractor = staticContextExtractor;
        this.correlationService = correlationService;
        this.dependencyGraphService = dependencyGraphService;
        this.factorExtractor = factorExtractor;
        this.contextualRiskEngine = contextualRiskEngine;
        this.aggregationService = aggregationService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.securityGraphService = securityGraphService;
    }

    @Transactional
    public RiskDtos.ProjectRiskSummaryDto evaluateScanRisk(
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            UUID sourceId,
            String triggerType,
            String triggeredByEmail,
            UUID requestedProfileVersionId
    ) {
        long startNs = System.nanoTime();
        Instant now = Instant.now();

        Project project = requireProject(projectId, organizationId);
        RiskProfileService.ResolvedVersionRef profileRef = requestedProfileVersionId != null
                ? resolveSpecificProfileRef(organizationId, requestedProfileVersionId)
                : profileService.resolveActiveProfileRef(organizationId);
        RiskDtos.ParsedProfileConfig profile = profileRef.config();

        List<IntelligenceProviderStatusEntity> providers = providerStatusRepository.findAllByOrderByProviderKeyAsc();
        IntelligenceProviderStatusEntity kevProvider = null;
        IntelligenceProviderStatusEntity epssProvider = null;
        Instant intelSnapshotAt = null;
        for (IntelligenceProviderStatusEntity p : providers) {
            if ("CISA_KEV".equalsIgnoreCase(p.getProviderKey())) kevProvider = p;
            if ("FIRST_EPSS".equalsIgnoreCase(p.getProviderKey())) epssProvider = p;
            if (p.getLastSyncSucceededAt() != null && (intelSnapshotAt == null || p.getLastSyncSucceededAt().isAfter(intelSnapshotAt))) {
                intelSnapshotAt = p.getLastSyncSucceededAt();
            }
        }

        List<Finding> findings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projectId, scanId);
        List<SbomComponent> sbomComponents = sbomComponentRepository.findAllByScanIdOrderByNameAsc(scanId);

        // Preserve scan deployment evidence & correlations immutably across reassessments
        List<DeploymentEvidenceEntity> evidenceList = evidenceRepository.findAllByScanIdOrderByFilePathAscLineStartAsc(scanId);
        if (evidenceList.isEmpty()) {
            evidenceList = staticContextExtractor.extractFromSource(organizationId, projectId, scanId, sourceId, now);
            if (!evidenceList.isEmpty()) {
                evidenceList = evidenceRepository.saveAll(evidenceList);
            }
        }

        List<FindingContextCorrelationEntity> correlations = correlationRepository.findAllByScanId(scanId);
        if (correlations.isEmpty()) {
            correlations = correlationService.correlateScanFindings(organizationId, projectId, scanId, findings, sbomComponents, evidenceList);
            if (!correlations.isEmpty()) {
                correlations = correlationRepository.saveAll(correlations);
            }
        }
        Map<UUID, List<FindingContextCorrelationEntity>> corrByFinding = new HashMap<>();
        for (FindingContextCorrelationEntity c : correlations) {
            corrByFinding.computeIfAbsent(c.getFindingId(), k -> new ArrayList<>()).add(c);
        }

        // Bulk load vulnerability intelligence & asset context
        Set<String> cveIds = new LinkedHashSet<>();
        for (Finding f : findings) {
            if (f.getCve() != null && !f.getCve().isBlank()) {
                cveIds.add(f.getCve().trim().toUpperCase(Locale.ROOT));
            }
        }
        Map<String, List<VulnerabilityMetadataEntity>> metaByCve = new HashMap<>();
        Map<String, KevCatalogEntryEntity> kevByCve = new HashMap<>();
        if (!cveIds.isEmpty()) {
            for (VulnerabilityMetadataEntity m : metadataRepository.findAllByCveIdIn(cveIds)) {
                metaByCve.computeIfAbsent(m.getCveId().toUpperCase(Locale.ROOT), k -> new ArrayList<>()).add(m);
            }
            for (KevCatalogEntryEntity k : kevRepository.findAllByCveIdIn(cveIds)) {
                kevByCve.put(k.getCveId().toUpperCase(Locale.ROOT), k);
            }
        }

        AssetContextEntity assetContext = assetContextService.findRaw(organizationId, projectId);
        DependencyGraphDto depGraph = dependencyGraphService.buildGraph(
                organizationId, projectId, project.getName(), false, null, 500);

        RiskEvaluationRunEntity run = runRepository.save(new RiskEvaluationRunEntity(
                organizationId, projectId, scanId,
                profileRef.profileId(), profileRef.versionId(),
                profile.profileKey(), profile.versionLabel(), profile.algorithmVersion(),
                normalizeTriggerType(triggerType),
                "PARTIAL",
                triggeredByEmail,
                intelSnapshotAt
        ));

        List<RiskAggregationService.FindingAssessmentPair> evaluatedPairs = new ArrayList<>();
        List<FindingRiskAssessmentEntity> savedAssessments = new ArrayList<>();
        List<RiskFactorAssessmentEntity> factorEntities = new ArrayList<>();
        int insufficientCount = 0;

        for (Finding f : findings) {
            String cveKey = f.getCve() != null ? f.getCve().trim().toUpperCase(Locale.ROOT) : "";
            RiskFactorExtractor.ExtractionResult extracted = factorExtractor.extractFactors(
                    f,
                    profile,
                    metaByCve.getOrDefault(cveKey, List.of()),
                    kevByCve.get(cveKey),
                    kevProvider,
                    epssProvider,
                    assetContext,
                    evidenceList,
                    corrByFinding.getOrDefault(f.getId(), List.of()),
                    depGraph,
                    now
            );

            RiskDtos.ContextualRiskOutcome outcome = contextualRiskEngine.evaluate(
                    f.getId().toString(),
                    f.getSeverity().name(),
                    extracted.findingCategory(),
                    profile,
                    extracted.factors(),
                    extracted.kevListed(),
                    extracted.epssProbability(),
                    extracted.assetCriticalityScore()
            );

            if (outcome.insufficientContext()) {
                insufficientCount++;
            }

            if (outcome.contextualRiskScore() != null) {
                f.setContextScore(outcome.contextualRiskScore().setScale(0, RoundingMode.HALF_UP).intValue());
            } else {
                f.setContextScore(outcome.upperBoundScore().setScale(0, RoundingMode.HALF_UP).intValue());
            }

            FindingRiskAssessmentEntity entity = new FindingRiskAssessmentEntity(
                    run.getId(), organizationId, projectId, scanId, f.getId(),
                    outcome.algorithmVersion(), outcome.profileVersionLabel(),
                    intelSnapshotAt, now, now,
                    outcome.originalSeverity(), outcome.findingCategory(),
                    outcome.contextualRiskScore(), outcome.lowerBoundScore(), outcome.upperBoundScore(),
                    outcome.riskClassification(), outcome.uncertaintyBandSpan(),
                    outcome.evidenceCoveragePercent(), outcome.insufficientContext(),
                    outcome.kevListed(), outcome.epssProbability(), outcome.assetCriticalityScore(),
                    toJson(outcome.factorEvaluations()),
                    toJson(outcome.missingFactors()),
                    toJson(outcome.staleFactors()),
                    toJson(outcome.conflictingFactors()),
                    toJson(outcome.inapplicableFactors()),
                    outcome.explanation()
            );
            entity = assessmentRepository.save(entity);
            savedAssessments.add(entity);

            for (RiskDtos.FactorEvaluation fe : outcome.factorEvaluations()) {
                factorEntities.add(new RiskFactorAssessmentEntity(
                        entity.getId(),
                        fe.factorKey().name(),
                        fe.factorLabel(),
                        fe.state(),
                        fe.normalizedValue(),
                        fe.weight(),
                        fe.weightedContribution(),
                        fe.evidenceSource(),
                        fe.evidenceReference(),
                        fe.evidenceTimestamp(),
                        fe.reason()
                ));
            }

            evaluatedPairs.add(new RiskAggregationService.FindingAssessmentPair(f, outcome));
        }

        if (!findings.isEmpty()) {
            findingRepository.saveAll(findings);
        }
        if (!factorEntities.isEmpty()) {
            factorAssessmentRepository.saveAll(factorEntities);
        }

        ProjectRiskSummaryEntity summary = summaryRepository.save(aggregationService.aggregate(
                run.getId(), organizationId, projectId, scanId, evaluatedPairs, now));

        project.setRiskScore(summary.getProjectRiskIndex().setScale(0, RoundingMode.HALF_UP).intValue());
        projectRepository.save(project);

        long durationMs = Math.max(1L, (System.nanoTime() - startNs) / 1_000_000L);
        run.setStatus("COMPLETED");
        run.setFindingsEvaluated(evaluatedPairs.size());
        run.setInsufficientContextCount(insufficientCount);
        run.setDurationMs(durationMs);
        runRepository.save(run);

        return toSummaryDto(run, summary, findings, savedAssessments);
    }

    @Transactional
    public RiskDtos.ProjectRiskSummaryDto reassessLatestScan(
            DeployShieldPrincipal principal,
            UUID projectId,
            String triggerType,
            UUID requestedProfileVersionId,
            String clientIp
    ) {
        Project project = requireProject(projectId, principal.getOrganizationId());
        Scan latestCompleted = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(
                        projectId, principal.getOrganizationId()).stream()
                .filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED)
                .findFirst()
                .orElseThrow(() -> new BadRequestException(
                        "NO_COMPLETED_SCAN",
                        "At least one completed scan is required before running contextual risk reassessment."
                ));

        RiskDtos.ProjectRiskSummaryDto dto = evaluateScanRisk(
                principal.getOrganizationId(),
                projectId,
                latestCompleted.getId(),
                latestCompleted.getSource() != null ? latestCompleted.getSource().getId() : null,
                triggerType != null ? triggerType : "MANUAL_REASSESS",
                principal.getEmail(),
                requestedProfileVersionId
        );

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                projectId,
                "RISK_REASSESSED",
                "/api/v1/projects/" + projectId + "/risk/reassess",
                project.getName(),
                AuditResult.SUCCESS,
                clientIp,
                Map.of("scanId", latestCompleted.getId().toString(), "projectRiskIndex", dto.projectRiskIndex())
        );

        if (securityGraphService != null) {
            try {
                securityGraphService.generateForScan(
                        principal.getOrganizationId(),
                        projectId,
                        latestCompleted.getId(),
                        latestCompleted.getSource() != null ? latestCompleted.getSource().getId() : null,
                        "RISK_REASSESS",
                        principal.getEmail()
                );
            } catch (Exception ex) {
                log.warn("Non-fatal security graph regeneration after risk reassessment for project {}: {}",
                        projectId, ex.getMessage());
            }
        }

        return dto;
    }

    @Transactional(readOnly = true)
    public RiskDtos.ProjectRiskSummaryDto getProjectSummary(UUID organizationId, UUID projectId) {
        requireProject(projectId, organizationId);
        RiskEvaluationRunEntity run = runRepository.findFirstByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId)
                .orElse(null);
        if (run == null) {
            return emptySummary(projectId, null);
        }
        ProjectRiskSummaryEntity summary = summaryRepository.findByRunIdAndOrganizationId(run.getId(), organizationId)
                .orElse(null);
        if (summary == null) {
            return emptySummary(projectId, run.getScanId());
        }
        List<Finding> findings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projectId, run.getScanId());
        List<FindingRiskAssessmentEntity> assessments = assessmentRepository.findAllByRunIdOrderByContextualRiskScoreDesc(run.getId());
        return toSummaryDto(run, summary, findings, assessments);
    }

    @Transactional(readOnly = true)
    public RiskDtos.ProjectRiskSummaryDto getScanRiskSummary(UUID organizationId, UUID scanId) {
        Scan scan = scanRepository.findByIdAndOrganizationId(scanId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Scan not found."));
        RiskEvaluationRunEntity run = runRepository.findFirstByScanIdAndOrganizationIdOrderByCreatedAtDesc(scanId, organizationId)
                .orElse(null);
        if (run == null) {
            return emptySummary(scan.getProject().getId(), scanId);
        }
        ProjectRiskSummaryEntity summary = summaryRepository.findByRunIdAndOrganizationId(run.getId(), organizationId)
                .orElse(null);
        if (summary == null) {
            return emptySummary(scan.getProject().getId(), scanId);
        }
        List<Finding> findings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(scan.getProject().getId(), scanId);
        List<FindingRiskAssessmentEntity> assessments = assessmentRepository.findAllByRunIdOrderByContextualRiskScoreDesc(run.getId());
        return toSummaryDto(run, summary, findings, assessments);
    }

    @Transactional(readOnly = true)
    public List<RiskDtos.PrioritizedFindingRiskDto> getPrioritizedFindings(
            UUID organizationId,
            UUID projectId,
            String classification,
            Boolean kevOnly,
            Boolean unknownContextOnly,
            String category,
            BigDecimal minCoverage,
            String sortBy,
            int page,
            int size
    ) {
        requireProject(projectId, organizationId);
        RiskEvaluationRunEntity run = runRepository.findFirstByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId)
                .orElse(null);
        if (run == null) {
            return List.of();
        }
        List<FindingRiskAssessmentEntity> assessments = assessmentRepository.findAllByRunIdOrderByContextualRiskScoreDesc(run.getId());
        List<Finding> findings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projectId, run.getScanId());
        Map<UUID, Finding> findingMap = new HashMap<>();
        for (Finding f : findings) {
            findingMap.put(f.getId(), f);
        }

        List<RiskDtos.PrioritizedFindingRiskDto> items = new ArrayList<>();
        for (FindingRiskAssessmentEntity a : assessments) {
            Finding f = findingMap.get(a.getFindingId());
            if (f == null) continue;
            if (classification != null && !classification.isBlank()
                    && !a.getRiskClassification().name().equalsIgnoreCase(classification.trim())) {
                continue;
            }
            if (Boolean.TRUE.equals(kevOnly) && !a.isKevListed()) continue;
            if (Boolean.TRUE.equals(unknownContextOnly) && !a.isInsufficientContext() && parseList(a.getMissingFactorsJson()).isEmpty()) continue;
            if (category != null && !category.isBlank() && !a.getFindingCategory().equalsIgnoreCase(category.trim())) continue;
            if (minCoverage != null && a.getEvidenceCoveragePercent().compareTo(minCoverage) < 0) continue;

            items.add(toPrioritizedDto(f, a));
        }

        Comparator<RiskDtos.PrioritizedFindingRiskDto> comparator = switch (sortBy != null ? sortBy : "score") {
            case "coverage" -> Comparator.comparing(RiskDtos.PrioritizedFindingRiskDto::evidenceCoveragePercent, Comparator.nullsLast(Comparator.reverseOrder()))
                    .thenComparing(RiskAssessmentService::effectiveSortScore, Comparator.reverseOrder())
                    .thenComparing(RiskDtos.PrioritizedFindingRiskDto::findingId);
            case "epss" -> Comparator.comparing(RiskDtos.PrioritizedFindingRiskDto::epssProbability, Comparator.nullsLast(Comparator.reverseOrder()))
                    .thenComparing(RiskAssessmentService::effectiveSortScore, Comparator.reverseOrder())
                    .thenComparing(RiskDtos.PrioritizedFindingRiskDto::findingId);
            case "upperBound" -> Comparator.comparing(RiskDtos.PrioritizedFindingRiskDto::upperBoundScore, Comparator.nullsLast(Comparator.reverseOrder()))
                    .thenComparing(RiskDtos.PrioritizedFindingRiskDto::findingId);
            default -> Comparator.comparing(RiskAssessmentService::effectiveSortScore, Comparator.reverseOrder())
                    .thenComparing(RiskDtos.PrioritizedFindingRiskDto::kevListed, Comparator.reverseOrder())
                    .thenComparing(RiskDtos.PrioritizedFindingRiskDto::evidenceCoveragePercent, Comparator.reverseOrder())
                    .thenComparing(RiskDtos.PrioritizedFindingRiskDto::findingId);
        };
        items.sort(comparator);

        int safePage = Math.max(0, page);
        int safeSize = Math.max(1, Math.min(size, 200));
        int fromIdx = Math.min(items.size(), safePage * safeSize);
        int toIdx = Math.min(items.size(), fromIdx + safeSize);
        return items.subList(fromIdx, toIdx);
    }

    @Transactional(readOnly = true)
    public RiskDtos.FindingRiskAssessmentDto getFindingRisk(UUID organizationId, UUID findingId) {
        Finding finding = findingRepository.findByIdAndOrganizationId(findingId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Finding not found."));

        FindingRiskAssessmentEntity entity = assessmentRepository
                .findFirstByFindingIdAndOrganizationIdOrderByAssessedAtDesc(findingId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("No contextual risk assessment has been computed for this finding yet."));

        List<RiskFactorAssessmentEntity> factors = factorAssessmentRepository.findAllByAssessmentIdOrderByFactorKeyAsc(entity.getId());
        List<RiskDtos.FactorBreakdownDto> factorDtos = factors.stream()
                .map(fe -> new RiskDtos.FactorBreakdownDto(
                        fe.getFactorKey(),
                        fe.getFactorLabel(),
                        fe.getEvidenceState().name(),
                        fe.getNormalizedValue(),
                        fe.getWeight(),
                        fe.getWeightedContribution(),
                        fe.getEvidenceSource(),
                        fe.getEvidenceReference(),
                        fe.getEvidenceTimestamp() != null ? fe.getEvidenceTimestamp().toString() : null,
                        fe.getReason()
                ))
                .toList();

        List<RiskDtos.CorrelationLinkDto> corrDtos = correlationRepository
                .findAllByFindingIdOrderByCreatedAtDesc(findingId).stream()
                .map(c -> new RiskDtos.CorrelationLinkDto(
                        c.getCorrelationMethod(),
                        c.getConfidence(),
                        c.getServiceName(),
                        c.getSbomComponentId() != null ? c.getSbomComponentId().toString() : null,
                        c.getRationale()
                ))
                .toList();

        return new RiskDtos.FindingRiskAssessmentDto(
                entity.getId().toString(),
                entity.getRunId().toString(),
                finding.getId().toString(),
                finding.getTitle(),
                finding.getCve(),
                finding.getRuleId(),
                entity.getOriginalSeverity(),
                entity.getFindingCategory(),
                entity.getAlgorithmVersion(),
                entity.getProfileVersionLabel(),
                entity.getIntelSnapshotAt() != null ? entity.getIntelSnapshotAt().toString() : null,
                entity.getEvidenceTimestamp().toString(),
                entity.getAssessedAt().toString(),
                entity.getContextualRiskScore(),
                entity.getLowerBoundScore(),
                entity.getUpperBoundScore(),
                entity.getRiskClassification().name(),
                entity.getUncertaintyBandSpan(),
                entity.getEvidenceCoveragePercent(),
                entity.isInsufficientContext(),
                entity.isKevListed(),
                entity.getEpssProbability(),
                entity.getAssetCriticalityScore(),
                parseList(entity.getMissingFactorsJson()),
                parseList(entity.getStaleFactorsJson()),
                parseList(entity.getConflictingFactorsJson()),
                parseList(entity.getInapplicableFactorsJson()),
                factorDtos,
                corrDtos,
                entity.getExplanation()
        );
    }

    @Transactional(readOnly = true)
    public List<RiskDtos.RiskEvaluationRunDto> getProjectHistory(UUID organizationId, UUID projectId) {
        requireProject(projectId, organizationId);
        List<RiskEvaluationRunEntity> runs = runRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId);
        List<ProjectRiskSummaryEntity> summaries = summaryRepository.findAllByProjectIdAndOrganizationIdOrderByAssessedAtDesc(projectId, organizationId);
        Map<UUID, ProjectRiskSummaryEntity> byRun = new HashMap<>();
        for (ProjectRiskSummaryEntity s : summaries) {
            byRun.put(s.getRunId(), s);
        }
        return runs.stream().map(r -> {
            ProjectRiskSummaryEntity s = byRun.get(r.getId());
            return new RiskDtos.RiskEvaluationRunDto(
                    r.getId().toString(),
                    r.getProjectId().toString(),
                    r.getScanId().toString(),
                    r.getProfileKey(),
                    r.getProfileVersionLabel(),
                    r.getAlgorithmVersion(),
                    r.getTriggerType(),
                    r.getStatus(),
                    r.getTriggeredByEmail(),
                    r.getIntelSnapshotAt() != null ? r.getIntelSnapshotAt().toString() : null,
                    r.getFindingsEvaluated(),
                    r.getInsufficientContextCount(),
                    r.getDurationMs(),
                    r.getErrorMessage(),
                    r.getCreatedAt().toString(),
                    s != null ? s.getProjectRiskIndex() : null,
                    s != null ? s.getHighestFindingScore() : null
            );
        }).toList();
    }

    @Transactional(readOnly = true)
    public List<RiskDtos.LegacyCompatibleRiskItemDto> getLegacyCompatibleProjectRisk(UUID organizationId, UUID projectId) {
        requireProject(projectId, organizationId);
        RiskEvaluationRunEntity run = runRepository.findFirstByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId)
                .orElse(null);
        if (run == null) {
            return List.of();
        }
        List<FindingRiskAssessmentEntity> assessments = assessmentRepository.findAllByRunIdOrderByContextualRiskScoreDesc(run.getId());
        List<Finding> findings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projectId, run.getScanId());
        Map<UUID, Finding> findingMap = new HashMap<>();
        for (Finding f : findings) findingMap.put(f.getId(), f);

        List<RiskDtos.LegacyCompatibleRiskItemDto> out = new ArrayList<>();
        for (FindingRiskAssessmentEntity a : assessments) {
            Finding f = findingMap.get(a.getFindingId());
            if (f == null) continue;
            List<RiskDtos.FactorBreakdownDto> factors = factorAssessmentRepository.findAllByAssessmentIdOrderByFactorKeyAsc(a.getId()).stream()
                    .map(fe -> new RiskDtos.FactorBreakdownDto(
                            fe.getFactorKey(), fe.getFactorLabel(), fe.getEvidenceState().name(),
                            fe.getNormalizedValue(), fe.getWeight(), fe.getWeightedContribution(),
                            fe.getEvidenceSource(), fe.getEvidenceReference(),
                            fe.getEvidenceTimestamp() != null ? fe.getEvidenceTimestamp().toString() : null,
                            fe.getReason()))
                    .toList();
            Map<String, RiskDtos.FactorBreakdownDto> byKey = new HashMap<>();
            for (var fb : factors) byKey.put(fb.factorKey(), fb);

            int baseRisk = pct(byKey.get("VULNERABILITY_SEVERITY"));
            int ctxScore = a.getContextualRiskScore() != null
                    ? a.getContextualRiskScore().setScale(0, RoundingMode.HALF_UP).intValue()
                    : a.getUpperBoundScore().setScale(0, RoundingMode.HALF_UP).intValue();
            int exposure = pct(byKey.get("DEPLOYMENT_EXPOSURE"));
            int privilege = pct(byKey.get("CONTAINER_PRIVILEGE"));
            int sensitivity = pct(byKey.get("ASSET_CRITICALITY"));
            int environment = pct(byKey.get("ASSET_CRITICALITY"));
            int fixAvail = f.isFixAvailable() ? 80 : 25;
            int policyImp = Math.max(pct(byKey.get("KEV_EVIDENCE")), pct(byKey.get("EPSS_PROBABILITY")));

            out.add(new RiskDtos.LegacyCompatibleRiskItemDto(
                    f.getId().toString(),
                    f.getTitle(),
                    baseRisk,
                    ctxScore,
                    exposure,
                    privilege,
                    sensitivity,
                    environment,
                    fixAvail,
                    policyImp,
                    a.getExplanation(),
                    a.getContextualRiskScore(),
                    a.getLowerBoundScore(),
                    a.getUpperBoundScore(),
                    a.getRiskClassification().name(),
                    a.getEvidenceCoveragePercent(),
                    a.isInsufficientContext(),
                    a.getOriginalSeverity(),
                    a.getAlgorithmVersion(),
                    a.getProfileVersionLabel(),
                    factors
            ));
        }
        return out;
    }

    private Project requireProject(UUID projectId, UUID organizationId) {
        return projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
    }

    private static String normalizeTriggerType(String triggerType) {
        if (triggerType == null || triggerType.isBlank()) {
            return "INITIAL_SCAN";
        }
        return switch (triggerType.trim().toUpperCase(Locale.ROOT)) {
            case "INITIAL_SCAN", "MANUAL_REASSESS", "ASSET_CONTEXT_UPDATE", "INTELLIGENCE_UPDATE", "PROFILE_UPDATE" ->
                    triggerType.trim().toUpperCase(Locale.ROOT);
            case "SCAN_COMPLETED" -> "INITIAL_SCAN";
            case "INTEL_SYNC" -> "INTELLIGENCE_UPDATE";
            default -> "MANUAL_REASSESS";
        };
    }

    private static int pct(RiskDtos.FactorBreakdownDto f) {
        if (f == null || f.normalizedValue() == null) return 0;
        return f.normalizedValue().multiply(BigDecimal.valueOf(100)).setScale(0, RoundingMode.HALF_UP).intValue();
    }

    private RiskProfileService.ResolvedVersionRef resolveSpecificProfileRef(UUID organizationId, UUID versionId) {
        RiskDtos.ParsedProfileConfig cfg = profileService.resolveActiveProfile(organizationId, versionId);
        // Look up profileId from list
        for (RiskDtos.RiskProfileDto p : profileService.listProfiles(organizationId)) {
            for (RiskDtos.RiskProfileVersionDto v : p.versions()) {
                if (v.id().equals(versionId.toString())) {
                    return new RiskProfileService.ResolvedVersionRef(UUID.fromString(p.id()), versionId, cfg);
                }
            }
        }
        throw new ResourceNotFoundException("Risk profile version not found.");
    }

    private RiskDtos.ProjectRiskSummaryDto toSummaryDto(
            RiskEvaluationRunEntity run,
            ProjectRiskSummaryEntity s,
            List<Finding> findings,
            List<FindingRiskAssessmentEntity> assessments
    ) {
        Map<UUID, Finding> fMap = new HashMap<>();
        for (Finding f : findings) fMap.put(f.getId(), f);

        List<RiskDtos.PrioritizedFindingRiskDto> top = assessments.stream()
                .filter(a -> fMap.containsKey(a.getFindingId()))
                .map(a -> toPrioritizedDto(fMap.get(a.getFindingId()), a))
                .sorted(Comparator.comparing(RiskAssessmentService::effectiveSortScore, Comparator.reverseOrder())
                        .thenComparing(RiskDtos.PrioritizedFindingRiskDto::findingId))
                .limit(10)
                .toList();

        return new RiskDtos.ProjectRiskSummaryDto(
                run.getId().toString(),
                s.getProjectId().toString(),
                s.getScanId().toString(),
                run.getProfileKey(),
                run.getProfileVersionLabel(),
                run.getAlgorithmVersion(),
                s.getProjectRiskIndex(),
                s.getHighestFindingScore(),
                s.getCriticalCount(),
                s.getHighCount(),
                s.getMediumCount(),
                s.getLowCount(),
                s.getMinimalCount(),
                s.getInsufficientContextCount(),
                s.getAcceptedExcludedCount(),
                s.getFalsePositiveExcludedCount(),
                s.getDuplicateGroupCount(),
                s.getAverageEvidenceCoverage(),
                s.getKevListedCount(),
                s.getAssessedAt().toString(),
                top
        );
    }

    private RiskDtos.PrioritizedFindingRiskDto toPrioritizedDto(Finding f, FindingRiskAssessmentEntity a) {
        return new RiskDtos.PrioritizedFindingRiskDto(
                f.getId().toString(),
                a.getProjectId().toString(),
                a.getScanId().toString(),
                f.getTitle(),
                f.getCve(),
                f.getRuleId(),
                a.getFindingCategory(),
                a.getOriginalSeverity(),
                f.getStatus().name(),
                a.getContextualRiskScore(),
                a.getLowerBoundScore(),
                a.getUpperBoundScore(),
                a.getRiskClassification().name(),
                a.getUncertaintyBandSpan(),
                a.getEvidenceCoveragePercent(),
                a.isInsufficientContext(),
                a.isKevListed(),
                a.getEpssProbability(),
                a.getAssetCriticalityScore(),
                parseList(a.getMissingFactorsJson()),
                a.getExplanation(),
                a.getAssessedAt().toString()
        );
    }

    private static BigDecimal effectiveSortScore(RiskDtos.PrioritizedFindingRiskDto dto) {
        if (dto.contextualRiskScore() != null) return dto.contextualRiskScore();
        return dto.upperBoundScore() != null ? dto.upperBoundScore().multiply(new BigDecimal("0.75")) : BigDecimal.ZERO;
    }

    private RiskDtos.ProjectRiskSummaryDto emptySummary(UUID projectId, UUID scanId) {
        return new RiskDtos.ProjectRiskSummaryDto(
                null,
                projectId.toString(),
                scanId != null ? scanId.toString() : null,
                RiskProfileService.DEFAULT_PROFILE_KEY,
                "1.0.0",
                RiskProfileService.ALGORITHM_VERSION,
                BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP),
                BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP),
                0, 0, 0, 0, 0, 0, 0, 0, 0,
                BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP),
                0,
                null,
                List.of()
        );
    }

    private String toJson(Object obj) {
        try {
            return objectMapper.writeValueAsString(obj);
        } catch (Exception ex) {
            return "[]";
        }
    }

    private List<String> parseList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }
}

package com.deployshield.remediation;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.graph.SecurityGraphSnapshotEntity;
import com.deployshield.graph.SecurityGraphSnapshotRepository;
import com.deployshield.intelligence.VulnerabilityMetadataEntity;
import com.deployshield.intelligence.VulnerabilityMetadataRepository;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.ProjectSourceRepository;
import com.deployshield.project.SourceStorageService;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import com.deployshield.risk.FindingRiskAssessmentRepository;
import com.deployshield.risk.RiskEvaluationRunEntity;
import com.deployshield.risk.RiskEvaluationRunRepository;
import com.deployshield.sbom.ComponentVulnerabilityEntity;
import com.deployshield.sbom.ComponentVulnerabilityRepository;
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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Generates, persists, and queries evidence-based Phase 7 remediation recommendations.
 * Never fabricates fixed versions, modifies original source files, or exposes raw secret literals.
 */
@Service
public class RemediationRecommendationService {

    private static final Logger log = LoggerFactory.getLogger(RemediationRecommendationService.class);
    private static final int MAX_FILE_READ_BYTES = 256 * 1024;

    private final ProjectRepository projectRepository;
    private final ProjectSourceRepository sourceRepository;
    private final ScanRepository scanRepository;
    private final FindingRepository findingRepository;
    private final SbomComponentRepository sbomComponentRepository;
    private final ComponentVulnerabilityRepository compVulnRepository;
    private final VulnerabilityMetadataRepository metadataRepository;
    private final DependencyGraphService dependencyGraphService;
    private final RiskEvaluationRunRepository riskRunRepository;
    private final FindingRiskAssessmentRepository riskAssessmentRepository;
    private final SecurityGraphSnapshotRepository graphSnapshotRepository;
    private final SourceStorageService storageService;
    private final RemediationKnowledgeBaseService kbService;
    private final VulnerabilityRemediationProvider vulnProvider;
    private final ConfigurationRemediationProvider configProvider;
    private final SecretRemediationProvider secretProvider;
    private final RemediationPriorityService priorityService;
    private final RemediationConflictService conflictService;
    private final SimulationContextBuilder contextBuilder;
    private final WhatIfSimulationService simulationService;
    private final RemediationRecommendationRepository recommendationRepository;
    private final RemediationRecommendationEvidenceRepository evidenceRepository;
    private final RemediationActionItemRepository actionItemRepository;
    private final RemediationActionDependencyRepository dependencyRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final Set<UUID> activeGenerations = ConcurrentHashMap.newKeySet();

    public RemediationRecommendationService(
            ProjectRepository projectRepository,
            ProjectSourceRepository sourceRepository,
            ScanRepository scanRepository,
            FindingRepository findingRepository,
            SbomComponentRepository sbomComponentRepository,
            ComponentVulnerabilityRepository compVulnRepository,
            VulnerabilityMetadataRepository metadataRepository,
            DependencyGraphService dependencyGraphService,
            RiskEvaluationRunRepository riskRunRepository,
            FindingRiskAssessmentRepository riskAssessmentRepository,
            SecurityGraphSnapshotRepository graphSnapshotRepository,
            SourceStorageService storageService,
            RemediationKnowledgeBaseService kbService,
            VulnerabilityRemediationProvider vulnProvider,
            ConfigurationRemediationProvider configProvider,
            SecretRemediationProvider secretProvider,
            RemediationPriorityService priorityService,
            RemediationConflictService conflictService,
            SimulationContextBuilder contextBuilder,
            WhatIfSimulationService simulationService,
            RemediationRecommendationRepository recommendationRepository,
            RemediationRecommendationEvidenceRepository evidenceRepository,
            RemediationActionItemRepository actionItemRepository,
            RemediationActionDependencyRepository dependencyRepository,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.projectRepository = projectRepository;
        this.sourceRepository = sourceRepository;
        this.scanRepository = scanRepository;
        this.findingRepository = findingRepository;
        this.sbomComponentRepository = sbomComponentRepository;
        this.compVulnRepository = compVulnRepository;
        this.metadataRepository = metadataRepository;
        this.dependencyGraphService = dependencyGraphService;
        this.riskRunRepository = riskRunRepository;
        this.riskAssessmentRepository = riskAssessmentRepository;
        this.graphSnapshotRepository = graphSnapshotRepository;
        this.storageService = storageService;
        this.kbService = kbService;
        this.vulnProvider = vulnProvider;
        this.configProvider = configProvider;
        this.secretProvider = secretProvider;
        this.priorityService = priorityService;
        this.conflictService = conflictService;
        this.contextBuilder = contextBuilder;
        this.simulationService = simulationService;
        this.recommendationRepository = recommendationRepository;
        this.evidenceRepository = evidenceRepository;
        this.actionItemRepository = actionItemRepository;
        this.dependencyRepository = dependencyRepository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public List<RemediationDtos.RecommendationSummaryDto> generateLatestForProject(
            DeployShieldPrincipal principal,
            UUID projectId,
            String clientIp
    ) {
        Project project = requireProject(projectId, principal.getOrganizationId());
        Scan latest = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(projectId, principal.getOrganizationId())
                .stream()
                .filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED)
                .findFirst()
                .orElseThrow(() -> new BadRequestException("NO_COMPLETED_SCAN", "At least one completed scan is required before generating remediations."));

        List<RemediationDtos.RecommendationSummaryDto> out = generateForScan(
                principal.getOrganizationId(), projectId, latest.getId(),
                latest.getSource() != null ? latest.getSource().getId() : null
        );
        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), projectId,
                "REMEDIATIONS_GENERATED", "/api/v1/projects/" + projectId + "/remediations/generate",
                project.getName(), AuditResult.SUCCESS, clientIp,
                Map.of("scanId", latest.getId().toString(), "count", out.size())
        );
        return out;
    }

    @Transactional
    public List<RemediationDtos.RecommendationSummaryDto> generateForScan(
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            UUID sourceId
    ) {
        if (!activeGenerations.add(scanId)) {
            return listForProjectScan(organizationId, projectId, scanId);
        }
        try {
            List<RemediationRecommendationEntity> existing = recommendationRepository
                    .findAllByProjectIdAndOrganizationIdAndScanIdOrderByPriorityRankAsc(projectId, organizationId, scanId);
            if (!existing.isEmpty()) {
                return existing.stream().map(this::toSummaryDto).toList();
            }

            Map<String, UUID> ruleVersions = kbService.ensureBaselineRulesSeeded();
            Project project = requireProject(projectId, organizationId);
            ProjectSource source = sourceId != null ? sourceRepository.findByIdAndProjectId(sourceId, projectId).orElse(null) : null;
            List<Finding> findings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projectId, scanId);
            if (findings.isEmpty()) {
                return List.of();
            }

            List<SbomComponent> sbomComponents = sbomComponentRepository.findAllByScanIdOrderByNameAsc(scanId);
            Map<UUID, SbomComponent> compById = new HashMap<>();
            Map<String, SbomComponent> compByName = new HashMap<>();
            for (SbomComponent c : sbomComponents) {
                compById.put(c.getId(), c);
                compByName.putIfAbsent(c.getName().toLowerCase(Locale.ROOT), c);
            }

            Map<UUID, UUID> compIdByFinding = new HashMap<>();
            for (ComponentVulnerabilityEntity cv : compVulnRepository.findAllByScanId(scanId)) {
                compIdByFinding.putIfAbsent(cv.getFindingId(), cv.getSbomComponentId());
            }

            RiskEvaluationRunEntity riskRun = riskRunRepository.findFirstByScanIdAndOrganizationIdOrderByCreatedAtDesc(scanId, organizationId).orElse(null);
            Map<UUID, FindingRiskAssessmentEntity> riskByFinding = new HashMap<>();
            if (riskRun != null) {
                for (FindingRiskAssessmentEntity a : riskAssessmentRepository.findAllByRunIdOrderByContextualRiskScoreDesc(riskRun.getId())) {
                    riskByFinding.put(a.getFindingId(), a);
                }
            }
            SecurityGraphSnapshotEntity snap = graphSnapshotRepository.findFirstByScanIdAndOrganizationIdOrderByGeneratedAtDesc(scanId, organizationId).orElse(null);
            DependencyGraphDto depGraph = dependencyGraphService.buildGraph(organizationId, projectId, project.getName(), false, null, 250);

            Set<String> cves = new LinkedHashSet<>();
            for (Finding f : findings) {
                if (f.getCve() != null && !f.getCve().isBlank()) cves.add(f.getCve().trim().toUpperCase(Locale.ROOT));
            }
            Map<String, String> advisoryFixByCve = new HashMap<>();
            if (!cves.isEmpty()) {
                for (VulnerabilityMetadataEntity m : metadataRepository.findAllByCveIdIn(cves)) {
                    advisoryFixByCve.putIfAbsent(m.getCveId().toUpperCase(Locale.ROOT), m.getProvider());
                }
            }

            Map<String, String> fileContentCache = new HashMap<>();
            Path sourceDir = sourceId != null ? storageService.resolveSourceDir(organizationId, projectId, sourceId) : null;
            String sourceRev = source != null
                    ? ((source.getOriginalFilename() != null ? source.getOriginalFilename() : source.getLabel())
                       + (source.getSha256Digest() != null ? " @" + source.getSha256Digest().substring(0, 8) : ""))
                    : scanId.toString();

            // Count component-level finding multiplicity for unique finding impact calculation
            Map<String, Set<UUID>> uniqueFindingsByComponent = new HashMap<>();
            for (Finding f : findings) {
                if (f.getPackageName() != null) {
                    uniqueFindingsByComponent.computeIfAbsent(f.getPackageName().toLowerCase(Locale.ROOT), k -> new LinkedHashSet<>()).add(f.getId());
                }
            }

            Instant now = Instant.now();
            List<CandidateRecommendation> candidates = new ArrayList<>();
            for (Finding f : findings) {
                FindingRiskAssessmentEntity risk = riskByFinding.get(f.getId());
                switch (f.getType()) {
                    case VULNERABILITY -> {
                        SbomComponent comp = compById.get(compIdByFinding.get(f.getId()));
                        if (comp == null && f.getPackageName() != null) {
                            comp = compByName.get(f.getPackageName().toLowerCase(Locale.ROOT));
                        }
                        String advSrc = f.getCve() != null ? advisoryFixByCve.get(f.getCve().toUpperCase(Locale.ROOT)) : null;
                        candidates.add(vulnProvider.buildCandidate(f, risk, comp, depGraph, advSrc));
                    }
                    case SECRET -> candidates.add(secretProvider.buildCandidate(f, risk));
                    case MISCONFIGURATION, POLICY, LICENSE -> {
                        String content = loadSourceSnippet(sourceDir, f.getFilePath(), fileContentCache);
                        candidates.add(configProvider.buildCandidate(f, risk, content));
                    }
                }
            }

            var simCtx = contextBuilder.build(organizationId, projectId, scanId);
            List<RemediationRecommendationEntity> entities = new ArrayList<>();
            List<RemediationRecommendationEvidenceEntity> evEntities = new ArrayList<>();
            List<RemediationActionItemEntity> aiEntities = new ArrayList<>();

            for (CandidateRecommendation c : candidates) {
                UUID recId = UUID.randomUUID();
                int affectedCount = c.componentName() != null && "VULNERABILITY".equalsIgnoreCase(c.finding().getType().name())
                        ? uniqueFindingsByComponent.getOrDefault(c.componentName().toLowerCase(Locale.ROOT), Set.of(c.finding().getId())).size()
                        : 1;

                RemediationRecommendationEntity tempEntity = new RemediationRecommendationEntity(
                        recId, organizationId, projectId, scanId, sourceRev,
                        riskRun != null ? riskRun.getId() : null, snap != null ? snap.getId() : null,
                        c.finding().getId(), ruleVersions.get(c.ruleCode()), c.ruleCode(),
                        c.finding().getType().name(), c.actionType(), c.applicabilityStatus(),
                        c.title(), c.description(), c.correctiveAction(),
                        c.cveId(), c.componentName(), c.ecosystem(), c.installedVersion(),
                        c.fixedVersion(), c.fixSource(), c.fixAvailable(),
                        c.dependencyDepth(), c.dependencyType(), c.dependencyPath(), c.kevListed(),
                        c.baselineDcrsScore(), c.evidenceCoveragePercent(),
                        c.simulationSupported(), c.manualReviewRequired(), c.effort(),
                        BigDecimal.ZERO, 0, "Pending ranking",
                        RemediationPriorityService.PRIORITY_ALGORITHM_VERSION,
                        c.affectedFile(), c.affectedLine(),
                        c.diffPreview().available(), c.diffPreview().originalSnippet(),
                        c.diffPreview().proposedSnippet(), c.diffPreview().unifiedDiff(),
                        toJson(c.prerequisites()), c.compatibilityNotes(), c.operationalImpact(),
                        c.sideEffects(), c.verificationInstructions(), c.limitations(),
                        toJson(c.references()), RemediationPlanStatus.PROPOSED, now
                );

                // Authoritative single-action DCRS simulation preview (read-only, capped cleanly for large scans <= 40)
                BigDecimal projDelta = null;
                if (c.simulationSupported() && candidates.size() <= 40) {
                    try {
                        projDelta = simulationService.previewInMemory(simCtx, List.of(tempEntity)).deltaRisk();
                    } catch (Exception ex) {
                        log.debug("In-memory priority simulation skipped for {}: {}", recId, ex.getMessage());
                    }
                }
                var pr = priorityService.evaluateCandidate(c, projDelta, affectedCount);
                tempEntity.setPriorityScore(pr.score());
                tempEntity.setPriorityRationale(pr.rationale());
                entities.add(tempEntity);

                evEntities.add(new RemediationRecommendationEvidenceEntity(
                        recId, organizationId, c.evidenceKind(), c.affectedFile(), c.affectedLine(),
                        c.evidenceCertainty(), c.evidenceSummary(), now
                ));
                aiEntities.add(new RemediationActionItemEntity(
                        recId, organizationId, projectId, c.actionType(),
                        c.componentName() != null ? c.componentName() : (c.affectedFile() != null ? c.affectedFile() : c.finding().getId().toString()),
                        c.componentName() != null ? "COMPONENT" : "CONFIGURATION",
                        toJson(c.prerequisites()),
                        c.simulationSupported() ? "Hypothetical transformation supported under DCRS v1.0" : "Manual review required",
                        c.effort(), c.operationalImpact(), c.verificationInstructions(), now
                ));
            }

            priorityService.rankInPlace(entities);
            List<RemediationActionDependencyEntity> deps = conflictService.buildDependencies(organizationId, projectId, scanId, entities, now);

            recommendationRepository.saveAll(entities);
            if (!evEntities.isEmpty()) evidenceRepository.saveAll(evEntities);
            if (!aiEntities.isEmpty()) actionItemRepository.saveAll(aiEntities);
            if (!deps.isEmpty()) dependencyRepository.saveAll(deps);

            return entities.stream().map(this::toSummaryDto).toList();
        } finally {
            activeGenerations.remove(scanId);
        }
    }

    @Transactional(readOnly = true)
    public List<RemediationDtos.RecommendationSummaryDto> listProjectRecommendations(UUID organizationId, UUID projectId) {
        requireProject(projectId, organizationId);
        Scan latest = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(projectId, organizationId)
                .stream()
                .filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED)
                .findFirst()
                .orElse(null);
        if (latest != null) {
            return listForProjectScan(organizationId, projectId, latest.getId());
        }
        return recommendationRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDescPriorityRankAsc(projectId, organizationId)
                .stream().map(this::toSummaryDto).toList();
    }

    @Transactional(readOnly = true)
    public List<RemediationDtos.RecommendationSummaryDto> listForProjectScan(UUID organizationId, UUID projectId, UUID scanId) {
        return recommendationRepository.findAllByProjectIdAndOrganizationIdAndScanIdOrderByPriorityRankAsc(projectId, organizationId, scanId)
                .stream().map(this::toSummaryDto).toList();
    }

    @Transactional(readOnly = true)
    public List<RemediationDtos.RecommendationSummaryDto> listForFinding(UUID organizationId, UUID findingId) {
        return recommendationRepository.findAllByFindingIdAndOrganizationIdOrderByCreatedAtDesc(findingId, organizationId)
                .stream().map(this::toSummaryDto).toList();
    }

    @Transactional(readOnly = true)
    public RemediationDtos.RecommendationDetailDto getRecommendationDetail(UUID organizationId, UUID recommendationId) {
        RemediationRecommendationEntity r = recommendationRepository.findByIdAndOrganizationId(recommendationId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Remediation recommendation not found."));
        List<RemediationRecommendationEvidenceEntity> ev = evidenceRepository.findAllByRecommendationIdOrderByCreatedAtAsc(r.getId());
        List<RemediationActionDependencyEntity> allDeps = dependencyRepository
                .findAllByProjectIdAndOrganizationIdAndScanId(r.getProjectId(), organizationId, r.getScanId());
        Map<UUID, RemediationRecommendationEntity> recMap = new HashMap<>();
        recommendationRepository.findAllByProjectIdAndOrganizationIdAndScanIdOrderByPriorityRankAsc(r.getProjectId(), organizationId, r.getScanId())
                .forEach(x -> recMap.put(x.getId(), x));

        List<RemediationDtos.ActionDependencyDto> relDeps = new ArrayList<>();
        for (var d : allDeps) {
            if (d.getSourceRecommendationId().equals(r.getId())) {
                var tgt = recMap.get(d.getTargetRecommendationId());
                relDeps.add(new RemediationDtos.ActionDependencyDto(
                        r.getId().toString(), d.getTargetRecommendationId().toString(),
                        tgt != null ? tgt.getTitle() : "Related recommendation",
                        d.getRelationType().name(), d.getReason()
                ));
            } else if (d.getTargetRecommendationId().equals(r.getId())) {
                var src = recMap.get(d.getSourceRecommendationId());
                relDeps.add(new RemediationDtos.ActionDependencyDto(
                        r.getId().toString(), d.getSourceRecommendationId().toString(),
                        src != null ? src.getTitle() : "Related recommendation",
                        d.getRelationType().name(), d.getReason()
                ));
            }
        }

        return new RemediationDtos.RecommendationDetailDto(
                toSummaryDto(r), r.getOriginalConfigSnippet(), r.getProposedConfigSnippet(), r.getDiffPreview(),
                parseList(r.getPrerequisitesJson()), r.getCompatibilityNotes(), r.getOperationalImpact(),
                r.getSideEffects(), parseList(r.getReferencesJson()),
                ev.stream().map(e -> new RemediationDtos.RecommendationEvidenceDto(
                        e.getId().toString(), e.getEvidenceKind(), e.getSourceFile(),
                        e.getLineStart(), e.getCertainty(), e.getSummary(), e.getCreatedAt().toString()
                )).toList(),
                relDeps
        );
    }

    @Transactional(readOnly = true)
    public List<RemediationDtos.LegacyCompatibleRemediationDto> listLegacyCompatible(UUID organizationId, UUID projectId) {
        return listProjectRecommendations(organizationId, projectId).stream()
                .map(r -> new RemediationDtos.LegacyCompatibleRemediationDto(
                        r.id(),
                        r.findingId(),
                        r.title(),
                        r.kevListed() ? "CRITICAL" : "HIGH",
                        r.correctiveAction(),
                        r.baselineDcrsScore() != null ? Math.min(35, r.baselineDcrsScore().intValue() / 3) : 0,
                        switch (r.effort()) {
                            case "LOW" -> "Low";
                            case "HIGH" -> "High";
                            default -> "Medium";
                        },
                        r.ruleCode(),
                        r.verificationInstructions(),
                        switch (r.status()) {
                            case "VERIFIED" -> "completed";
                            case "PLANNED", "IN_PROGRESS", "READY_FOR_VERIFICATION" -> "planned";
                            default -> "prioritized";
                        }
                ))
                .toList();
    }

    private String loadSourceSnippet(Path sourceDir, String relPath, Map<String, String> cache) {
        if (sourceDir == null || relPath == null || relPath.isBlank()) return null;
        String key = relPath.replace('\\', '/');
        if (cache.containsKey(key)) return cache.get(key);
        try {
            Path target = storageService.resolveSafeTarget(sourceDir, key);
            if (!Files.isRegularFile(target) || Files.isSymbolicLink(target) || Files.size(target) > MAX_FILE_READ_BYTES) {
                cache.put(key, null);
                return null;
            }
            String content = Files.readString(target, StandardCharsets.UTF_8);
            cache.put(key, content);
            return content;
        } catch (Exception ex) {
            cache.put(key, null);
            return null;
        }
    }

    public RemediationDtos.RecommendationSummaryDto toSummaryDto(RemediationRecommendationEntity r) {
        return new RemediationDtos.RecommendationSummaryDto(
                r.getId().toString(), r.getProjectId().toString(), r.getScanId().toString(), r.getSourceRevision(),
                r.getRiskRunId() != null ? r.getRiskRunId().toString() : null,
                r.getGraphSnapshotId() != null ? r.getGraphSnapshotId().toString() : null,
                r.getFindingId().toString(), r.getRuleCode(), r.getFindingCategory(), r.getActionType().name(),
                r.getApplicabilityStatus().name(), r.getTitle(), r.getDescription(), r.getCorrectiveAction(),
                r.getCveId(), r.getComponentName(), r.getEcosystem(), r.getInstalledVersion(),
                r.getFixedVersion(), r.getFixSource(), r.isFixAvailable(),
                r.getDependencyDepth(), r.getDependencyType(), r.getDependencyPath(), r.isKevListed(),
                r.getBaselineDcrsScore(), r.getEvidenceCoveragePercent(),
                r.isSimulationSupported(), r.isManualReviewRequired(), r.getEffort().name(),
                r.getPriorityScore(), r.getPriorityRank(), r.getPriorityRationale(), r.getAlgorithmVersion(),
                r.getAffectedFile(), r.getAffectedLine(), r.isDiffAvailable(),
                r.getStatus().name(), r.getLimitations(), r.getVerificationInstructions(), r.getCreatedAt().toString()
        );
    }

    private Project requireProject(UUID projectId, UUID organizationId) {
        return projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
    }

    private String toJson(Object obj) {
        try { return objectMapper.writeValueAsString(obj); } catch (Exception ex) { return "[]"; }
    }

    private List<String> parseList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try { return objectMapper.readValue(json, new TypeReference<>() {}); } catch (Exception ex) { return List.of(); }
    }
}

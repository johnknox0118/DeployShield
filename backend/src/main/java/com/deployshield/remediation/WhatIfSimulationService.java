package com.deployshield.remediation;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.risk.RiskProfileService;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Orchestrates read-only Phase 7 what-if simulations over immutable baseline scans/risk/graphs,
 * persisting simulation outputs completely separate from real scan findings and risk snapshots.
 */
@Service
public class WhatIfSimulationService {

    private static final int MAX_ACTIONS_PER_SIMULATION = 50;

    private final ProjectRepository projectRepository;
    private final RemediationRecommendationRepository recommendationRepository;
    private final RemediationActionDependencyRepository dependencyRepository;
    private final RemediationSimulationRepository simulationRepository;
    private final RemediationSimulationActionRepository simulationActionRepository;
    private final RemediationSimulationResultRepository simulationResultRepository;
    private final SimulationContextBuilder contextBuilder;
    private final RemediationConflictService conflictService;
    private final SimulatedRiskAssessmentService simulatedRiskService;
    private final SimulatedGraphImpactService simulatedGraphService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public WhatIfSimulationService(
            ProjectRepository projectRepository,
            RemediationRecommendationRepository recommendationRepository,
            RemediationActionDependencyRepository dependencyRepository,
            RemediationSimulationRepository simulationRepository,
            RemediationSimulationActionRepository simulationActionRepository,
            RemediationSimulationResultRepository simulationResultRepository,
            SimulationContextBuilder contextBuilder,
            RemediationConflictService conflictService,
            SimulatedRiskAssessmentService simulatedRiskService,
            SimulatedGraphImpactService simulatedGraphService,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.projectRepository = projectRepository;
        this.recommendationRepository = recommendationRepository;
        this.dependencyRepository = dependencyRepository;
        this.simulationRepository = simulationRepository;
        this.simulationActionRepository = simulationActionRepository;
        this.simulationResultRepository = simulationResultRepository;
        this.contextBuilder = contextBuilder;
        this.conflictService = conflictService;
        this.simulatedRiskService = simulatedRiskService;
        this.simulatedGraphService = simulatedGraphService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public RemediationDtos.SimulationResultDto runAndPersistSimulation(
            DeployShieldPrincipal principal,
            UUID projectId,
            RemediationDtos.SimulationRequest req,
            String clientIp
    ) {
        Project project = requireProject(projectId, principal.getOrganizationId());
        if (req.recommendationIds() == null || req.recommendationIds().isEmpty()) {
            throw new BadRequestException("NO_ACTIONS_SELECTED", "Select at least one recommendation ID to simulate.");
        }
        if (req.recommendationIds().size() > MAX_ACTIONS_PER_SIMULATION) {
            throw new BadRequestException("TOO_MANY_SIMULATION_ACTIONS", "Simulations are bounded to " + MAX_ACTIONS_PER_SIMULATION + " actions.");
        }

        var ctx = contextBuilder.build(principal.getOrganizationId(), projectId, req.baselineScanId());
        List<RemediationRecommendationEntity> selected = new ArrayList<>();
        for (UUID recId : req.recommendationIds()) {
            RemediationRecommendationEntity rec = recommendationRepository.findByIdAndOrganizationId(recId, principal.getOrganizationId())
                    .filter(r -> r.getProjectId().equals(projectId))
                    .orElseThrow(() -> new ResourceNotFoundException("Recommendation not found in project: " + recId));
            selected.add(rec);
        }

        List<RemediationActionDependencyEntity> knownDeps = dependencyRepository
                .findAllByProjectIdAndOrganizationIdAndScanId(projectId, principal.getOrganizationId(), ctx.baselineScan().getId());

        var conflictOutcome = conflictService.resolveForSimulation(selected, knownDeps);
        Instant now = Instant.now();

        var riskOut = simulatedRiskService.simulate(ctx, conflictOutcome.executableOrder(), now);
        var graphOut = simulatedGraphService.simulateGraphImpact(ctx, conflictOutcome.executableOrder(), riskOut.projectedScoreByFinding());

        String simName = (req.name() != null && !req.name().isBlank())
                ? req.name().trim()
                : "What-If (" + conflictOutcome.executableOrder().size() + " action" + (conflictOutcome.executableOrder().size() == 1 ? "" : "s") + ")";

        String explanation = buildExplanation(riskOut, graphOut, conflictOutcome);

        RemediationSimulationEntity sim = new RemediationSimulationEntity(
                UUID.randomUUID(),
                principal.getOrganizationId(),
                projectId,
                ctx.baselineScan().getId(),
                ctx.riskRun() != null ? ctx.riskRun().getId() : null,
                ctx.graphSnapshot() != null ? ctx.graphSnapshot().getId() : null,
                simName,
                SimulatedRiskAssessmentService.SIMULATION_ALGORITHM_VERSION,
                RiskProfileService.ALGORITHM_VERSION,
                ctx.staleBaseline(),
                "COMPLETED",
                riskOut.baselineRiskIndex(),
                riskOut.projectedRiskIndex(),
                riskOut.deltaRisk(),
                riskOut.relativeReductionPercent(),
                riskOut.baselineLowerBound(),
                riskOut.baselineUpperBound(),
                riskOut.projectedLowerBound(),
                riskOut.projectedUpperBound(),
                riskOut.lowerReduction(),
                riskOut.upperReduction(),
                riskOut.baselineEvidenceCoverage(),
                riskOut.projectedEvidenceCoverage(),
                graphOut.baselinePathCount(),
                graphOut.projectedPathCount(),
                graphOut.baselineMaxPriority(),
                graphOut.projectedMaxPriority(),
                graphOut.scopeCompatible(),
                toJson(graphOut.changedRelationships()),
                toJson(conflictOutcome.conflictDescriptions()),
                toJson(riskOut.assumptions()),
                toJson(riskOut.limitations()),
                explanation,
                principal.getUserId(),
                principal.getEmail(),
                now
        );
        sim = simulationRepository.save(sim);

        List<RemediationSimulationActionEntity> actionRows = new ArrayList<>();
        int order = 1;
        for (var rec : conflictOutcome.executableOrder()) {
            actionRows.add(new RemediationSimulationActionEntity(
                    sim.getId(), principal.getOrganizationId(), rec.getId(), order++,
                    rec.getActionType(), rec.isSimulationSupported(),
                    rec.isSimulationSupported()
                            ? "Applied hypothetical transformation for " + rec.getActionType() + " on " + rec.getTitle()
                            : "Manual/unsupported finding preserved unchanged in hypothetical scoring"
            ));
        }
        simulationActionRepository.saveAll(actionRows);

        List<RemediationSimulationResultEntity> findingRows = new ArrayList<>();
        for (var fd : riskOut.findingDeltas()) {
            findingRows.add(new RemediationSimulationResultEntity(
                    sim.getId(), principal.getOrganizationId(), fd.findingId(),
                    fd.baselineScore(), fd.projectedScore(),
                    fd.baselineLower(), fd.baselineUpper(), fd.projectedLower(), fd.projectedUpper(),
                    fd.baselineClassification(), fd.projectedClassification(),
                    toJson(fd.changedFactors()), toJson(fd.unchangedFactors()), toJson(fd.unknownFactors()),
                    fd.explanation()
            ));
        }
        simulationResultRepository.saveAll(findingRows);

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), projectId,
                "REMEDIATION_SIMULATED", "/api/v1/projects/" + projectId + "/remediation-simulations",
                project.getName(), AuditResult.SUCCESS, clientIp,
                Map.of("simulationId", sim.getId().toString(), "actions", actionRows.size(),
                       "deltaRisk", riskOut.deltaRisk() != null ? riskOut.deltaRisk().toString() : "unavailable")
        );

        return toDto(sim, actionRows, findingRows);
    }

    @Transactional(readOnly = true)
    public List<RemediationDtos.SimulationResultDto> listProjectSimulations(UUID organizationId, UUID projectId) {
        requireProject(projectId, organizationId);
        return simulationRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId).stream()
                .map(s -> toDto(
                        s,
                        simulationActionRepository.findAllBySimulationIdOrderByExecutionOrderAsc(s.getId()),
                        simulationResultRepository.findAllBySimulationId(s.getId())
                ))
                .toList();
    }

    @Transactional(readOnly = true)
    public RemediationDtos.SimulationResultDto getSimulation(UUID organizationId, UUID simulationId) {
        RemediationSimulationEntity sim = simulationRepository.findByIdAndOrganizationId(simulationId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Simulation not found."));
        return toDto(
                sim,
                simulationActionRepository.findAllBySimulationIdOrderByExecutionOrderAsc(sim.getId()),
                simulationResultRepository.findAllBySimulationId(sim.getId())
        );
    }

    public RemediationDtos.SimulationResultDto previewInMemory(
            SimulationContextBuilder.ImmutableBaselineContext ctx,
            List<RemediationRecommendationEntity> actions
    ) {
        Instant now = Instant.now();
        var riskOut = simulatedRiskService.simulate(ctx, actions, now);
        var graphOut = simulatedGraphService.simulateGraphImpact(ctx, actions, riskOut.projectedScoreByFinding());
        return new RemediationDtos.SimulationResultDto(
                null, ctx.projectId().toString(), ctx.baselineScan().getId().toString(),
                ctx.riskRun() != null ? ctx.riskRun().getId().toString() : null,
                ctx.graphSnapshot() != null ? ctx.graphSnapshot().getId().toString() : null,
                "In-Memory Optimization Scenario", SimulatedRiskAssessmentService.SIMULATION_ALGORITHM_VERSION,
                RiskProfileService.ALGORITHM_VERSION, ctx.staleBaseline(), "PREVIEW",
                riskOut.baselineRiskIndex(), riskOut.projectedRiskIndex(), riskOut.deltaRisk(), riskOut.relativeReductionPercent(),
                riskOut.baselineLowerBound(), riskOut.baselineUpperBound(), riskOut.projectedLowerBound(), riskOut.projectedUpperBound(),
                riskOut.lowerReduction(), riskOut.upperReduction(), riskOut.baselineEvidenceCoverage(), riskOut.projectedEvidenceCoverage(),
                graphOut.baselinePathCount(), graphOut.projectedPathCount(), graphOut.baselineMaxPriority(), graphOut.projectedMaxPriority(),
                graphOut.scopeCompatible(), graphOut.changedRelationships(), List.of(), riskOut.assumptions(), riskOut.limitations(),
                buildExplanation(riskOut, graphOut, new RemediationConflictService.ConflictCheckOutcome(actions, List.of())),
                null, now.toString(), List.of(), List.of()
        );
    }

    private RemediationDtos.SimulationResultDto toDto(
            RemediationSimulationEntity s,
            List<RemediationSimulationActionEntity> acts,
            List<RemediationSimulationResultEntity> res
    ) {
        return new RemediationDtos.SimulationResultDto(
                s.getId().toString(), s.getProjectId().toString(), s.getBaselineScanId().toString(),
                s.getBaselineRiskRunId() != null ? s.getBaselineRiskRunId().toString() : null,
                s.getBaselineGraphSnapshotId() != null ? s.getBaselineGraphSnapshotId().toString() : null,
                s.getName(), s.getSimulationAlgorithmVersion(), s.getDcrsAlgorithmVersion(),
                s.isStaleBaseline(), s.getStatus(), s.getBaselineRiskIndex(), s.getProjectedRiskIndex(),
                s.getDeltaRisk(), s.getRelativeReductionPercent(),
                s.getBaselineLowerBound(), s.getBaselineUpperBound(), s.getProjectedLowerBound(), s.getProjectedUpperBound(),
                s.getLowerReduction(), s.getUpperReduction(), s.getBaselineEvidenceCoverage(), s.getProjectedEvidenceCoverage(),
                s.getBaselinePathCount(), s.getProjectedPathCount(), s.getBaselineMaxPathPriority(), s.getProjectedMaxPathPriority(),
                s.isGraphScopeCompatible(), parseRelChanges(s.getChangedRelationshipsJson()),
                parseStringList(s.getConflictsDetectedJson()), parseStringList(s.getAssumptionsJson()),
                parseStringList(s.getLimitationsJson()), s.getExplanation(), s.getCreatedByEmail(), s.getCreatedAt().toString(),
                acts.stream().map(a -> new RemediationDtos.SimulationActionItemDto(
                        a.getRecommendationId().toString(), a.getExecutionOrder(), a.getActionType().name(),
                        a.isApplied(), a.getTransformationSummary())).toList(),
                res.stream().map(r -> new RemediationDtos.SimulationFindingDeltaDto(
                        r.getFindingId().toString(), r.getBaselineScore(), r.getProjectedScore(),
                        r.getBaselineLower(), r.getBaselineUpper(), r.getProjectedLower(), r.getProjectedUpper(),
                        r.getBaselineClassification(), r.getProjectedClassification(),
                        parseStringList(r.getChangedFactorsJson()), parseStringList(r.getUnchangedFactorsJson()),
                        parseStringList(r.getUnknownFactorsJson()), r.getExplanation())).toList()
        );
    }

    private static String buildExplanation(
            SimulatedRiskAssessmentService.SimulatedRiskOutcome riskOut,
            SimulatedGraphImpactService.SimulatedGraphOutcome graphOut,
            RemediationConflictService.ConflictCheckOutcome conflicts
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append("Hypothetical simulation (non-binding estimate): baseline Project Risk Index ")
          .append(riskOut.baselineRiskIndex()).append(" -> projected ")
          .append(riskOut.projectedRiskIndex());
        if (riskOut.deltaRisk() != null) {
            sb.append(" (DeltaRisk ").append(riskOut.deltaRisk());
            if (riskOut.relativeReductionPercent() != null) {
                sb.append(", ").append(riskOut.relativeReductionPercent()).append("% relative");
            }
            sb.append(")");
        }
        sb.append(". Potential security paths changed from ").append(graphOut.baselinePathCount())
          .append(" to ").append(graphOut.projectedPathCount()).append(".");
        if (!conflicts.conflictDescriptions().isEmpty()) {
            sb.append(" ").append(conflicts.conflictDescriptions().size()).append(" conflicting/duplicate selection(s) were filtered.");
        }
        return sb.toString();
    }

    private Project requireProject(UUID projectId, UUID organizationId) {
        return projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
    }

    private String toJson(Object obj) {
        try { return objectMapper.writeValueAsString(obj); } catch (Exception ex) { return "[]"; }
    }

    private List<String> parseStringList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try { return objectMapper.readValue(json, new TypeReference<>() {}); } catch (Exception ex) { return List.of(); }
    }

    private List<RemediationDtos.GraphRelationshipChangeDto> parseRelChanges(String json) {
        if (json == null || json.isBlank()) return List.of();
        try { return objectMapper.readValue(json, new TypeReference<>() {}); } catch (Exception ex) { return List.of(); }
    }
}

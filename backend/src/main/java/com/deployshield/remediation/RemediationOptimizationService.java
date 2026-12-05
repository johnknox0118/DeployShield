package com.deployshield.remediation;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.project.ProjectRepository;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Bounded conflict- and prerequisite-aware greedy marginal improvement optimizer.
 * Explicitly avoids claiming global optimality and halts safely on action, simulation, or time budgets.
 */
@Service
public class RemediationOptimizationService {

    public static final int MAX_CANDIDATE_ACTIONS = 60;
    public static final int MAX_SIMULATIONS = 120;
    public static final long MAX_TIME_MS = 2000L;

    private final ProjectRepository projectRepository;
    private final RemediationRecommendationRepository recommendationRepository;
    private final RemediationActionDependencyRepository dependencyRepository;
    private final SimulationContextBuilder contextBuilder;
    private final WhatIfSimulationService simulationService;

    public RemediationOptimizationService(
            ProjectRepository projectRepository,
            RemediationRecommendationRepository recommendationRepository,
            RemediationActionDependencyRepository dependencyRepository,
            SimulationContextBuilder contextBuilder,
            WhatIfSimulationService simulationService
    ) {
        this.projectRepository = projectRepository;
        this.recommendationRepository = recommendationRepository;
        this.dependencyRepository = dependencyRepository;
        this.contextBuilder = contextBuilder;
        this.simulationService = simulationService;
    }

    @Transactional(readOnly = true)
    public RemediationDtos.OptimizationResponseDto optimize(
            DeployShieldPrincipal principal,
            UUID projectId,
            RemediationDtos.OptimizationRequest req
    ) {
        projectRepository.findByIdAndOrganizationId(projectId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));

        var ctx = contextBuilder.build(principal.getOrganizationId(), projectId, null);
        List<RemediationRecommendationEntity> allRecs = recommendationRepository
                .findAllByProjectIdAndOrganizationIdAndScanIdOrderByPriorityRankAsc(
                        projectId, principal.getOrganizationId(), ctx.baselineScan().getId());

        List<RemediationActionDependencyEntity> deps = dependencyRepository
                .findAllByProjectIdAndOrganizationIdAndScanId(projectId, principal.getOrganizationId(), ctx.baselineScan().getId());

        int actionBudget = req != null && req.maxActions() != null ? Math.max(1, Math.min(req.maxActions(), 20)) : 5;
        int effortBudget = req != null && req.maxEffortPoints() != null ? Math.max(1, Math.min(req.maxEffortPoints(), 50)) : 20;
        boolean quickWins = req != null && Boolean.TRUE.equals(req.quickWinsOnly());

        List<String> skippedNotes = new ArrayList<>();
        List<RemediationRecommendationEntity> candidates = new ArrayList<>();
        for (var r : allRecs) {
            if (candidates.size() >= MAX_CANDIDATE_ACTIONS) break;
            if (!r.isSimulationSupported()) {
                skippedNotes.add("Skipped unsupported/manual item: " + r.getTitle());
                continue;
            }
            if (quickWins && r.getEffort() == RemediationEffort.HIGH) {
                continue;
            }
            candidates.add(r);
        }

        long startNs = System.nanoTime();
        long deadlineNs = startNs + (MAX_TIME_MS * 1_000_000L);
        int simulationsRun = 0;
        boolean truncated = allRecs.size() > MAX_CANDIDATE_ACTIONS;

        List<RemediationRecommendationEntity> chosen = new ArrayList<>();
        Set<UUID> chosenIds = new LinkedHashSet<>();
        List<RemediationDtos.OptimizationStepDto> steps = new ArrayList<>();

        var baseSim = simulationService.previewInMemory(ctx, List.of());
        BigDecimal currentRisk = baseSim.baselineRiskIndex() != null ? baseSim.baselineRiskIndex() : BigDecimal.ZERO;
        BigDecimal initialRisk = currentRisk;
        int usedEffort = 0;

        while (chosen.size() < actionBudget && simulationsRun < MAX_SIMULATIONS && System.nanoTime() < deadlineNs) {
            RemediationRecommendationEntity bestCand = null;
            BigDecimal bestNextRisk = currentRisk;
            BigDecimal bestGain = BigDecimal.ZERO;

            for (RemediationRecommendationEntity cand : candidates) {
                if (chosenIds.contains(cand.getId())) continue;
                int candEffort = effortWeight(cand.getEffort());
                if (usedEffort + candEffort > effortBudget) continue;
                if (hasConflict(cand, chosen, deps)) continue;
                if (simulationsRun >= MAX_SIMULATIONS || System.nanoTime() >= deadlineNs) {
                    truncated = true;
                    break;
                }

                List<RemediationRecommendationEntity> trial = new ArrayList<>(chosen);
                trial.add(cand);
                simulationsRun++;
                var res = simulationService.previewInMemory(ctx, trial);
                if (res.projectedRiskIndex() != null) {
                    BigDecimal gain = currentRisk.subtract(res.projectedRiskIndex());
                    if (bestCand == null || gain.compareTo(bestGain) > 0
                            || (gain.compareTo(bestGain) == 0 && effortWeight(cand.getEffort()) < effortWeight(bestCand.getEffort()))) {
                        bestCand = cand;
                        bestNextRisk = res.projectedRiskIndex();
                        bestGain = gain;
                    }
                }
            }

            if (bestCand == null || bestGain.compareTo(BigDecimal.ZERO) <= 0) {
                break;
            }

            chosen.add(bestCand);
            chosenIds.add(bestCand.getId());
            usedEffort += effortWeight(bestCand.getEffort());
            currentRisk = bestNextRisk;

            steps.add(new RemediationDtos.OptimizationStepDto(
                    steps.size() + 1,
                    bestCand.getId().toString(),
                    bestCand.getTitle(),
                    bestCand.getActionType().name(),
                    bestCand.getEffort().name(),
                    currentRisk,
                    bestGain.setScale(2, RoundingMode.HALF_UP)
            ));
        }

        if (simulationsRun >= MAX_SIMULATIONS || System.nanoTime() >= deadlineNs) {
            truncated = true;
        }

        var combinedSim = simulationService.previewInMemory(ctx, chosen);
        BigDecimal totalDelta = initialRisk.subtract(currentRisk).setScale(2, RoundingMode.HALF_UP);
        BigDecimal relPct = initialRisk.compareTo(BigDecimal.ZERO) > 0
                ? totalDelta.multiply(BigDecimal.valueOf(100)).divide(initialRisk, 2, RoundingMode.HALF_UP)
                : null;

        long elapsedMs = Math.max(1L, (System.nanoTime() - startNs) / 1_000_000L);
        return new RemediationDtos.OptimizationResponseDto(
                projectId.toString(),
                ctx.baselineScan().getId().toString(),
                "bounded-greedy-marginal-v1.0",
                MAX_CANDIDATE_ACTIONS,
                MAX_SIMULATIONS,
                simulationsRun,
                elapsedMs,
                truncated,
                !deps.isEmpty(),
                initialRisk,
                currentRisk,
                totalDelta,
                relPct,
                usedEffort,
                skippedNotes,
                steps,
                combinedSim,
                "Bounded greedy heuristic selects highest marginal projected DCRS improvement at each step within budget; does not guarantee global combinatorial optimality."
        );
    }

    private boolean hasConflict(
            RemediationRecommendationEntity cand,
            List<RemediationRecommendationEntity> chosen,
            List<RemediationActionDependencyEntity> deps
    ) {
        for (var ex : chosen) {
            for (var d : deps) {
                boolean pair = (d.getSourceRecommendationId().equals(cand.getId()) && d.getTargetRecommendationId().equals(ex.getId()))
                        || (d.getTargetRecommendationId().equals(cand.getId()) && d.getSourceRecommendationId().equals(ex.getId()));
                if (pair && (d.getRelationType() == RemediationDependencyType.CONFLICTS_WITH
                        || d.getRelationType() == RemediationDependencyType.DUPLICATES)) {
                    return true;
                }
            }
            if (cand.getComponentName() != null && ex.getComponentName() != null
                    && cand.getComponentName().equalsIgnoreCase(ex.getComponentName())
                    && cand.getActionType() != ex.getActionType()
                    && (cand.getActionType() == RemediationActionType.UPGRADE_COMPONENT || cand.getActionType() == RemediationActionType.REMOVE_UNUSED_DEPENDENCY)) {
                return true;
            }
        }
        return false;
    }

    private static int effortWeight(RemediationEffort e) {
        return switch (e) {
            case LOW -> 1;
            case MEDIUM -> 2;
            case HIGH -> 4;
        };
    }
}

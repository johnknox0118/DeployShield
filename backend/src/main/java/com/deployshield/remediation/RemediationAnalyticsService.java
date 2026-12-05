package com.deployshield.remediation;

import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.project.ProjectRepository;
import com.deployshield.risk.ProjectRiskSummaryEntity;
import com.deployshield.risk.ProjectRiskSummaryRepository;
import com.deployshield.risk.RiskEvaluationRunRepository;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import java.math.BigDecimal;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Computes factual PostgreSQL-backed remediation metrics, strictly keeping projected
 * hypothetical reductions separate from verified rescan reductions.
 */
@Service
public class RemediationAnalyticsService {

    private final ProjectRepository projectRepository;
    private final ScanRepository scanRepository;
    private final RemediationRecommendationRepository recommendationRepository;
    private final RemediationPlanRepository planRepository;
    private final RemediationPlanItemRepository planItemRepository;
    private final RemediationSimulationRepository simulationRepository;
    private final RemediationVerificationRunRepository verificationRepository;
    private final RemediationStatusHistoryRepository historyRepository;
    private final RiskEvaluationRunRepository riskRunRepository;
    private final ProjectRiskSummaryRepository riskSummaryRepository;

    public RemediationAnalyticsService(
            ProjectRepository projectRepository,
            ScanRepository scanRepository,
            RemediationRecommendationRepository recommendationRepository,
            RemediationPlanRepository planRepository,
            RemediationPlanItemRepository planItemRepository,
            RemediationSimulationRepository simulationRepository,
            RemediationVerificationRunRepository verificationRepository,
            RemediationStatusHistoryRepository historyRepository,
            RiskEvaluationRunRepository riskRunRepository,
            ProjectRiskSummaryRepository riskSummaryRepository
    ) {
        this.projectRepository = projectRepository;
        this.scanRepository = scanRepository;
        this.recommendationRepository = recommendationRepository;
        this.planRepository = planRepository;
        this.planItemRepository = planItemRepository;
        this.simulationRepository = simulationRepository;
        this.verificationRepository = verificationRepository;
        this.historyRepository = historyRepository;
        this.riskRunRepository = riskRunRepository;
        this.riskSummaryRepository = riskSummaryRepository;
    }

    @Transactional(readOnly = true)
    public RemediationDtos.RemediationAnalyticsDto computeProjectAnalytics(UUID organizationId, UUID projectId) {
        projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));

        Scan latest = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(projectId, organizationId)
                .stream().filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED).findFirst().orElse(null);

        List<RemediationRecommendationEntity> recs = latest != null
                ? recommendationRepository.findAllByProjectIdAndOrganizationIdAndScanIdOrderByPriorityRankAsc(projectId, organizationId, latest.getId())
                : recommendationRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDescPriorityRankAsc(projectId, organizationId);

        int knownFix = 0, manual = 0, verified = 0, failed = 0, deferred = 0, plannedActions = 0;
        for (var r : recs) {
            if (r.isFixAvailable() || (!r.isManualReviewRequired() && r.isSimulationSupported())) knownFix++;
            if (r.isManualReviewRequired()) manual++;
        }

        List<RemediationPlanEntity> plans = planRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId);
        int openPlans = (int) plans.stream()
                .filter(p -> p.getStatus() != RemediationPlanStatus.ARCHIVED && p.getStatus() != RemediationPlanStatus.VERIFIED)
                .count();
        for (var p : plans) {
            for (var it : planItemRepository.findAllByPlanIdOrderByDisplayOrderAsc(p.getId())) {
                switch (it.getStatus()) {
                    case PLANNED, IN_PROGRESS, READY_FOR_VERIFICATION -> plannedActions++;
                    case VERIFIED -> verified++;
                    case VERIFICATION_FAILED -> failed++;
                    case DEFERRED -> deferred++;
                    default -> {}
                }
            }
        }

        BigDecimal latestProjectedDelta = simulationRepository
                .findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId).stream()
                .map(RemediationSimulationEntity::getDeltaRisk)
                .filter(java.util.Objects::nonNull)
                .findFirst().orElse(null);

        BigDecimal latestVerifiedDelta = verificationRepository
                .findAllByProjectIdAndOrganizationIdOrderByVerifiedAtDesc(projectId, organizationId).stream()
                .map(RemediationVerificationRunEntity::getVerifiedDeltaRisk)
                .filter(java.util.Objects::nonNull)
                .findFirst().orElse(null);

        BigDecimal remainingRisk = riskRunRepository
                .findFirstByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId)
                .flatMap(run -> riskSummaryRepository.findByRunIdAndOrganizationId(run.getId(), organizationId))
                .map(ProjectRiskSummaryEntity::getProjectRiskIndex)
                .orElse(null);

        List<RemediationDtos.StatusHistoryDto> hist = historyRepository
                .findAllByProjectIdAndOrganizationIdOrderByChangedAtDesc(projectId, organizationId).stream()
                .limit(20)
                .map(h -> new RemediationDtos.StatusHistoryDto(
                        h.getId().toString(),
                        h.getPlanId() != null ? h.getPlanId().toString() : null,
                        h.getPlanItemId() != null ? h.getPlanItemId().toString() : null,
                        h.getRecommendationId() != null ? h.getRecommendationId().toString() : null,
                        h.getFromStatus(), h.getToStatus(), h.getChangedByEmail(), h.getNote(), h.getChangedAt().toString()
                )).toList();

        return new RemediationDtos.RemediationAnalyticsDto(
                projectId.toString(), recs.size(), knownFix, manual, openPlans, plannedActions,
                verified, failed, deferred, latestProjectedDelta, latestVerifiedDelta, remainingRisk, hist
        );
    }

    @Transactional(readOnly = true)
    public RemediationDtos.RemediationAnalyticsDto computeOrgAnalytics(UUID organizationId) {
        List<RemediationRecommendationEntity> recs = recommendationRepository.findAllByOrganizationId(organizationId);
        int knownFix = 0, manual = 0, verified = 0, failed = 0, deferred = 0, plannedActions = 0;
        for (var r : recs) {
            if (r.isFixAvailable() || (!r.isManualReviewRequired() && r.isSimulationSupported())) knownFix++;
            if (r.isManualReviewRequired()) manual++;
            switch (r.getStatus()) {
                case PLANNED, IN_PROGRESS, READY_FOR_VERIFICATION -> plannedActions++;
                case VERIFIED -> verified++;
                case VERIFICATION_FAILED -> failed++;
                case DEFERRED -> deferred++;
                default -> {}
            }
        }
        int openPlans = (int) planRepository.findAllByOrganizationId(organizationId).stream()
                .filter(p -> p.getStatus() != RemediationPlanStatus.ARCHIVED && p.getStatus() != RemediationPlanStatus.VERIFIED)
                .count();
        BigDecimal projDelta = simulationRepository.findAllByOrganizationId(organizationId).stream()
                .map(RemediationSimulationEntity::getDeltaRisk).filter(java.util.Objects::nonNull).findFirst().orElse(null);
        BigDecimal verDelta = verificationRepository.findAllByOrganizationId(organizationId).stream()
                .map(RemediationVerificationRunEntity::getVerifiedDeltaRisk).filter(java.util.Objects::nonNull).findFirst().orElse(null);

        return new RemediationDtos.RemediationAnalyticsDto(
                null, recs.size(), knownFix, manual, openPlans, plannedActions,
                verified, failed, deferred, projDelta, verDelta, null, List.of()
        );
    }
}

package com.deployshield.risk;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Computes portfolio-wide organization contextual risk analytics without fabricating data.
 */
@Service
public class RiskAnalyticsService {

    private final ProjectRiskSummaryRepository summaryRepository;
    private final FindingRiskAssessmentRepository assessmentRepository;
    private final RiskEvaluationRunRepository runRepository;

    public RiskAnalyticsService(
            ProjectRiskSummaryRepository summaryRepository,
            FindingRiskAssessmentRepository assessmentRepository,
            RiskEvaluationRunRepository runRepository
    ) {
        this.summaryRepository = summaryRepository;
        this.assessmentRepository = assessmentRepository;
        this.runRepository = runRepository;
    }

    @Transactional(readOnly = true)
    public RiskDtos.RiskAnalyticsDto getOrganizationAnalytics(UUID organizationId) {
        List<ProjectRiskSummaryEntity> allSummaries = summaryRepository.findAllByOrganizationIdOrderByAssessedAtDesc(organizationId);
        // Keep latest summary per projectId
        Map<UUID, ProjectRiskSummaryEntity> latestByProject = new LinkedHashMap<>();
        for (ProjectRiskSummaryEntity s : allSummaries) {
            latestByProject.putIfAbsent(s.getProjectId(), s);
        }

        long assessedCount = 0;
        long crit = 0, high = 0, med = 0, low = 0, minimal = 0, insuf = 0;
        long promoted = 0, demoted = 0;
        double covSum = 0.0;
        long covItems = 0;

        List<RiskDtos.ProjectRiskSummaryDto> projectDtos = new ArrayList<>();
        for (ProjectRiskSummaryEntity s : latestByProject.values()) {
            RiskEvaluationRunEntity run = runRepository.findById(s.getRunId()).orElse(null);
            List<FindingRiskAssessmentEntity> assessments = assessmentRepository.findAllByRunIdOrderByContextualRiskScoreDesc(s.getRunId());
            for (FindingRiskAssessmentEntity a : assessments) {
                assessedCount++;
                switch (a.getRiskClassification()) {
                    case CRITICAL -> crit++;
                    case HIGH -> high++;
                    case MEDIUM -> med++;
                    case LOW -> low++;
                    case MINIMAL -> minimal++;
                    case INSUFFICIENT_CONTEXT -> insuf++;
                }
                if (a.getEvidenceCoveragePercent() != null) {
                    covSum += a.getEvidenceCoveragePercent().doubleValue();
                    covItems++;
                }
                int origRank = rankSeverity(a.getOriginalSeverity());
                int ctxRank = rankClassification(a.getRiskClassification());
                if (origRank > 0 && ctxRank > 0) {
                    if (ctxRank > origRank) promoted++;
                    else if (ctxRank < origRank) demoted++;
                }
            }

            projectDtos.add(new RiskDtos.ProjectRiskSummaryDto(
                    s.getRunId().toString(),
                    s.getProjectId().toString(),
                    s.getScanId().toString(),
                    run != null ? run.getProfileKey() : RiskProfileService.DEFAULT_PROFILE_KEY,
                    run != null ? run.getProfileVersionLabel() : "1.0.0",
                    run != null ? run.getAlgorithmVersion() : RiskProfileService.ALGORITHM_VERSION,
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
                    List.of()
            ));
        }

        double avgCov = covItems == 0 ? 0.0 : BigDecimal.valueOf(covSum / covItems).setScale(2, RoundingMode.HALF_UP).doubleValue();

        return new RiskDtos.RiskAnalyticsDto(
                assessedCount, crit, high, med, low, minimal, insuf,
                promoted, demoted, avgCov, projectDtos
        );
    }

    private static int rankSeverity(String sev) {
        if (sev == null) return 0;
        return switch (sev.toUpperCase()) {
            case "CRITICAL" -> 5;
            case "HIGH" -> 4;
            case "MEDIUM" -> 3;
            case "LOW" -> 2;
            case "INFO" -> 1;
            default -> 0;
        };
    }

    private static int rankClassification(RiskClassification c) {
        return switch (c) {
            case CRITICAL -> 5;
            case HIGH -> 4;
            case MEDIUM -> 3;
            case LOW -> 2;
            case MINIMAL -> 1;
            case INSUFFICIENT_CONTEXT -> 0;
        };
    }
}

package com.deployshield.risk;

import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingStatus;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Aggregates finding-level DCRS outcomes into project-level risk index without letting
 * numerous low-severity findings dilute top critical risks or double-counting duplicate fingerprints.
 */
@Service
public class RiskAggregationService {

    public record FindingAssessmentPair(
            Finding finding,
            RiskDtos.ContextualRiskOutcome outcome
    ) {
    }

    public ProjectRiskSummaryEntity aggregate(
            UUID runId,
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            List<FindingAssessmentPair> evaluated,
            Instant assessedAt
    ) {
        int crit = 0, high = 0, med = 0, low = 0, minimal = 0, insufficient = 0;
        int acceptedExcluded = 0, fpExcluded = 0, kevCount = 0;

        BigDecimal coverageSum = BigDecimal.ZERO;
        BigDecimal highest = BigDecimal.ZERO;

        // Group active findings by fingerprint (deduped for aggregation so duplicates aren't double-counted)
        Map<String, RiskDtos.ContextualRiskOutcome> activeByFingerprint = new LinkedHashMap<>();

        for (FindingAssessmentPair pair : evaluated) {
            Finding f = pair.finding();
            RiskDtos.ContextualRiskOutcome out = pair.outcome();
            coverageSum = coverageSum.add(out.evidenceCoveragePercent());
            if (out.kevListed()) kevCount++;

            if (f.getStatus() == FindingStatus.ACCEPTED) {
                acceptedExcluded++;
                continue;
            }
            if (f.getStatus() == FindingStatus.FALSE_POSITIVE || f.getStatus() == FindingStatus.RESOLVED) {
                if (f.getStatus() == FindingStatus.FALSE_POSITIVE) fpExcluded++;
                continue;
            }

            switch (out.riskClassification()) {
                case CRITICAL -> crit++;
                case HIGH -> high++;
                case MEDIUM -> med++;
                case LOW -> low++;
                case MINIMAL -> minimal++;
                case INSUFFICIENT_CONTEXT -> insufficient++;
            }

            BigDecimal effective = out.contextualRiskScore() != null ? out.contextualRiskScore() : out.upperBoundScore();
            if (effective != null && effective.compareTo(highest) > 0) {
                highest = effective;
            }

            String fp = f.getFingerprint() != null && !f.getFingerprint().isBlank() ? f.getFingerprint() : f.getId().toString();
            activeByFingerprint.merge(fp, out, (a, b) -> {
                BigDecimal sa = a.contextualRiskScore() != null ? a.contextualRiskScore() : BigDecimal.ZERO;
                BigDecimal sb = b.contextualRiskScore() != null ? b.contextualRiskScore() : BigDecimal.ZERO;
                return sb.compareTo(sa) > 0 ? b : a;
            });
        }

        int duplicateGroupCount = Math.max(0, (evaluated.size() - acceptedExcluded - fpExcluded) - activeByFingerprint.size());

        List<BigDecimal> rankedScores = activeByFingerprint.values().stream()
                .map(o -> o.contextualRiskScore() != null ? o.contextualRiskScore() : o.upperBoundScore())
                .filter(java.util.Objects::nonNull)
                .sorted(Comparator.reverseOrder())
                .toList();

        BigDecimal projectIndex;
        if (rankedScores.isEmpty()) {
            projectIndex = BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP);
        } else {
            // Tail-weighted aggregation: 0.65 * topMax + 0.35 * mean(top 5 scores)
            // Prevents low-severity noise from diluting a critical finding while capturing multi-risk density.
            BigDecimal topMax = rankedScores.get(0);
            int topN = Math.min(5, rankedScores.size());
            BigDecimal topSum = BigDecimal.ZERO;
            for (int i = 0; i < topN; i++) {
                topSum = topSum.add(rankedScores.get(i));
            }
            BigDecimal topMean = topSum.divide(BigDecimal.valueOf(topN), 4, RoundingMode.HALF_UP);
            projectIndex = topMax.multiply(new BigDecimal("0.65"))
                    .add(topMean.multiply(new BigDecimal("0.35")))
                    .setScale(2, RoundingMode.HALF_UP)
                    .max(BigDecimal.ZERO)
                    .min(new BigDecimal("100.00"));
        }

        BigDecimal avgCov = evaluated.isEmpty()
                ? BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP)
                : coverageSum.divide(BigDecimal.valueOf(evaluated.size()), 2, RoundingMode.HALF_UP);

        return new ProjectRiskSummaryEntity(
                runId, organizationId, projectId, scanId,
                projectIndex,
                rankedScores.isEmpty() ? BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP) : highest.setScale(2, RoundingMode.HALF_UP),
                crit, high, med, low, minimal, insufficient,
                acceptedExcluded, fpExcluded, duplicateGroupCount,
                avgCov, kevCount, assessedAt
        );
    }
}

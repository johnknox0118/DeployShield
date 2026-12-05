package com.deployshield.remediation;

import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingStatus;
import com.deployshield.risk.ContextualRiskEngine;
import com.deployshield.risk.DeploymentEvidenceEntity;
import com.deployshield.risk.ProjectRiskSummaryEntity;
import com.deployshield.risk.RiskAggregationService;
import com.deployshield.risk.RiskClassification;
import com.deployshield.risk.RiskDtos;
import com.deployshield.risk.RiskEvidenceState;
import com.deployshield.risk.RiskFactorExtractor;
import com.deployshield.risk.RiskFactorKey;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Isolated read-only risk recalculation engine for Phase 7 what-if simulation.
 * Strictly reuses DCRS v1.0 (RiskFactorExtractor + ContextualRiskEngine + RiskAggregationService)
 * without mutating findings, risk runs, or inflating evidence coverage.
 */
@Service
public class SimulatedRiskAssessmentService {

    public static final String SIMULATION_ALGORITHM_VERSION = "sim-dcrs-v1.0";

    public record SimulatedFindingDelta(
            UUID findingId,
            BigDecimal baselineScore,
            BigDecimal projectedScore,
            BigDecimal baselineLower,
            BigDecimal baselineUpper,
            BigDecimal projectedLower,
            BigDecimal projectedUpper,
            String baselineClassification,
            String projectedClassification,
            List<String> changedFactors,
            List<String> unchangedFactors,
            List<String> unknownFactors,
            String explanation
    ) {
    }

    public record SimulatedRiskOutcome(
            BigDecimal baselineRiskIndex,
            BigDecimal projectedRiskIndex,
            BigDecimal deltaRisk,
            BigDecimal relativeReductionPercent,
            BigDecimal baselineLowerBound,
            BigDecimal baselineUpperBound,
            BigDecimal projectedLowerBound,
            BigDecimal projectedUpperBound,
            BigDecimal lowerReduction,
            BigDecimal upperReduction,
            BigDecimal baselineEvidenceCoverage,
            BigDecimal projectedEvidenceCoverage,
            List<String> assumptions,
            List<String> limitations,
            List<SimulatedFindingDelta> findingDeltas,
            Map<UUID, BigDecimal> projectedScoreByFinding
    ) {
    }

    private final RiskFactorExtractor factorExtractor;
    private final ContextualRiskEngine riskEngine;
    private final RiskAggregationService aggregationService;

    public SimulatedRiskAssessmentService(
            RiskFactorExtractor factorExtractor,
            ContextualRiskEngine riskEngine,
            RiskAggregationService aggregationService
    ) {
        this.factorExtractor = factorExtractor;
        this.riskEngine = riskEngine;
        this.aggregationService = aggregationService;
    }

    public SimulatedRiskOutcome simulate(
            SimulationContextBuilder.ImmutableBaselineContext ctx,
            List<RemediationRecommendationEntity> appliedActions,
            Instant now
    ) {
        List<Finding> findings = ctx.findings();
        if (findings.isEmpty()) {
            return new SimulatedRiskOutcome(
                    null, null, null, null, null, null, null, null, null, null,
                    BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP),
                    BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP),
                    List.of("No findings exist in baseline scan."),
                    List.of("Baseline findings empty; risk delta unavailable."),
                    List.of(), Map.of()
            );
        }

        // Index selected actions cleanly by finding & affected target
        Set<UUID> resolvedVulnFindingIds = new LinkedHashSet<>();
        Set<UUID> resolvedConfigOrSecretFindingIds = new LinkedHashSet<>();
        List<RemediationRecommendationEntity> manifestLevelActions = new ArrayList<>();

        for (RemediationRecommendationEntity act : appliedActions) {
            if (!act.isSimulationSupported()) continue;
            if (act.getActionType() == RemediationActionType.UPGRADE_COMPONENT && act.isFixAvailable()) {
                resolvedVulnFindingIds.add(act.getFindingId());
                // Also hypothetically resolves sibling findings targeting exact same fixed component+version cleanly
                if (act.getComponentName() != null && act.getFixedVersion() != null) {
                    for (Finding f : findings) {
                        if (act.getComponentName().equalsIgnoreCase(f.getPackageName())
                                && (act.getFixedVersion().equalsIgnoreCase(f.getFixedVersion()) || f.isFixAvailable())) {
                            resolvedVulnFindingIds.add(f.getId());
                        }
                    }
                }
            } else if (act.getActionType() == RemediationActionType.REMOVE_UNUSED_DEPENDENCY && act.getComponentName() != null) {
                for (Finding f : findings) {
                    if (act.getComponentName().equalsIgnoreCase(f.getPackageName())) {
                        resolvedVulnFindingIds.add(f.getId());
                    }
                }
            } else if (act.getActionType() == RemediationActionType.REMOVE_HARDCODED_SECRET
                    || act.getActionType() == RemediationActionType.ROTATE_CREDENTIAL) {
                resolvedConfigOrSecretFindingIds.add(act.getFindingId());
            } else if (act.getActionType() == RemediationActionType.DISABLE_PRIVILEGED_MODE
                    || act.getActionType() == RemediationActionType.CONFIGURE_NON_ROOT_USER
                    || act.getActionType() == RemediationActionType.RESTRICT_CAPABILITIES
                    || act.getActionType() == RemediationActionType.RESTRICT_HOST_MOUNT
                    || act.getActionType() == RemediationActionType.REMOVE_UNNECESSARY_EXPOSURE
                    || act.getActionType() == RemediationActionType.UPDATE_BASE_IMAGE
                    || act.getActionType() == RemediationActionType.ENABLE_SECURITY_CONTROL) {
                if ("MISCONFIGURATION".equalsIgnoreCase(act.getFindingCategory())
                        || "POLICY".equalsIgnoreCase(act.getFindingCategory())) {
                    resolvedConfigOrSecretFindingIds.add(act.getFindingId());
                }
                manifestLevelActions.add(act);
            }
        }

        List<RiskAggregationService.FindingAssessmentPair> baselinePairs = new ArrayList<>();
        List<RiskAggregationService.FindingAssessmentPair> projectedPairs = new ArrayList<>();
        List<SimulatedFindingDelta> deltas = new ArrayList<>();
        Map<UUID, BigDecimal> projectedByFinding = new LinkedHashMap<>();

        List<BigDecimal> baseLowers = new ArrayList<>();
        List<BigDecimal> baseUppers = new ArrayList<>();
        List<BigDecimal> projLowers = new ArrayList<>();
        List<BigDecimal> projUppers = new ArrayList<>();
        BigDecimal baseCovSum = BigDecimal.ZERO;
        BigDecimal projCovSum = BigDecimal.ZERO;

        for (Finding f : findings) {
            String cveKey = f.getCve() != null ? f.getCve().trim().toUpperCase(Locale.ROOT) : "";
            RiskFactorExtractor.ExtractionResult baseExt = factorExtractor.extractFactors(
                    f, ctx.profile(),
                    ctx.metadataByCve().getOrDefault(cveKey, List.of()),
                    ctx.kevByCve().get(cveKey),
                    ctx.kevProvider(), ctx.epssProvider(),
                    ctx.assetContext(), ctx.evidence(),
                    ctx.correlationsByFinding().getOrDefault(f.getId(), List.of()),
                    ctx.dependencyGraph(), now
            );
            RiskDtos.ContextualRiskOutcome baseOut = riskEngine.evaluate(
                    f.getId().toString(), f.getSeverity().name(), baseExt.findingCategory(),
                    ctx.profile(), baseExt.factors(), baseExt.kevListed(), baseExt.epssProbability(), baseExt.assetCriticalityScore()
            );

            // Transform ONLY supported factors cleanly in isolated map copy
            Map<RiskFactorKey, RiskDtos.FactorEvaluation> simFactors = new EnumMap<>(RiskFactorKey.class);
            simFactors.putAll(baseExt.factors());

            boolean vulnUpgraded = resolvedVulnFindingIds.contains(f.getId());
            boolean cfgResolved = resolvedConfigOrSecretFindingIds.contains(f.getId());

            List<String> changed = new ArrayList<>();
            List<String> unchanged = new ArrayList<>();
            List<String> unknown = new ArrayList<>();

            if (vulnUpgraded || cfgResolved) {
                // Hypothetically remediated in simulated target state -> severity mitigated cleanly while leaving KEV/EPSS flags audit-visible
                simFactors.put(RiskFactorKey.VULNERABILITY_SEVERITY, new RiskDtos.FactorEvaluation(
                        RiskFactorKey.VULNERABILITY_SEVERITY,
                        RiskFactorKey.VULNERABILITY_SEVERITY.getLabel(),
                        RiskEvidenceState.KNOWN,
                        BigDecimal.ZERO.setScale(4, RoundingMode.HALF_UP),
                        baseExt.factors().get(RiskFactorKey.VULNERABILITY_SEVERITY).weight(),
                        BigDecimal.ZERO,
                        "Hypothetical Remediation Simulation",
                        f.getFixedVersion() != null ? "target:" + f.getFixedVersion() : f.getFilePath(),
                        now,
                        "Hypothetical severity cleared assuming selected fix is verified in rescan"
                ));
                changed.add(RiskFactorKey.VULNERABILITY_SEVERITY.name());
            }

            // Apply manifest-level context transformations cleanly on matching domain factors
            applyManifestFactorTransforms(f, simFactors, manifestLevelActions, baseExt.kevListed(), now, changed);

            for (RiskFactorKey key : RiskFactorKey.values()) {
                var fe = simFactors.get(key);
                if (fe == null || fe.state() == RiskEvidenceState.UNKNOWN) {
                    unknown.add(key.name());
                } else if (!changed.contains(key.name()) && fe.state() != RiskEvidenceState.NOT_APPLICABLE) {
                    unchanged.add(key.name());
                }
            }

            RiskDtos.ContextualRiskOutcome projOut = riskEngine.evaluate(
                    f.getId().toString(), f.getSeverity().name(), baseExt.findingCategory(),
                    ctx.profile(), simFactors, baseExt.kevListed(), baseExt.epssProbability(), baseExt.assetCriticalityScore()
            );

            // Never inflate evidenceCoveragePercent solely because a hypothetical action was selected
            BigDecimal baseCov = baseOut.evidenceCoveragePercent();
            BigDecimal cappedProjCov = projOut.evidenceCoveragePercent().min(baseCov);

            baselinePairs.add(new RiskAggregationService.FindingAssessmentPair(f, baseOut));

            // For project index aggregation: use cloned Status = RESOLVED when direct remediation resolves this finding hypothetically
            Finding simFinding = (vulnUpgraded || cfgResolved) ? cloneResolvedFinding(f) : f;
            projectedPairs.add(new RiskAggregationService.FindingAssessmentPair(simFinding, projOut));

            if (f.getStatus() != FindingStatus.ACCEPTED && f.getStatus() != FindingStatus.FALSE_POSITIVE) {
                baseLowers.add(baseOut.lowerBoundScore());
                baseUppers.add(baseOut.upperBoundScore());
                if (vulnUpgraded || cfgResolved) {
                    projLowers.add(BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP));
                    projUppers.add(BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP));
                } else {
                    projLowers.add(projOut.lowerBoundScore());
                    projUppers.add(projOut.upperBoundScore());
                }
            }

            baseCovSum = baseCovSum.add(baseCov);
            projCovSum = projCovSum.add(cappedProjCov);

            BigDecimal pScore = (vulnUpgraded || cfgResolved)
                    ? BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP)
                    : projOut.contextualRiskScore();
            if (pScore != null) projectedByFinding.put(f.getId(), pScore);

            String pClass = (vulnUpgraded || cfgResolved) ? "MINIMAL" : projOut.riskClassification().name();
            deltas.add(new SimulatedFindingDelta(
                    f.getId(),
                    baseOut.contextualRiskScore(),
                    pScore,
                    baseOut.lowerBoundScore(),
                    baseOut.upperBoundScore(),
                    (vulnUpgraded || cfgResolved) ? BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP) : projOut.lowerBoundScore(),
                    (vulnUpgraded || cfgResolved) ? BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP) : projOut.upperBoundScore(),
                    baseOut.riskClassification().name(),
                    pClass,
                    changed,
                    unchanged,
                    unknown,
                    (vulnUpgraded || cfgResolved)
                            ? "Hypothetically resolved by selected action; requires post-change rescan to verify."
                            : (changed.isEmpty() ? "Unchanged under selected actions." : "Recalculated under transformed context factors: " + String.join(", ", changed))
            ));
        }

        ProjectRiskSummaryEntity baseSummary = aggregationService.aggregate(
                UUID.randomUUID(), ctx.organizationId(), ctx.projectId(), ctx.baselineScan().getId(), baselinePairs, now);
        ProjectRiskSummaryEntity projSummary = aggregationService.aggregate(
                UUID.randomUUID(), ctx.organizationId(), ctx.projectId(), ctx.baselineScan().getId(), projectedPairs, now);

        BigDecimal baseIndex = ctx.riskSummary() != null ? ctx.riskSummary().getProjectRiskIndex() : baseSummary.getProjectRiskIndex();
        BigDecimal projIndex = projSummary.getProjectRiskIndex();

        BigDecimal deltaRisk = baseIndex != null && projIndex != null
                ? baseIndex.subtract(projIndex).setScale(2, RoundingMode.HALF_UP)
                : null;
        BigDecimal relReduction = (deltaRisk != null && baseIndex.compareTo(BigDecimal.ZERO) > 0)
                ? deltaRisk.multiply(BigDecimal.valueOf(100)).divide(baseIndex, 2, RoundingMode.HALF_UP)
                : null;

        BigDecimal baseLow = maxOrNull(baseLowers);
        BigDecimal baseHigh = maxOrNull(baseUppers);
        BigDecimal projLow = maxOrNull(projLowers);
        BigDecimal projHigh = maxOrNull(projUppers);

        BigDecimal lowerRed = (baseLow != null && projHigh != null)
                ? baseLow.subtract(projHigh).setScale(2, RoundingMode.HALF_UP)
                : null;
        BigDecimal upperRed = (baseHigh != null && projLow != null)
                ? baseHigh.subtract(projLow).setScale(2, RoundingMode.HALF_UP)
                : null;

        BigDecimal avgBaseCov = baseCovSum.divide(BigDecimal.valueOf(findings.size()), 2, RoundingMode.HALF_UP);
        BigDecimal avgProjCov = projCovSum.divide(BigDecimal.valueOf(findings.size()), 2, RoundingMode.HALF_UP);

        List<String> assumptions = new ArrayList<>();
        assumptions.add("Selected corrective changes are accurately implemented without introducing new vulnerabilities.");
        if (!resolvedVulnFindingIds.isEmpty()) {
            assumptions.add("Package upgrades remain API/ABI-compatible with application runtime dependencies.");
        }
        if (lowerRed != null && lowerRed.compareTo(BigDecimal.ZERO) < 0) {
            assumptions.add("Conservative interval lower bound permits zero reduction or worsening until missing context is resolved.");
        }

        List<String> limitations = List.of(
                "What-if simulation uses deterministic DCRS v1.0 math on an immutable snapshot; real risk reduction is unverified until a subsequent completed scan.",
                "Conservative [LowerReduction, UpperReduction] bounds represent interval bounds rather than statistical confidence intervals.",
                "Evidence coverage is never inflated solely because a hypothetical corrective action was selected."
        );

        return new SimulatedRiskOutcome(
                baseIndex, projIndex, deltaRisk, relReduction,
                baseLow, baseHigh, projLow, projHigh, lowerRed, upperRed,
                avgBaseCov, avgProjCov, assumptions, limitations, deltas, projectedByFinding
        );
    }

    private void applyManifestFactorTransforms(
            Finding f,
            Map<RiskFactorKey, RiskDtos.FactorEvaluation> simFactors,
            List<RemediationRecommendationEntity> manifestActions,
            boolean kevListed,
            Instant now,
            List<String> changed
    ) {
        for (RemediationRecommendationEntity act : manifestActions) {
            // Restrict action to same file or project-wide container/exposure context if file matches or none specified
            if (act.getAffectedFile() != null && f.getFilePath() != null
                    && !sameParentDirOrFile(act.getAffectedFile(), f.getFilePath())
                    && f.getType().name().equals("MISCONFIGURATION")
                    && !act.getFindingId().equals(f.getId())) {
                continue;
            }

            switch (act.getActionType()) {
                case DISABLE_PRIVILEGED_MODE, CONFIGURE_NON_ROOT_USER, RESTRICT_CAPABILITIES, RESTRICT_HOST_MOUNT -> {
                    var cur = simFactors.get(RiskFactorKey.CONTAINER_PRIVILEGE);
                    // Never turn UNKNOWN into KNOWN solely via hypothetical action
                    if (cur != null && cur.state() != RiskEvidenceState.UNKNOWN && cur.normalizedValue() != null) {
                        BigDecimal targetVal = act.getActionType() == RemediationActionType.RESTRICT_CAPABILITIES
                                ? cur.normalizedValue().subtract(new BigDecimal("0.3500")).max(new BigDecimal("0.1500"))
                                : new BigDecimal("0.1500");
                        if (targetVal.compareTo(cur.normalizedValue()) < 0) {
                            simFactors.put(RiskFactorKey.CONTAINER_PRIVILEGE, new RiskDtos.FactorEvaluation(
                                    RiskFactorKey.CONTAINER_PRIVILEGE, cur.factorLabel(), RiskEvidenceState.KNOWN,
                                    targetVal.setScale(4, RoundingMode.HALF_UP), cur.weight(), BigDecimal.ZERO,
                                    "Hypothetical Simulation", act.getAffectedFile(), now,
                                    "Hypothetical privilege reduction from " + act.getActionType()
                            ));
                            if (!changed.contains(RiskFactorKey.CONTAINER_PRIVILEGE.name())) changed.add(RiskFactorKey.CONTAINER_PRIVILEGE.name());
                        }
                    }
                }
                case REMOVE_UNNECESSARY_EXPOSURE -> {
                    var cur = simFactors.get(RiskFactorKey.DEPLOYMENT_EXPOSURE);
                    if (cur != null && cur.state() != RiskEvidenceState.UNKNOWN && cur.normalizedValue() != null) {
                        BigDecimal targetVal = new BigDecimal("0.2000");
                        if (targetVal.compareTo(cur.normalizedValue()) < 0) {
                            simFactors.put(RiskFactorKey.DEPLOYMENT_EXPOSURE, new RiskDtos.FactorEvaluation(
                                    RiskFactorKey.DEPLOYMENT_EXPOSURE, cur.factorLabel(), RiskEvidenceState.KNOWN,
                                    targetVal, cur.weight(), BigDecimal.ZERO,
                                    "Hypothetical Simulation", act.getAffectedFile(), now,
                                    "Hypothetical internal-only exposure after port/ingress restriction"
                            ));
                            if (!changed.contains(RiskFactorKey.DEPLOYMENT_EXPOSURE.name())) changed.add(RiskFactorKey.DEPLOYMENT_EXPOSURE.name());
                        }
                    }
                }
                case ENABLE_SECURITY_CONTROL -> {
                    var cur = simFactors.get(RiskFactorKey.SECURITY_CONTROL_WEAKNESS);
                    if (cur != null && cur.state() != RiskEvidenceState.UNKNOWN && cur.normalizedValue() != null) {
                        BigDecimal floor = kevListed ? new BigDecimal("0.5500") : new BigDecimal("0.2000");
                        BigDecimal targetVal = cur.normalizedValue().min(floor.max(new BigDecimal("0.2500")));
                        if (targetVal.compareTo(cur.normalizedValue()) < 0) {
                            simFactors.put(RiskFactorKey.SECURITY_CONTROL_WEAKNESS, new RiskDtos.FactorEvaluation(
                                    RiskFactorKey.SECURITY_CONTROL_WEAKNESS, cur.factorLabel(), RiskEvidenceState.KNOWN,
                                    targetVal.setScale(4, RoundingMode.HALF_UP), cur.weight(), BigDecimal.ZERO,
                                    "Hypothetical Control Simulation", act.getAffectedFile(), now,
                                    "Hypothetical defense-in-depth control enabled" + (kevListed ? " (bounded by 0.55 KEV floor)" : "")
                            ));
                            if (!changed.contains(RiskFactorKey.SECURITY_CONTROL_WEAKNESS.name())) changed.add(RiskFactorKey.SECURITY_CONTROL_WEAKNESS.name());
                        }
                    }
                }
                default -> {}
            }
        }
    }

    private static Finding cloneResolvedFinding(Finding orig) {
        Finding clone = new Finding(
                orig.getOrganization(), orig.getProject(), orig.getScan(), orig.getSourceId(),
                orig.getTitle(), orig.getDescription(), orig.getType(), orig.getSeverity(), orig.getOriginalSeverity(),
                orig.getSource(), orig.getScannerName(), orig.getScannerVersion(), orig.getRuleId(),
                orig.getResource(), orig.getFilePath(), orig.getLineStart(), orig.getLineEnd(),
                orig.getCve(), orig.getPolicyCode(), orig.getPackageName(), orig.getInstalledVersion(),
                orig.getFixedVersion(), orig.isFixAvailable(), orig.getFirstSeenAt(), orig.getLastSeenAt(),
                orig.getEnvironment(), orig.getEvidence(), orig.getRemediation(),
                "[]", orig.getConfidenceNote(), orig.getFingerprint()
        );
        clone.setStatus(FindingStatus.RESOLVED);
        return clone;
    }

    private static boolean sameParentDirOrFile(String a, String b) {
        String na = a.replace('\\', '/').toLowerCase(Locale.ROOT);
        String nb = b.replace('\\', '/').toLowerCase(Locale.ROOT);
        if (na.equals(nb)) return true;
        int ia = na.lastIndexOf('/');
        int ib = nb.lastIndexOf('/');
        String da = ia > 0 ? na.substring(0, ia) : "";
        String db = ib > 0 ? nb.substring(0, ib) : "";
        return da.isEmpty() || db.isEmpty() || da.equals(db);
    }

    private static BigDecimal maxOrNull(List<BigDecimal> vals) {
        if (vals.isEmpty()) return null;
        return vals.stream().max(BigDecimal::compareTo).orElse(null);
    }
}

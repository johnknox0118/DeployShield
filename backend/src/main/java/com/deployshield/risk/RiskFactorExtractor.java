package com.deployshield.risk;

import com.deployshield.finding.Finding;
import com.deployshield.intelligence.IntelligenceProviderStatusEntity;
import com.deployshield.intelligence.KevCatalogEntryEntity;
import com.deployshield.intelligence.VulnerabilityMetadataEntity;
import com.deployshield.sbom.DependencyGraphDto;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Assembles the normalized 8-factor DCRS evaluation map matching RiskFactorKey constants.
 */
@Component
public class RiskFactorExtractor {

    private final VulnerabilitySeverityEvaluator severityEvaluator;
    private final ExploitationIntelligenceEvaluator exploitEvaluator;
    private final DeploymentExposureEvaluator exposureEvaluator;
    private final ContainerPrivilegeEvaluator privilegeEvaluator;
    private final AssetCriticalityEvaluator assetEvaluator;
    private final SecurityControlEvaluator controlEvaluator;
    private final DependencyContextEvaluator dependencyEvaluator;

    public RiskFactorExtractor(
            VulnerabilitySeverityEvaluator severityEvaluator,
            ExploitationIntelligenceEvaluator exploitEvaluator,
            DeploymentExposureEvaluator exposureEvaluator,
            ContainerPrivilegeEvaluator privilegeEvaluator,
            AssetCriticalityEvaluator assetEvaluator,
            SecurityControlEvaluator controlEvaluator,
            DependencyContextEvaluator dependencyEvaluator
    ) {
        this.severityEvaluator = severityEvaluator;
        this.exploitEvaluator = exploitEvaluator;
        this.exposureEvaluator = exposureEvaluator;
        this.privilegeEvaluator = privilegeEvaluator;
        this.assetEvaluator = assetEvaluator;
        this.controlEvaluator = controlEvaluator;
        this.dependencyEvaluator = dependencyEvaluator;
    }

    public record ExtractionResult(
            String findingCategory,
            Map<RiskFactorKey, RiskDtos.FactorEvaluation> factors,
            boolean kevListed,
            BigDecimal epssProbability,
            BigDecimal assetCriticalityScore
    ) {
    }

    public ExtractionResult extractFactors(
            Finding finding,
            RiskDtos.ParsedProfileConfig profile,
            List<VulnerabilityMetadataEntity> metadataList,
            KevCatalogEntryEntity kevEntry,
            IntelligenceProviderStatusEntity kevProviderStatus,
            IntelligenceProviderStatusEntity epssProviderStatus,
            AssetContextEntity assetContext,
            List<DeploymentEvidenceEntity> evidenceList,
            List<FindingContextCorrelationEntity> correlations,
            DependencyGraphDto dependencyGraph,
            Instant referenceTime
    ) {
        Map<RiskFactorKey, BigDecimal> weights = profile.weights();
        Map<RiskFactorKey, RiskDtos.FactorEvaluation> factors = new EnumMap<>(RiskFactorKey.class);

        factors.put(
                RiskFactorKey.VULNERABILITY_SEVERITY,
                severityEvaluator.evaluate(finding, metadataList,
                        weights.getOrDefault(RiskFactorKey.VULNERABILITY_SEVERITY, BigDecimal.ZERO), referenceTime)
        );

        ExploitationIntelligenceEvaluator.ExploitEvaluationResult exploitRes = exploitEvaluator.evaluate(
                finding, metadataList, kevEntry, kevProviderStatus, epssProviderStatus,
                weights.getOrDefault(RiskFactorKey.EPSS_PROBABILITY, BigDecimal.ZERO),
                weights.getOrDefault(RiskFactorKey.KEV_EVIDENCE, BigDecimal.ZERO),
                referenceTime
        );
        factors.put(RiskFactorKey.EPSS_PROBABILITY, exploitRes.epssFactor());
        factors.put(RiskFactorKey.KEV_EVIDENCE, exploitRes.kevFactor());

        factors.put(
                RiskFactorKey.DEPLOYMENT_EXPOSURE,
                exposureEvaluator.evaluate(finding, evidenceList, correlations,
                        weights.getOrDefault(RiskFactorKey.DEPLOYMENT_EXPOSURE, BigDecimal.ZERO))
        );

        factors.put(
                RiskFactorKey.CONTAINER_PRIVILEGE,
                privilegeEvaluator.evaluate(finding, evidenceList, correlations,
                        weights.getOrDefault(RiskFactorKey.CONTAINER_PRIVILEGE, BigDecimal.ZERO))
        );

        AssetCriticalityEvaluator.AssetEvaluationOutcome assetRes = assetEvaluator.evaluate(
                assetContext, weights.getOrDefault(RiskFactorKey.ASSET_CRITICALITY, BigDecimal.ZERO));
        factors.put(RiskFactorKey.ASSET_CRITICALITY, assetRes.criticalityFactor());

        factors.put(
                RiskFactorKey.SECURITY_CONTROL_WEAKNESS,
                controlEvaluator.evaluate(finding, evidenceList, correlations, exploitRes.kevListed(),
                        weights.getOrDefault(RiskFactorKey.SECURITY_CONTROL_WEAKNESS, BigDecimal.ZERO))
        );

        factors.put(
                RiskFactorKey.DEPENDENCY_CONTEXT,
                dependencyEvaluator.evaluate(finding, dependencyGraph,
                        weights.getOrDefault(RiskFactorKey.DEPENDENCY_CONTEXT, BigDecimal.ZERO))
        );

        String category = finding.getType() != null ? finding.getType().name() : "VULNERABILITY";
        return new ExtractionResult(
                category,
                factors,
                exploitRes.kevListed(),
                exploitRes.epssProbability(),
                assetRes.assetCriticalityScore()
        );
    }
}

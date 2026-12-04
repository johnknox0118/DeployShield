package com.deployshield.risk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.deployshield.common.BadRequestException;
import com.deployshield.common.Environment;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingStatus;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.Severity;
import com.deployshield.intelligence.IntelligenceProviderStatusEntity;
import com.deployshield.intelligence.KevCatalogEntryEntity;
import com.deployshield.intelligence.VulnerabilityMetadataEntity;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.RepoType;
import com.deployshield.project.SourceType;
import com.deployshield.scanner.Scan;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * Stage 26 deterministic unit & mathematical property tests for Phase 5 DCRS v1.0.
 */
class RiskEngineUnitTest {

    private final ContextualRiskEngine engine = new ContextualRiskEngine(
            new RiskConfidenceService(),
            new RiskUncertaintyService(),
            new RiskExplanationService()
    );

    private static RiskDtos.ParsedProfileConfig defaultProfile() {
        return new RiskDtos.ParsedProfileConfig(
                "default-research-v1",
                "1.0.0",
                "dcrs-v1.0",
                Map.of(
                        RiskFactorKey.VULNERABILITY_SEVERITY, new BigDecimal("0.25"),
                        RiskFactorKey.EPSS_PROBABILITY, new BigDecimal("0.15"),
                        RiskFactorKey.KEV_EVIDENCE, new BigDecimal("0.15"),
                        RiskFactorKey.DEPLOYMENT_EXPOSURE, new BigDecimal("0.15"),
                        RiskFactorKey.CONTAINER_PRIVILEGE, new BigDecimal("0.10"),
                        RiskFactorKey.DEPENDENCY_CONTEXT, new BigDecimal("0.05"),
                        RiskFactorKey.ASSET_CRITICALITY, new BigDecimal("0.10"),
                        RiskFactorKey.SECURITY_CONTROL_WEAKNESS, new BigDecimal("0.05")
                ),
                Map.of(
                        RiskClassification.CRITICAL, 80,
                        RiskClassification.HIGH, 60,
                        RiskClassification.MEDIUM, 40,
                        RiskClassification.LOW, 20,
                        RiskClassification.MINIMAL, 0
                ),
                Map.of("VULNERABILITY", Set.of(RiskFactorKey.values())),
                new BigDecimal("30.00")
        );
    }

    @Test
    void enforcesScoreBoundsUncertaintyOrderingAndMonotonicity() {
        RiskDtos.ParsedProfileConfig profile = defaultProfile();
        Map<RiskFactorKey, RiskDtos.FactorEvaluation> low = new EnumMap<>(RiskFactorKey.class);
        Map<RiskFactorKey, RiskDtos.FactorEvaluation> high = new EnumMap<>(RiskFactorKey.class);

        for (RiskFactorKey key : RiskFactorKey.values()) {
            BigDecimal w = profile.weights().get(key);
            low.put(key, new RiskDtos.FactorEvaluation(key, key.getLabel(), RiskEvidenceState.KNOWN,
                    new BigDecimal("0.15"), w, BigDecimal.ZERO, "Test", "ref", Instant.now(), "low signal"));
            high.put(key, new RiskDtos.FactorEvaluation(key, key.getLabel(), RiskEvidenceState.KNOWN,
                    new BigDecimal("0.92"), w, BigDecimal.ZERO, "Test", "ref", Instant.now(), "high signal"));
        }

        var lowOut = engine.evaluate("f1", "LOW", "VULNERABILITY", profile, low, false, new BigDecimal("0.02"), new BigDecimal("0.15"));
        var highOut = engine.evaluate("f2", "HIGH", "VULNERABILITY", profile, high, true, new BigDecimal("0.92"), new BigDecimal("0.92"));

        assertThat(lowOut.contextualRiskScore()).isBetween(BigDecimal.ZERO, new BigDecimal("100.00"));
        assertThat(highOut.contextualRiskScore()).isBetween(BigDecimal.ZERO, new BigDecimal("100.00"));
        assertThat(highOut.contextualRiskScore()).isGreaterThan(lowOut.contextualRiskScore());
        assertThat(lowOut.lowerBoundScore()).isLessThanOrEqualTo(lowOut.contextualRiskScore());
        assertThat(lowOut.contextualRiskScore()).isLessThanOrEqualTo(lowOut.upperBoundScore());
        assertThat(lowOut.evidenceCoveragePercent()).isEqualByComparingTo("100.00");
    }

    @Test
    void widensIntervalAndAbstainsWithInsufficientContextWhenCoverageBelowThreshold() {
        RiskDtos.ParsedProfileConfig profile = defaultProfile();
        Map<RiskFactorKey, RiskDtos.FactorEvaluation> sparse = new EnumMap<>(RiskFactorKey.class);
        for (RiskFactorKey key : RiskFactorKey.values()) {
            BigDecimal w = profile.weights().get(key);
            if (key == RiskFactorKey.VULNERABILITY_SEVERITY) {
                sparse.put(key, new RiskDtos.FactorEvaluation(key, key.getLabel(), RiskEvidenceState.KNOWN,
                        new BigDecimal("0.80"), w, BigDecimal.ZERO, "CVSS", "8.0", Instant.now(), "CVSS 8.0"));
            } else {
                sparse.put(key, new RiskDtos.FactorEvaluation(key, key.getLabel(), RiskEvidenceState.UNKNOWN,
                        null, w, BigDecimal.ZERO, "Missing", null, null, "Not available"));
            }
        }

        var out = engine.evaluate("f-sparse", "HIGH", "VULNERABILITY", profile, sparse, false, null, null);
        assertThat(out.evidenceCoveragePercent()).isEqualByComparingTo("25.00");
        assertThat(out.insufficientContext()).isTrue();
        assertThat(out.riskClassification()).isEqualTo(RiskClassification.INSUFFICIENT_CONTEXT);
        assertThat(out.contextualRiskScore()).isNull();
        assertThat(out.lowerBoundScore()).isEqualByComparingTo("20.00");
        assertThat(out.upperBoundScore()).isEqualByComparingTo("95.00");
        assertThat(out.explanation()).contains("Insufficient contextual evidence");
    }

    @Test
    void flagsConflictingCvssScoresAndStaleKevAndGuardedControls() {
        VulnerabilitySeverityEvaluator sevEval = new VulnerabilitySeverityEvaluator();
        Finding f = dummyFinding(FindingType.VULNERABILITY, Severity.HIGH, "CVE-2021-44228");
        VulnerabilityMetadataEntity nvd = new VulnerabilityMetadataEntity("CVE-2021-44228", "NVD", "CVE-2021-44228", Instant.now(), "FRESH");
        nvd.setCvssBaseScore(new BigDecimal("10.0"));
        VulnerabilityMetadataEntity osv = new VulnerabilityMetadataEntity("CVE-2021-44228", "OSV", "GHSA-1", Instant.now(), "FRESH");
        osv.setCvssBaseScore(new BigDecimal("6.5"));

        var sevRes = sevEval.evaluate(f, List.of(nvd, osv), new BigDecimal("0.25"), Instant.now());
        assertThat(sevRes.state()).isEqualTo(RiskEvidenceState.CONFLICTING);
        assertThat(sevRes.reason()).contains("Conflicting CVSS");

        ExploitationIntelligenceEvaluator expEval = new ExploitationIntelligenceEvaluator();
        IntelligenceProviderStatusEntity staleKevProv = new IntelligenceProviderStatusEntity("CISA_KEV", "KEV", "CISA");
        staleKevProv.setLastSyncSucceededAt(Instant.now().minusSeconds(15 * 86400L));
        KevCatalogEntryEntity kevEntry = new KevCatalogEntryEntity("CVE-2021-44228", "Apache", "Log4j", "RCE",
                LocalDate.now(), "desc", "patch", LocalDate.now(), "Known", null, "v1", Instant.now(), staleKevProv.getLastSyncSucceededAt());

        var expRes = expEval.evaluate(f, List.of(nvd), kevEntry, staleKevProv, null,
                new BigDecimal("0.15"), new BigDecimal("0.15"), Instant.now());
        assertThat(expRes.kevListed()).isTrue();
        assertThat(expRes.kevFactor().state()).isEqualTo(RiskEvidenceState.STALE);
        assertThat(expRes.epssFactor().state()).isEqualTo(RiskEvidenceState.UNKNOWN);

        // Guard: SecurityControlEvaluator NEVER drops KEV control weakness below 0.55 even with hardened controls
        SecurityControlEvaluator ctrlEval = new SecurityControlEvaluator();
        DeploymentEvidenceEntity netPol = new DeploymentEvidenceEntity(
                f.getOrganizationId(), f.getProjectId(), f.getScanId(), f.getSourceId(),
                "CONTROL", "svc", "k8s/netpol.yaml", 1, 1, "KubernetesNetworkPolicy",
                "control.k8s.network_policy", "present", "CONFIRMED", new BigDecimal("0.8500"), "NetworkPolicy", Instant.now());
        var ctrlRes = ctrlEval.evaluate(f, List.of(netPol), List.of(), true, new BigDecimal("0.05"));
        assertThat(ctrlRes.normalizedValue()).isGreaterThanOrEqualTo(new BigDecimal("0.55"));
    }

    @Test
    void rejectsInvalidProfileWeightsAndUnconfiguredAssetContextStaysUnknown() {
        Map<String, BigDecimal> badWeights = new java.util.HashMap<>();
        for (RiskFactorKey k : RiskFactorKey.values()) badWeights.put(k.name(), new BigDecimal("0.20"));
        assertThatThrownBy(() -> RiskProfileService.validateWeightsAndThresholds(
                badWeights, Map.of("CRITICAL", 80, "HIGH", 60, "MEDIUM", 40, "LOW", 20), new BigDecimal("30.00")))
                .isInstanceOf(BadRequestException.class);

        AssetCriticalityEvaluator assetEval = new AssetCriticalityEvaluator();
        var unconf = assetEval.evaluate(null, new BigDecimal("0.10"));
        assertThat(unconf.criticalityFactor().state()).isEqualTo(RiskEvidenceState.UNKNOWN);
        assertThat(unconf.assetCriticalityScore()).isNull();
    }

    @Test
    void aggregationExcludesAcceptedAndFalsePositivesAndDeduplicatesFingerprints() {
        RiskAggregationService agg = new RiskAggregationService();
        Finding f1 = dummyFinding(FindingType.VULNERABILITY, Severity.CRITICAL, "CVE-2021-44228");
        Finding f1Dup = dummyFinding(FindingType.VULNERABILITY, Severity.CRITICAL, "CVE-2021-44228");
        Finding fAccepted = dummyFinding(FindingType.VULNERABILITY, Severity.HIGH, "CVE-2024-0001");
        fAccepted.setStatus(FindingStatus.ACCEPTED);

        RiskDtos.ContextualRiskOutcome outHigh = new RiskDtos.ContextualRiskOutcome(
                f1.getId().toString(), "CRITICAL", "VULNERABILITY", "dcrs-v1.0", "1.0.0",
                new BigDecimal("90.00"), new BigDecimal("85.00"), new BigDecimal("95.00"),
                RiskClassification.CRITICAL, "CRITICAL", new BigDecimal("95.00"),
                false, true, new BigDecimal("0.90"), new BigDecimal("0.80"),
                List.of(), List.of(), List.of(), List.of(), List.of(), "exp");

        ProjectRiskSummaryEntity summary = agg.aggregate(
                UUID.randomUUID(), f1.getOrganizationId(), f1.getProjectId(), f1.getScanId(),
                List.of(
                        new RiskAggregationService.FindingAssessmentPair(f1, outHigh),
                        new RiskAggregationService.FindingAssessmentPair(f1Dup, outHigh),
                        new RiskAggregationService.FindingAssessmentPair(fAccepted, outHigh)
                ),
                Instant.now()
        );
        assertThat(summary.getAcceptedExcludedCount()).isEqualTo(1);
        assertThat(summary.getDuplicateGroupCount()).isEqualTo(1);
        assertThat(summary.getProjectRiskIndex()).isEqualByComparingTo("90.00");
    }

    private static Finding dummyFinding(FindingType type, Severity sev, String cve) {
        Organization org = new Organization("production-looking-org", "prod-org");
        ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
        User u = new User(org, "Dev", "dev@example.com", "hash", Role.DEVELOPER);
        ReflectionTestUtils.setField(u, "id", UUID.randomUUID());
        Project p = new Project(org, u, "production-payments", null, Environment.PRODUCTION, RepoType.ZIP, "Java");
        ReflectionTestUtils.setField(p, "id", UUID.randomUUID());
        ProjectSource s = new ProjectSource(p, u, SourceType.ZIP, "src.zip", 10L);
        ReflectionTestUtils.setField(s, "id", UUID.randomUUID());
        Scan scan = new Scan(org, p, s, u, Environment.PRODUCTION, "Default", "Vulnerabilities", "a".repeat(64));
        ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());
        Finding f = new Finding(
                org, p, scan, s.getId(), "Title", "Desc", type, sev, sev.name(),
                "trivy", "trivy", "0.77.0", "CVE", "pkg", "pom.xml", 1, 1, cve, null,
                "pkg", "1.0.0", "1.0.1", true, Instant.now(), Instant.now(),
                Environment.PRODUCTION, "ev", "fix", "[]", "note", "same-fp"
        );
        ReflectionTestUtils.setField(f, "id", UUID.randomUUID());
        return f;
    }
}

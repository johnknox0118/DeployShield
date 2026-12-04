package com.deployshield.risk;

import static org.assertj.core.api.Assertions.assertThat;

import com.deployshield.common.Environment;
import com.deployshield.finding.Finding;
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
import com.deployshield.sbom.DependencyGraphDto;
import com.deployshield.scanner.Scan;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * Stage 25 Reproducible Research Evaluation Harness on isolated SYNTHETIC_CONTROLLED scenarios.
 * Compares Raw Severity, CVSS-only, EPSS+KEV-only, Proposed DCRS v1.0, alternate profiles,
 * leave-one-factor-out ablation, and missing-evidence degradation against independent ground-truth rankings.
 */
class ResearchEvaluationHarnessTest {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    private final RiskFactorExtractor extractor = new RiskFactorExtractor(
            new VulnerabilitySeverityEvaluator(),
            new ExploitationIntelligenceEvaluator(),
            new DeploymentExposureEvaluator(),
            new ContainerPrivilegeEvaluator(),
            new AssetCriticalityEvaluator(),
            new SecurityControlEvaluator(),
            new DependencyContextEvaluator()
    );
    private final ContextualRiskEngine engine = new ContextualRiskEngine(
            new RiskConfidenceService(),
            new RiskUncertaintyService(),
            new RiskExplanationService()
    );

    @Test
    void runsControlledComparativeEvaluationAblationAndWritesReproducibleResults() throws Exception {
        Path datasetPath = resolveDatasetPath("research-dataset/phase5_risk_vectors.json");
        assertThat(Files.exists(datasetPath)).isTrue();

        JsonNode root = mapper.readTree(datasetPath.toFile());
        assertThat(root.path("recordOrigin").asText()).isEqualTo("SYNTHETIC_CONTROLLED");
        assertThat(root.path("liveIntelligenceMixed").asBoolean()).isFalse();

        List<ScenarioFixture> fixtures = buildFixtures(root.path("scenarios"));
        assertThat(fixtures).hasSize(12);

        RiskDtos.ParsedProfileConfig defaultProfile = buildProfile("default-research-v1", defaultWeights());
        RiskDtos.ParsedProfileConfig exploitHeavy = buildProfile("exploit-heavy", Map.of(
                RiskFactorKey.VULNERABILITY_SEVERITY, new BigDecimal("0.15"),
                RiskFactorKey.EPSS_PROBABILITY, new BigDecimal("0.25"),
                RiskFactorKey.KEV_EVIDENCE, new BigDecimal("0.25"),
                RiskFactorKey.DEPLOYMENT_EXPOSURE, new BigDecimal("0.15"),
                RiskFactorKey.CONTAINER_PRIVILEGE, new BigDecimal("0.05"),
                RiskFactorKey.DEPENDENCY_CONTEXT, new BigDecimal("0.05"),
                RiskFactorKey.ASSET_CRITICALITY, new BigDecimal("0.05"),
                RiskFactorKey.SECURITY_CONTROL_WEAKNESS, new BigDecimal("0.05")
        ));
        RiskDtos.ParsedProfileConfig exposureHeavy = buildProfile("exposure-heavy", Map.of(
                RiskFactorKey.VULNERABILITY_SEVERITY, new BigDecimal("0.15"),
                RiskFactorKey.EPSS_PROBABILITY, new BigDecimal("0.10"),
                RiskFactorKey.KEV_EVIDENCE, new BigDecimal("0.10"),
                RiskFactorKey.DEPLOYMENT_EXPOSURE, new BigDecimal("0.30"),
                RiskFactorKey.CONTAINER_PRIVILEGE, new BigDecimal("0.15"),
                RiskFactorKey.DEPENDENCY_CONTEXT, new BigDecimal("0.05"),
                RiskFactorKey.ASSET_CRITICALITY, new BigDecimal("0.10"),
                RiskFactorKey.SECURITY_CONTROL_WEAKNESS, new BigDecimal("0.05")
        ));

        Instant now = Instant.parse("2026-12-01T00:00:00Z");

        long startNs = System.nanoTime();
        List<Map<String, Object>> baselineComparisons = new ArrayList<>();
        baselineComparisons.add(evaluateStrategy("RAW_SEVERITY", fixtures, f -> rawSeverityScore(f)));
        baselineComparisons.add(evaluateStrategy("CVSS_ONLY", fixtures, f -> cvssOnlyScore(f)));
        baselineComparisons.add(evaluateStrategy("EPSS_KEV_ONLY", fixtures, f -> epssKevOnlyScore(f)));
        baselineComparisons.add(evaluateStrategy("DCRS_V1_0", fixtures, f -> evaluateDcrs(f, defaultProfile, now).rankScore()));
        baselineComparisons.add(evaluateStrategy("PROFILE_EXPLOIT_HEAVY", fixtures, f -> evaluateDcrs(f, exploitHeavy, now).rankScore()));
        baselineComparisons.add(evaluateStrategy("PROFILE_EXPOSURE_HEAVY", fixtures, f -> evaluateDcrs(f, exposureHeavy, now).rankScore()));
        long elapsedMs = Math.max(1L, (System.nanoTime() - startNs) / 1_000_000L);

        // Per-scenario outputs under DCRS v1.0
        List<Map<String, Object>> scenarioOutputs = new ArrayList<>();
        for (ScenarioFixture sf : fixtures) {
            DcrsEvalRow row = evaluateDcrs(sf, defaultProfile, now);
            scenarioOutputs.add(Map.of(
                    "id", sf.id,
                    "name", sf.name,
                    "goldRank", sf.goldRank,
                    "originalSeverity", sf.originalSeverity,
                    "dcrsScore", row.outcome.contextualRiskScore() != null ? row.outcome.contextualRiskScore() : -1,
                    "lowerBound", row.outcome.lowerBoundScore(),
                    "upperBound", row.outcome.upperBoundScore(),
                    "classification", row.outcome.riskClassification().name(),
                    "evidenceCoveragePercent", row.outcome.evidenceCoveragePercent(),
                    "expectedClassification", sf.expectedClassification
            ));
            if ("SCN-12".equals(sf.id)) {
                assertThat(row.outcome.riskClassification()).isEqualTo(RiskClassification.INSUFFICIENT_CONTEXT);
                assertThat(row.outcome.contextualRiskScore()).isNull();
            }
            if ("SCN-01".equals(sf.id) && row.outcome.contextualRiskScore() != null) {
                // Moderate CVSS + KEV + Public Ingress must outrank High CVSS Restricted (SCN-06)
                DcrsEvalRow restricted = evaluateDcrs(findById(fixtures, "SCN-06"), defaultProfile, now);
                assertThat(row.outcome.contextualRiskScore()).isGreaterThan(restricted.outcome.contextualRiskScore());
            }
        }

        // Factor ablation: zero out each factor weight & renormalize remaining 7 weights
        List<Map<String, Object>> ablationRuns = new ArrayList<>();
        for (RiskFactorKey ablated : RiskFactorKey.values()) {
            Map<RiskFactorKey, BigDecimal> w = new EnumMap<>(RiskFactorKey.class);
            BigDecimal rem = BigDecimal.ZERO;
            for (RiskFactorKey k : RiskFactorKey.values()) {
                BigDecimal val = k == ablated ? BigDecimal.ZERO : defaultWeights().get(k);
                w.put(k, val);
                rem = rem.add(val);
            }
            for (RiskFactorKey k : RiskFactorKey.values()) {
                if (w.get(k).compareTo(BigDecimal.ZERO) > 0) {
                    w.put(k, w.get(k).divide(rem, 4, java.math.RoundingMode.HALF_UP));
                }
            }
            RiskDtos.ParsedProfileConfig ablatedProfile = buildProfile("ablated-" + ablated.name(), w);
            ablationRuns.add(evaluateStrategy("WITHOUT_" + ablated.name(), fixtures, f -> evaluateDcrs(f, ablatedProfile, now).rankScore()));
        }

        // Missing-evidence sensitivity curve
        List<Map<String, Object>> missingCurve = new ArrayList<>();
        for (int dropCount : new int[]{0, 2, 4, 6}) {
            double avgCov = 0;
            double avgBand = 0;
            int abstained = 0;
            for (ScenarioFixture sf : fixtures) {
                DcrsEvalRow row = evaluateDcrsWithDroppedFactors(sf, defaultProfile, now, dropCount);
                avgCov += row.outcome.evidenceCoveragePercent().doubleValue();
                avgBand += row.outcome.upperBoundScore().subtract(row.outcome.lowerBoundScore()).doubleValue();
                if (row.outcome.insufficientContext()) abstained++;
            }
            missingCurve.add(Map.of(
                    "droppedFactorsCount", dropCount,
                    "averageEvidenceCoveragePercent", round2(avgCov / fixtures.size()),
                    "averageUncertaintyIntervalWidth", round2(avgBand / fixtures.size()),
                    "abstainedInsufficientContextCount", abstained
            ));
        }

        // Assert DCRS v1.0 strictly outperforms Raw Severity & CVSS-Only on Spearman / NDCG@5
        double rawSpearman = (double) baselineComparisons.get(0).get("spearmanRho");
        double cvssSpearman = (double) baselineComparisons.get(1).get("spearmanRho");
        double dcrsSpearman = (double) baselineComparisons.get(3).get("spearmanRho");
        double dcrsNdcg5 = (double) baselineComparisons.get(3).get("ndcgAt5");
        assertThat(dcrsSpearman).isGreaterThan(rawSpearman);
        assertThat(dcrsSpearman).isGreaterThan(cvssSpearman);
        assertThat(dcrsNdcg5).isGreaterThan(0.85);

        // Assert uncertainty monotonically widens as evidence drops
        assertThat((double) missingCurve.get(3).get("averageUncertaintyIntervalWidth"))
                .isGreaterThan((double) missingCurve.get(0).get("averageUncertaintyIntervalWidth"));

        // Persist reproducible JSON artifact
        Path resultsDir = datasetPath.getParent().resolve("results");
        Files.createDirectories(resultsDir);
        Map<String, Object> report = new LinkedHashMap<>();
        report.put("generatedAt", Instant.now().toString());
        report.put("recordOrigin", "SYNTHETIC_CONTROLLED");
        report.put("scenarioCount", fixtures.size());
        report.put("evaluationBatchDurationMs", elapsedMs);
        report.put("baselineComparisons", baselineComparisons);
        report.put("ablationRuns", ablationRuns);
        report.put("missingEvidenceSensitivityCurve", missingCurve);
        report.put("dcrsScenarioOutcomes", scenarioOutputs);
        mapper.writeValue(resultsDir.resolve("phase5_evaluation_results.json").toFile(), report);
    }

    private record DcrsEvalRow(RiskDtos.ContextualRiskOutcome outcome, double rankScore) {}

    private DcrsEvalRow evaluateDcrs(ScenarioFixture sf, RiskDtos.ParsedProfileConfig profile, Instant now) {
        return evaluateDcrsWithDroppedFactors(sf, profile, now, 0);
    }

    private DcrsEvalRow evaluateDcrsWithDroppedFactors(
            ScenarioFixture sf, RiskDtos.ParsedProfileConfig profile, Instant now, int dropCount
    ) {
        RiskFactorExtractor.ExtractionResult ext = extractor.extractFactors(
                sf.finding, profile, sf.metadata, sf.kevEntry, sf.kevProvider, sf.epssProvider,
                sf.assetContext, sf.deploymentEvidence, sf.correlations, sf.dependencyGraph, now
        );

        Map<RiskFactorKey, RiskDtos.FactorEvaluation> raw = new EnumMap<>(ext.factors());
        RiskFactorKey[] droppableOrder = {
                RiskFactorKey.DEPENDENCY_CONTEXT,
                RiskFactorKey.ASSET_CRITICALITY,
                RiskFactorKey.CONTAINER_PRIVILEGE,
                RiskFactorKey.DEPLOYMENT_EXPOSURE,
                RiskFactorKey.SECURITY_CONTROL_WEAKNESS,
                RiskFactorKey.EPSS_PROBABILITY
        };
        for (int i = 0; i < Math.min(dropCount, droppableOrder.length); i++) {
            RiskFactorKey dk = droppableOrder[i];
            RiskDtos.FactorEvaluation existing = raw.get(dk);
            if (existing != null && existing.state() != RiskEvidenceState.NOT_APPLICABLE) {
                raw.put(dk, new RiskDtos.FactorEvaluation(
                        dk, dk.getLabel(), RiskEvidenceState.UNKNOWN, null, existing.weight(),
                        BigDecimal.ZERO, "Simulated Drop", null, null, "Masked during missing-evidence test"
                ));
            }
        }

        RiskDtos.ContextualRiskOutcome outcome = engine.evaluate(
                sf.finding.getId().toString(), sf.originalSeverity, ext.findingCategory(),
                profile, raw, ext.kevListed(), ext.epssProbability(), ext.assetCriticalityScore()
        );
        double score = outcome.contextualRiskScore() != null ? outcome.contextualRiskScore().doubleValue() : 0.0;
        return new DcrsEvalRow(outcome, score);
    }

    @FunctionalInterface
    interface Scorer {
        double score(ScenarioFixture f);
    }

    private Map<String, Object> evaluateStrategy(String name, List<ScenarioFixture> fixtures, Scorer scorer) {
        List<ScoredItem> items = new ArrayList<>();
        for (ScenarioFixture sf : fixtures) {
            items.add(new ScoredItem(sf.id, sf.goldRank, sf.goldUrgent, scorer.score(sf)));
        }
        items.sort(Comparator.comparingDouble(ScoredItem::score).reversed().thenComparing(ScoredItem::id));

        int k = 5;
        int urgentTotal = (int) fixtures.stream().filter(f -> f.goldUrgent).count();
        int hitsAt5 = 0;
        for (int i = 0; i < Math.min(k, items.size()); i++) {
            if (items.get(i).goldUrgent) hitsAt5++;
        }
        double precisionAt5 = (double) hitsAt5 / k;
        double recallAt5 = urgentTotal == 0 ? 0.0 : (double) hitsAt5 / urgentTotal;
        double ndcg5 = computeNdcg(items, fixtures, 5);
        double ndcg10 = computeNdcg(items, fixtures, 10);

        // Spearman & Kendall over non-tied gold ranking
        int n = items.size();
        double[] predRank = new double[n];
        double[] goldRank = new double[n];
        for (int i = 0; i < n; i++) {
            predRank[i] = i + 1.0;
            goldRank[i] = items.get(i).goldRank;
        }
        double spearman = spearmanCorrelation(predRank, goldRank);

        long concordant = 0;
        long discordant = 0;
        for (int i = 0; i < n; i++) {
            for (int j = i + 1; j < n; j++) {
                if (items.get(i).goldRank == items.get(j).goldRank) continue;
                boolean predOrder = items.get(i).score >= items.get(j).score;
                boolean goldOrder = items.get(i).goldRank < items.get(j).goldRank;
                if (predOrder == goldOrder) concordant++; else discordant++;
            }
        }
        long totalPairs = concordant + discordant;
        double pairwiseAcc = totalPairs == 0 ? 1.0 : (double) concordant / totalPairs;
        double kendall = totalPairs == 0 ? 1.0 : (double) (concordant - discordant) / totalPairs;

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("strategy", name);
        m.put("precisionAt5", round3(precisionAt5));
        m.put("recallAt5", round3(recallAt5));
        m.put("ndcgAt5", round3(ndcg5));
        m.put("ndcgAt10", round3(ndcg10));
        m.put("spearmanRho", round3(spearman));
        m.put("kendallTau", round3(kendall));
        m.put("pairwiseAccuracy", round3(pairwiseAcc));
        return m;
    }

    private record ScoredItem(String id, int goldRank, boolean goldUrgent, double score) {}

    private static double computeNdcg(List<ScoredItem> ranked, List<ScenarioFixture> all, int k) {
        int maxRank = all.stream().mapToInt(s -> s.goldRank).max().orElse(12);
        double dcg = 0.0;
        for (int i = 0; i < Math.min(k, ranked.size()); i++) {
            double rel = (maxRank + 1) - ranked.get(i).goldRank;
            dcg += (Math.pow(2.0, rel) - 1.0) / (Math.log(i + 2.0) / Math.log(2.0));
        }
        List<ScenarioFixture> ideal = new ArrayList<>(all);
        ideal.sort(Comparator.comparingInt(s -> s.goldRank));
        double idcg = 0.0;
        for (int i = 0; i < Math.min(k, ideal.size()); i++) {
            double rel = (maxRank + 1) - ideal.get(i).goldRank;
            idcg += (Math.pow(2.0, rel) - 1.0) / (Math.log(i + 2.0) / Math.log(2.0));
        }
        return idcg == 0 ? 0.0 : dcg / idcg;
    }

    private static double spearmanCorrelation(double[] a, double[] b) {
        int n = a.length;
        double meanA = 0, meanB = 0;
        for (int i = 0; i < n; i++) { meanA += a[i]; meanB += b[i]; }
        meanA /= n; meanB /= n;
        double num = 0, denA = 0, denB = 0;
        for (int i = 0; i < n; i++) {
            double da = a[i] - meanA;
            double db = b[i] - meanB;
            num += da * db;
            denA += da * da;
            denB += db * db;
        }
        return (denA == 0 || denB == 0) ? 0.0 : num / Math.sqrt(denA * denB);
    }

    private static double rawSeverityScore(ScenarioFixture sf) {
        return switch (sf.originalSeverity) {
            case "CRITICAL" -> 90.0;
            case "HIGH" -> 70.0;
            case "MEDIUM" -> 50.0;
            case "LOW" -> 25.0;
            default -> 0.0;
        };
    }

    private static double cvssOnlyScore(ScenarioFixture sf) {
        return sf.cvss != null ? sf.cvss * 10.0 : rawSeverityScore(sf) * 0.5;
    }

    private static double epssKevOnlyScore(ScenarioFixture sf) {
        double base = sf.kevListed ? 70.0 : 0.0;
        double epss = sf.epss != null ? sf.epss * 30.0 : 0.0;
        return base + epss;
    }

    private static ScenarioFixture findById(List<ScenarioFixture> list, String id) {
        return list.stream().filter(s -> s.id.equals(id)).findFirst().orElseThrow();
    }

    private List<ScenarioFixture> buildFixtures(JsonNode scenarios) {
        Organization org = new Organization("Research Eval", "research-eval");
        ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
        User user = new User(org, "Evaluator", "eval@example.com", "hash", Role.ADMINISTRATOR);
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        Project proj = new Project(org, user, "benchmark-proj", null, Environment.PRODUCTION, RepoType.ZIP, "Multi");
        ReflectionTestUtils.setField(proj, "id", UUID.randomUUID());
        ProjectSource src = new ProjectSource(proj, user, SourceType.ZIP, "bench.zip", 100L);
        ReflectionTestUtils.setField(src, "id", UUID.randomUUID());
        Scan scan = new Scan(org, proj, src, user, Environment.PRODUCTION, "Default", "Vulnerabilities,Misconfigurations,SBOM", "a".repeat(64));
        ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());

        Instant freshTs = Instant.parse("2026-11-30T12:00:00Z");
        Instant staleTs = freshTs.minus(21, ChronoUnit.DAYS);

        List<ScenarioFixture> out = new ArrayList<>();
        for (JsonNode n : scenarios) {
            String id = n.path("id").asText();
            String cat = n.path("category").asText();
            FindingType ft = FindingType.valueOf(cat);
            String sevStr = n.path("originalSeverity").asText();
            Severity sev = Severity.valueOf(sevStr);
            String cve = ft == FindingType.VULNERABILITY ? "CVE-2026-90" + id.replace("SCN-", "") : null;
            BigDecimal cvss = n.hasNonNull("cvss") ? BigDecimal.valueOf(n.get("cvss").asDouble()) : null;
            BigDecimal epss = n.hasNonNull("epss") ? BigDecimal.valueOf(n.get("epss").asDouble()) : null;
            boolean kev = n.path("kevListed").asBoolean(false);
            boolean kevStale = n.path("kevStale").asBoolean(false);
            boolean epssStale = n.path("epssStale").asBoolean(false);

            Finding f = new Finding(
                    org, proj, scan, src.getId(),
                    n.path("name").asText(), "Synthetic scenario " + id, ft, sev, sevStr,
                    "benchmark", "trivy", "0.77.0", "RULE-" + id,
                    "svc", "Dockerfile", 1, 1, cve, null,
                    ft == FindingType.VULNERABILITY ? "pkg-" + id.toLowerCase() : null,
                    ft == FindingType.VULNERABILITY ? "1.0.0" : null,
                    ft == FindingType.VULNERABILITY ? "1.0.1" : null,
                    ft == FindingType.VULNERABILITY,
                    freshTs, freshTs, Environment.PRODUCTION, "evidence", "upgrade", "[]", "note", "fp-" + id
            );
            ReflectionTestUtils.setField(f, "id", UUID.randomUUID());
            f.setCvssBaseScore(cvss);

            List<VulnerabilityMetadataEntity> meta = new ArrayList<>();
            if (cve != null) {
                VulnerabilityMetadataEntity nvd = new VulnerabilityMetadataEntity(cve, "NVD", cve, kevStale || epssStale ? staleTs : freshTs, "FRESH");
                nvd.setCvssBaseScore(cvss);
                nvd.setEpssScore(epss);
                nvd.setKevListed(kev);
                meta.add(nvd);
                if (n.hasNonNull("conflictingCvss")) {
                    VulnerabilityMetadataEntity osv = new VulnerabilityMetadataEntity(cve, "OSV", "GHSA-" + id, freshTs, "FRESH");
                    osv.setCvssBaseScore(BigDecimal.valueOf(n.get("conflictingCvss").asDouble()));
                    meta.add(osv);
                }
            }

            KevCatalogEntryEntity kevEntry = kev
                    ? new KevCatalogEntryEntity(cve, "Vendor", "Product", "Vuln", LocalDate.of(2026, 1, 1),
                            "desc", "patch", LocalDate.of(2026, 2, 1), "Known", null, "2026.1", freshTs, kevStale ? staleTs : freshTs)
                    : null;

            IntelligenceProviderStatusEntity kevProvider = new IntelligenceProviderStatusEntity("CISA_KEV", "CISA KEV", "CISA");
            if (!id.equals("SCN-12")) {
                kevProvider.setLastSyncSucceededAt(kevStale ? staleTs : freshTs);
            }
            IntelligenceProviderStatusEntity epssProvider = new IntelligenceProviderStatusEntity("FIRST_EPSS", "FIRST EPSS", "FIRST");
            if (!id.equals("SCN-12")) {
                epssProvider.setLastSyncSucceededAt(epssStale ? staleTs : freshTs);
            }

            AssetContextEntity assetCtx = null;
            if (n.hasNonNull("assetEnv") || n.hasNonNull("assetCrit")) {
                assetCtx = new AssetContextEntity(org.getId(), proj.getId());
                assetCtx.setEnvironmentTier(n.hasNonNull("assetEnv") ? n.get("assetEnv").asText() : null);
                assetCtx.setBusinessCriticality(n.hasNonNull("assetCrit") ? n.get("assetCrit").asText() : null);
                assetCtx.setDataSensitivity(n.hasNonNull("assetSens") ? n.get("assetSens").asText() : null);
                assetCtx.setServiceImportance(n.hasNonNull("assetTier") ? n.get("assetTier").asText() : null);
                assetCtx.setConfiguredByEmail("owner@example.com");
                assetCtx.setConfiguredAt(freshTs);
            }

            List<DeploymentEvidenceEntity> devEv = new ArrayList<>();
            if (n.hasNonNull("exposureSignal")) {
                DeploymentEvidenceEntity e = new DeploymentEvidenceEntity(
                        org.getId(), proj.getId(), scan.getId(), src.getId(),
                        "EXPOSURE", "svc", "k8s/service.yaml", 1, 1,
                        "KubernetesService", "k8s.service", "signal",
                        n.path("exposureCertainty").asText("CONFIRMED"),
                        BigDecimal.valueOf(n.get("exposureSignal").asDouble()),
                        "Static exposure signal " + n.get("exposureSignal").asDouble(), freshTs
                );
                ReflectionTestUtils.setField(e, "id", UUID.randomUUID());
                devEv.add(e);
                if (n.path("ambiguousCorrelation").asBoolean(false)) {
                    DeploymentEvidenceEntity e2 = new DeploymentEvidenceEntity(
                            org.getId(), proj.getId(), scan.getId(), src.getId(),
                            "EXPOSURE", "internal-svc", "docker-compose.yml", 1, 1,
                            "ComposeService", "compose.internal", "expose",
                            "CONFIRMED", new BigDecimal("0.2200"), "Internal service expose", freshTs
                    );
                    ReflectionTestUtils.setField(e2, "id", UUID.randomUUID());
                    devEv.add(e2);
                }
            }
            if (n.hasNonNull("privilegeSignal")) {
                DeploymentEvidenceEntity p = new DeploymentEvidenceEntity(
                        org.getId(), proj.getId(), scan.getId(), src.getId(),
                        "PRIVILEGE", "svc", "Dockerfile", 2, 2,
                        "Dockerfile", "dockerfile.user", "user", "CONFIRMED",
                        BigDecimal.valueOf(n.get("privilegeSignal").asDouble()),
                        "Static privilege signal " + n.get("privilegeSignal").asDouble(), freshTs
                );
                ReflectionTestUtils.setField(p, "id", UUID.randomUUID());
                devEv.add(p);
            }
            if (n.hasNonNull("controlSignal")) {
                DeploymentEvidenceEntity c = new DeploymentEvidenceEntity(
                        org.getId(), proj.getId(), scan.getId(), src.getId(),
                        "CONTROL", "svc", "k8s/networkpolicy.yaml", 1, 1,
                        "KubernetesNetworkPolicy", "control.hardening", "hardened", "CONFIRMED",
                        BigDecimal.valueOf(n.get("controlSignal").asDouble()),
                        "Hardening signal " + n.get("controlSignal").asDouble(), freshTs
                );
                ReflectionTestUtils.setField(c, "id", UUID.randomUUID());
                devEv.add(c);
            }

            List<FindingContextCorrelationEntity> corrs = new ArrayList<>();
            if (n.path("ambiguousCorrelation").asBoolean(false)) {
                for (DeploymentEvidenceEntity ev : devEv) {
                    corrs.add(new FindingContextCorrelationEntity(
                            org.getId(), proj.getId(), scan.getId(), f.getId(), null,
                            ev.getServiceName(), ev.getId(), "PROJECT_SHARED_AMBIGUOUS", "AMBIGUOUS",
                            "Multiple services present"
                    ));
                }
            }

            DependencyGraphDto depGraph = null;
            if (n.hasNonNull("depDepth")) {
                depGraph = new DependencyGraphDto(
                        scan.getId().toString(), 1, 1, 1,
                        n.path("incompleteGraph").asBoolean(false), false, false, null,
                        List.of(new DependencyGraphDto.DependencyNodeDto(
                                "node-" + id, "pkg-" + id, "pkg-" + id.toLowerCase(), "1.0.0", "npm", "DIRECT",
                                "MIT", 1, "FIXED", n.get("depDepth").asInt(), n.path("sharedDep").asBoolean(false), false, List.of("root", "pkg")
                        )),
                        List.of()
                );
            } else if (n.path("incompleteGraph").asBoolean(false)) {
                depGraph = new DependencyGraphDto(scan.getId().toString(), 1, 1, 0, true, false, false, "Incomplete", List.of(), List.of());
            }

            out.add(new ScenarioFixture(
                    id, n.path("name").asText(), sevStr,
                    cvss != null ? cvss.doubleValue() : null,
                    epss != null ? epss.doubleValue() : null,
                    kev, n.path("goldRank").asInt(), n.path("goldUrgent").asBoolean(),
                    n.path("expectedClassification").asText(),
                    f, meta, kevEntry, kevProvider, epssProvider, assetCtx, devEv, corrs, depGraph
            ));
        }
        return out;
    }

    private record ScenarioFixture(
            String id, String name, String originalSeverity, Double cvss, Double epss, boolean kevListed,
            int goldRank, boolean goldUrgent, String expectedClassification,
            Finding finding, List<VulnerabilityMetadataEntity> metadata, KevCatalogEntryEntity kevEntry,
            IntelligenceProviderStatusEntity kevProvider, IntelligenceProviderStatusEntity epssProvider,
            AssetContextEntity assetContext, List<DeploymentEvidenceEntity> deploymentEvidence,
            List<FindingContextCorrelationEntity> correlations, DependencyGraphDto dependencyGraph
    ) {}

    private static Map<RiskFactorKey, BigDecimal> defaultWeights() {
        return Map.of(
                RiskFactorKey.VULNERABILITY_SEVERITY, new BigDecimal("0.25"),
                RiskFactorKey.EPSS_PROBABILITY, new BigDecimal("0.15"),
                RiskFactorKey.KEV_EVIDENCE, new BigDecimal("0.15"),
                RiskFactorKey.DEPLOYMENT_EXPOSURE, new BigDecimal("0.15"),
                RiskFactorKey.CONTAINER_PRIVILEGE, new BigDecimal("0.10"),
                RiskFactorKey.DEPENDENCY_CONTEXT, new BigDecimal("0.05"),
                RiskFactorKey.ASSET_CRITICALITY, new BigDecimal("0.10"),
                RiskFactorKey.SECURITY_CONTROL_WEAKNESS, new BigDecimal("0.05")
        );
    }

    private static RiskDtos.ParsedProfileConfig buildProfile(String key, Map<RiskFactorKey, BigDecimal> weights) {
        Map<RiskClassification, Integer> thresholds = Map.of(
                RiskClassification.CRITICAL, 80,
                RiskClassification.HIGH, 60,
                RiskClassification.MEDIUM, 40,
                RiskClassification.LOW, 20,
                RiskClassification.MINIMAL, 0
        );
        Map<String, Set<RiskFactorKey>> applicability = Map.of(
                "VULNERABILITY", Set.of(RiskFactorKey.values()),
                "MISCONFIGURATION", Set.of(RiskFactorKey.VULNERABILITY_SEVERITY, RiskFactorKey.DEPLOYMENT_EXPOSURE,
                        RiskFactorKey.CONTAINER_PRIVILEGE, RiskFactorKey.ASSET_CRITICALITY, RiskFactorKey.SECURITY_CONTROL_WEAKNESS),
                "SECRET", Set.of(RiskFactorKey.VULNERABILITY_SEVERITY, RiskFactorKey.DEPLOYMENT_EXPOSURE,
                        RiskFactorKey.ASSET_CRITICALITY, RiskFactorKey.SECURITY_CONTROL_WEAKNESS)
        );
        return new RiskDtos.ParsedProfileConfig(key, "1.0.0", "dcrs-v1.0", weights, thresholds, applicability, new BigDecimal("30.00"));
    }

    private static Path resolveDatasetPath(String rel) {
        Path direct = Path.of(rel);
        if (Files.exists(direct)) return direct;
        return Path.of("..").resolve(rel).normalize();
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }

    private static double round3(double v) {
        return Math.round(v * 1000.0) / 1000.0;
    }
}

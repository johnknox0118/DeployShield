package com.deployshield.remediation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import com.deployshield.common.Environment;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.Severity;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.RepoType;
import com.deployshield.project.SourceType;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import com.deployshield.risk.RiskClassification;
import com.deployshield.sbom.DependencyGraphDto;
import com.deployshield.sbom.DependencyType;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * Controlled reproducibility and baseline-comparison evaluation harness for Phase 7
 * intelligent remediation, applicability faithfulness, conflict resolution, and prioritization.
 */
class RemediationResearchEvaluationTest {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    private record ScoredItem(
            String key,
            Finding finding,
            FindingRiskAssessmentEntity risk,
            CandidateRecommendation candidate,
            RemediationRecommendationEntity entity,
            double expectedGrade,
            double projectedDelta
    ) {
    }

    @Test
    void runsControlledRemediationEvaluationAndComparesFiveBaselines() throws Exception {
        Path datasetPath = resolveRepoPath("research-dataset/phase7_remediation_vectors.json");
        assertThat(Files.exists(datasetPath)).isTrue();
        JsonNode root = mapper.readTree(datasetPath.toFile());
        assertThat(root.path("recordOrigin").asText()).isEqualTo("SYNTHETIC_CONTROLLED");
        assertThat(root.path("liveIntelligenceMixed").asBoolean()).isFalse();

        RemediationKnowledgeBaseService kb = new RemediationKnowledgeBaseService(
                mock(RemediationRuleRepository.class),
                mock(RemediationRuleVersionRepository.class),
                mapper);
        VulnerabilityRemediationProvider vulnProvider = new VulnerabilityRemediationProvider(
                kb, new DependencyRemediationProvider());
        ConfigurationRemediationProvider configProvider = new ConfigurationRemediationProvider(kb);
        SecretRemediationProvider secretProvider = new SecretRemediationProvider(kb);
        RemediationPriorityService priorityService = new RemediationPriorityService();
        RemediationConflictService conflictService = new RemediationConflictService();

        int totalItems = 0;
        int matchedRuleCode = 0;
        int matchedApplicability = 0;
        int fixVersionMatched = 0;
        int fixVersionTotal = 0;
        int expectedConflicts = 0;
        int detectedConflicts = 0;
        int invariantViolations = 0;

        int preferredPairsTotal = 0;
        Map<String, Integer> pairwiseCorrect = new LinkedHashMap<>();
        List<String> strategies = List.of(
                "RAW_SEVERITY_FIRST",
                "CVSS_FIRST",
                "KEV_PRIORITY_FIRST",
                "CONTEXTUAL_RISK_FIRST",
                "PROPOSED_CONTEXTUAL_REMEDIATION_PRIORITY"
        );
        for (String s : strategies) pairwiseCorrect.put(s, 0);

        List<ScoredItem> globalPool = new ArrayList<>();
        List<Map<String, Object>> scenarioSummaries = new ArrayList<>();
        long t0 = System.nanoTime();

        Instant now = Instant.now();
        for (JsonNode sc : root.path("scenarios")) {
            String scId = sc.path("id").asText();
            Organization org = new Organization("Eval Org", "eval-" + scId.toLowerCase());
            ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
            User owner = new User(org, "Eval User", "eval@example.test", "hash", Role.DEVELOPER);
            ReflectionTestUtils.setField(owner, "id", UUID.randomUUID());
            Project proj = new Project(org, owner, "proj-" + scId, "Eval", Environment.PRODUCTION, RepoType.ZIP, "Docker");
            ReflectionTestUtils.setField(proj, "id", UUID.randomUUID());
            ProjectSource source = new ProjectSource(proj, owner, SourceType.ZIP, scId + ".zip", 1024L);
            ReflectionTestUtils.setField(source, "id", UUID.randomUUID());
            Scan scan = new Scan(org, proj, source, owner, Environment.PRODUCTION, "default", "Vulnerabilities,Misconfigurations,Secrets,SBOM", "a".repeat(64));
            ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());
            scan.transitionTo(ScanLifecycleState.COMPLETED);

            Map<String, ScoredItem> byKey = new LinkedHashMap<>();
            List<RemediationRecommendationEntity> scenarioEntities = new ArrayList<>();

            for (JsonNode fn : sc.path("findings")) {
                totalItems++;
                String key = fn.path("key").asText();
                FindingType type = FindingType.valueOf(fn.path("type").asText());
                Severity sev = Severity.valueOf(fn.path("severity").asText());
                String title = fn.path("title").asText(fn.path("packageName").asText("Finding"));
                String filePath = fn.has("filePath") && !fn.get("filePath").isNull() ? fn.get("filePath").asText() : null;
                String pkg = fn.hasNonNull("packageName") ? fn.get("packageName").asText() : null;
                String instVer = fn.hasNonNull("packageName") ? fn.path("installedVersion").asText("1.0") : null;
                String fixVer = fn.hasNonNull("fixedVersion") ? fn.get("fixedVersion").asText() : null;
                boolean fixAvail = fn.path("fixAvailable").asBoolean(false);
                String ruleId = fn.hasNonNull("ruleId") ? fn.get("ruleId").asText() : null;

                Finding f = new Finding(
                        org, proj, scan, source.getId(), title, title, type, sev, sev.name(),
                        "trivy", "Trivy", "0.77.0", ruleId, pkg != null ? pkg : filePath, filePath,
                        1, 1, fn.hasNonNull("cve") ? fn.get("cve").asText() : null, null,
                        pkg, instVer, fixVer, fixAvail, now, now, Environment.PRODUCTION,
                        title, "Review remediation guidance", "[]", "Controlled eval",
                        "fp-" + scId + "-" + key);
                ReflectionTestUtils.setField(f, "id", UUID.randomUUID());
                if (fn.hasNonNull("cvss")) {
                    f.setCvssBaseScore(BigDecimal.valueOf(fn.get("cvss").asDouble()));
                }

                BigDecimal dcrs = fn.hasNonNull("baselineDcrs") ? BigDecimal.valueOf(fn.get("baselineDcrs").asDouble()) : BigDecimal.valueOf(50.0);
                FindingRiskAssessmentEntity risk = new FindingRiskAssessmentEntity(
                        UUID.randomUUID(), org.getId(), proj.getId(), scan.getId(), f.getId(),
                        "dcrs-v1.0", "balanced-v1.0", now, now, now,
                        sev.name(), type.name(), dcrs, dcrs.subtract(BigDecimal.valueOf(5)),
                        dcrs.add(BigDecimal.valueOf(5)), RiskClassification.HIGH, "60-80",
                        BigDecimal.valueOf(80.0), false, fn.path("kevListed").asBoolean(false),
                        null, null, "[]", "[]", "[]", "[]", "[]", "Eval risk");

                CandidateRecommendation cand;
                if (type == FindingType.VULNERABILITY) {
                    SbomComponent comp = new SbomComponent(
                            proj, scan, pkg != null ? pkg : "pkg", instVer != null ? instVer : "1.0",
                            "maven", DependencyType.valueOf(fn.path("dependencyType").asText("DIRECT")),
                            "Apache-2.0", 1, fixAvail ? "FIXED" : "NOT_FIXED",
                            fn.hasNonNull("parentPackage") ? fn.get("parentPackage").asText() : null);
                    DependencyGraphDto depGraph = buildDepGraph(fn);
                    cand = vulnProvider.buildCandidate(f, risk, comp, depGraph, "Trivy offline advisory");
                } else if (type == FindingType.SECRET) {
                    cand = secretProvider.buildCandidate(f, risk);
                } else {
                    String content = loadFixtureFile(sc, filePath);
                    cand = configProvider.buildCandidate(f, risk, content);
                }

                if (fn.hasNonNull("forcedActionType")) {
                    cand = overrideAction(cand, RemediationActionType.valueOf(fn.get("forcedActionType").asText()));
                }

                double projectedDelta = fn.path("projectedDelta").asDouble(0.0);
                var po = priorityService.evaluateCandidate(cand, BigDecimal.valueOf(projectedDelta), 1);

                RemediationRecommendationEntity ent = toEntity(org.getId(), proj.getId(), scan.getId(), UUID.randomUUID(), cand, po, now);

                if (cand.ruleCode().equals(fn.path("expectedRuleCode").asText())) matchedRuleCode++;
                if (cand.applicabilityStatus().name().equals(fn.path("expectedApplicability").asText())) matchedApplicability++;

                if (type == FindingType.VULNERABILITY) {
                    fixVersionTotal++;
                    String expectedFix = fn.hasNonNull("fixedVersion") ? fn.get("fixedVersion").asText() : null;
                    if (expectedFix == null && !cand.fixAvailable() && cand.fixedVersion() == null) {
                        fixVersionMatched++;
                    } else if (expectedFix != null && expectedFix.equals(cand.fixedVersion())) {
                        fixVersionMatched++;
                    }
                    if (fn.path("mustDisallowFabricatedFix").asBoolean(false)
                            && (cand.fixAvailable() || cand.fixedVersion() != null)) {
                        invariantViolations++;
                    }
                }
                if (fn.path("mustBeManualReview").asBoolean(false) && !cand.manualReviewRequired()) {
                    invariantViolations++;
                }
                if (fn.hasNonNull("mustRedactToken")) {
                    String tok = fn.get("mustRedactToken").asText();
                    if ((cand.title() != null && cand.title().contains(tok))
                            || (cand.description() != null && cand.description().contains(tok))
                            || (cand.correctiveAction() != null && cand.correctiveAction().contains(tok))) {
                        invariantViolations++;
                    }
                }

                ScoredItem si = new ScoredItem(key, f, risk, cand, ent, fn.path("relevanceGrade").asDouble(1.0), projectedDelta);
                byKey.put(key, si);
                globalPool.add(si);
                scenarioEntities.add(ent);
            }

            if (sc.has("expectedPreferredPair") && sc.get("expectedPreferredPair").size() == 2) {
                preferredPairsTotal++;
                ScoredItem winner = byKey.get(sc.get("expectedPreferredPair").get(0).asText());
                ScoredItem loser = byKey.get(sc.get("expectedPreferredPair").get(1).asText());
                for (String strat : strategies) {
                    if (scoreByStrategy(strat, winner) > scoreByStrategy(strat, loser)) {
                        pairwiseCorrect.put(strat, pairwiseCorrect.get(strat) + 1);
                    }
                }
            }

            List<RemediationActionDependencyEntity> deps = conflictService.buildDependencies(
                    org.getId(), proj.getId(), scan.getId(), scenarioEntities, now);
            for (JsonNode cp : sc.path("expectedConflictPairs")) {
                expectedConflicts++;
                UUID aId = byKey.get(cp.get(0).asText()).entity().getId();
                UUID bId = byKey.get(cp.get(1).asText()).entity().getId();
                boolean found = deps.stream().anyMatch(d ->
                        d.getRelationType() == RemediationDependencyType.CONFLICTS_WITH
                        && ((d.getSourceRecommendationId().equals(aId) && d.getTargetRecommendationId().equals(bId))
                            || (d.getSourceRecommendationId().equals(bId) && d.getTargetRecommendationId().equals(aId))));
                if (found) detectedConflicts++;
            }

            scenarioSummaries.add(Map.of(
                    "id", scId,
                    "name", sc.path("name").asText(),
                    "findingCount", sc.path("findings").size(),
                    "dependencyRelationsBuilt", deps.size()
            ));
        }

        Map<String, Object> strategyComparison = new LinkedHashMap<>();
        int k = Math.min(5, globalPool.size());
        List<ScoredItem> idealOrder = globalPool.stream()
                .sorted(Comparator.comparingDouble(ScoredItem::expectedGrade).reversed())
                .toList();
        double idealDcg = dcg(idealOrder, k);

        for (String strat : strategies) {
            List<ScoredItem> ranked = globalPool.stream()
                    .sorted(Comparator.comparingDouble((ScoredItem x) -> scoreByStrategy(strat, x)).reversed())
                    .toList();
            long highRelTopK = ranked.stream().limit(k).filter(x -> x.expectedGrade() >= 3.0).count();
            double pAtK = (double) highRelTopK / k;
            double ndcgAtK = idealDcg > 0 ? dcg(ranked, k) / idealDcg : 1.0;
            double pairAcc = preferredPairsTotal > 0 ? (double) pairwiseCorrect.get(strat) / preferredPairsTotal : 1.0;
            strategyComparison.put(strat, Map.of(
                    "precisionAt5", round4(pAtK),
                    "ndcgAt5", round4(ndcgAtK),
                    "pairwiseAccuracy", round4(pairAcc)
            ));
        }

        double totalMs = (System.nanoTime() - t0) / 1_000_000.0;
        double rulePrecision = (double) matchedRuleCode / totalItems;
        double applicabilityAcc = (double) matchedApplicability / totalItems;
        double fixVersionAcc = fixVersionTotal > 0 ? (double) fixVersionMatched / fixVersionTotal : 1.0;
        double conflictRecall = expectedConflicts > 0 ? (double) detectedConflicts / expectedConflicts : 1.0;

        assertThat(invariantViolations).isZero();
        assertThat(rulePrecision).isEqualTo(1.0);
        assertThat(applicabilityAcc).isEqualTo(1.0);
        assertThat(fixVersionAcc).isEqualTo(1.0);
        assertThat(conflictRecall).isEqualTo(1.0);

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("phase", "Phase 7");
        report.put("datasetVersion", root.path("datasetVersion").asText());
        report.put("recordOrigin", "SYNTHETIC_CONTROLLED");
        report.put("liveIntelligenceMixed", false);
        report.put("scenariosEvaluated", scenarioSummaries.size());
        report.put("totalActionsEvaluated", totalItems);
        report.put("metrics", Map.of(
                "ruleMatchAccuracy", round4(rulePrecision),
                "applicabilityAccuracy", round4(applicabilityAcc),
                "fixVersionCorrectness", round4(fixVersionAcc),
                "conflictDetectionRecall", round4(conflictRecall),
                "invariantViolations", invariantViolations,
                "evaluationDurationMs", round4(totalMs)
        ));
        report.put("baselineComparison", strategyComparison);
        report.put("scenarios", scenarioSummaries);

        Path outPath = resolveRepoPath("research-dataset/results/phase7_evaluation_results.json");
        Files.createDirectories(outPath.getParent());
        mapper.writeValue(outPath.toFile(), report);
        assertThat(Files.exists(outPath)).isTrue();
    }

    private static double scoreByStrategy(String strategy, ScoredItem s) {
        return switch (strategy) {
            case "RAW_SEVERITY_FIRST" -> switch (s.finding().getSeverity()) {
                case CRITICAL -> 100.0;
                case HIGH -> 75.0;
                case MEDIUM -> 50.0;
                default -> 25.0;
            };
            case "CVSS_FIRST" -> s.finding().getCvssBaseScore() != null ? s.finding().getCvssBaseScore().doubleValue() * 10.0 : 50.0;
            case "KEV_PRIORITY_FIRST" -> (s.risk().isKevListed() ? 100.0 : 0.0)
                    + (s.finding().getCvssBaseScore() != null ? s.finding().getCvssBaseScore().doubleValue() : 5.0);
            case "CONTEXTUAL_RISK_FIRST" -> s.risk().getContextualRiskScore().doubleValue();
            case "PROPOSED_CONTEXTUAL_REMEDIATION_PRIORITY" -> s.entity().getPriorityScore().doubleValue();
            default -> 0.0;
        };
    }

    private static double dcg(List<ScoredItem> ranked, int k) {
        double sum = 0.0;
        for (int i = 0; i < Math.min(k, ranked.size()); i++) {
            double g = ranked.get(i).expectedGrade();
            sum += (Math.pow(2.0, g) - 1.0) / (Math.log(i + 2.0) / Math.log(2.0));
        }
        return sum;
    }

    private static DependencyGraphDto buildDepGraph(JsonNode fn) {
        boolean incomplete = fn.path("incompleteGraph").asBoolean(false);
        String pkg = fn.path("packageName").asText("pkg");
        String ver = fn.path("installedVersion").asText("1.0");
        String depType = fn.path("dependencyType").asText("DIRECT").toLowerCase();
        String parent = fn.hasNonNull("parentPackage") ? fn.get("parentPackage").asText() : null;
        List<String> path = parent != null ? List.of("root-app", parent, pkg) : List.of("root-app", pkg);
        var node = new DependencyGraphDto.DependencyNodeDto(
                "node-" + pkg, "pkg:maven/" + pkg + "@" + ver, pkg, ver, "maven",
                depType, "Apache-2.0", 1, "FIXED", parent != null ? 2 : 1, false, false, path);
        return new DependencyGraphDto(
                UUID.randomUUID().toString(), 1, 1, 0,
                incomplete, false, false, incomplete ? "Incomplete CycloneDX tree" : null,
                List.of(node), List.of());
    }

    private static CandidateRecommendation overrideAction(CandidateRecommendation c, RemediationActionType actionType) {
        return new CandidateRecommendation(
                c.finding(), c.ruleCode(), actionType, c.applicabilityStatus(),
                c.title(), c.description(), c.correctiveAction(), c.cveId(), c.componentName(),
                c.ecosystem(), c.installedVersion(), c.fixedVersion(), c.fixSource(), c.fixAvailable(),
                c.dependencyDepth(), c.dependencyType(), c.dependencyPath(), c.kevListed(),
                c.baselineDcrsScore(), c.evidenceCoveragePercent(), c.simulationSupported(),
                c.manualReviewRequired(), c.effort(), c.affectedFile(), c.affectedLine(),
                c.diffPreview(), c.prerequisites(), c.compatibilityNotes(), c.operationalImpact(),
                c.sideEffects(), c.verificationInstructions(), c.limitations(), c.references(),
                c.evidenceKind(), c.evidenceCertainty(), c.evidenceSummary());
    }

    private static RemediationRecommendationEntity toEntity(
            UUID orgId, UUID projId, UUID scanId, UUID recId,
            CandidateRecommendation c, RemediationPriorityService.PriorityOutcome po, Instant now) {
        return new RemediationRecommendationEntity(
                recId, orgId, projId, scanId, "eval-1.0", null, null,
                c.finding().getId(), null, c.ruleCode(), c.finding().getType().name(),
                c.actionType(), c.applicabilityStatus(), c.title(), c.description(), c.correctiveAction(),
                c.cveId(), c.componentName(), c.ecosystem(),
                c.installedVersion(), c.fixedVersion(), c.fixSource(), c.fixAvailable(),
                c.dependencyDepth(), c.dependencyType(), c.dependencyPath(), c.kevListed(),
                c.baselineDcrsScore(), c.evidenceCoveragePercent(), c.simulationSupported(),
                c.manualReviewRequired(), c.effort(), po.score(), 1, po.rationale(),
                RemediationRuleRegistry.KNOWLEDGE_BASE_VERSION + " / " + RemediationPriorityService.PRIORITY_ALGORITHM_VERSION,
                c.affectedFile(), c.affectedLine(), c.diffPreview().available(),
                c.diffPreview().originalSnippet(), c.diffPreview().proposedSnippet(), c.diffPreview().unifiedDiff(),
                "[]", c.compatibilityNotes(), c.operationalImpact(), c.sideEffects(),
                c.verificationInstructions(), c.limitations(), "[]", RemediationPlanStatus.PROPOSED, now);
    }

    private String loadFixtureFile(JsonNode sc, String filePath) {
        if (!sc.hasNonNull("fixtureDir") || filePath == null) return "";
        try {
            Path p = resolveRepoPath(sc.get("fixtureDir").asText()).resolve(filePath);
            if (Files.isRegularFile(p)) return Files.readString(p);
        } catch (Exception ignored) {
        }
        return "";
    }

    private static Path resolveRepoPath(String relative) {
        Path p = Path.of(relative).toAbsolutePath().normalize();
        if (Files.exists(p) || Files.exists(p.getParent())) return p;
        return Path.of("..", relative).toAbsolutePath().normalize();
    }

    private static double round4(double v) {
        return Math.round(v * 10000.0) / 10000.0;
    }
}

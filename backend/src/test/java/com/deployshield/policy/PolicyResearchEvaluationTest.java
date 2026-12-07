package com.deployshield.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.deployshield.audit.AuditService;
import com.deployshield.common.Environment;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.Severity;
import com.deployshield.graph.GraphCompletenessStatus;
import com.deployshield.graph.PathRiskAssessmentEntity;
import com.deployshield.graph.PotentialSecurityPathEntity;
import com.deployshield.graph.SecurityGraphSnapshotEntity;
import com.deployshield.intelligence.KevCatalogEntryEntity;
import com.deployshield.intelligence.VulnerabilityMetadataEntity;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.RepoType;
import com.deployshield.project.SourceType;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import com.deployshield.risk.ProjectRiskSummaryEntity;
import com.deployshield.risk.RiskClassification;
import com.deployshield.risk.RiskEvaluationRunEntity;
import com.deployshield.sbom.DependencyGraphDto;
import com.deployshield.sbom.DependencyType;
import com.deployshield.sbom.SbomArtifact;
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
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * Controlled reproducibility and 6-baseline evaluation harness for Phase 8
 * context-aware deployment gate decisions across primary and held-out scenarios.
 */
class PolicyResearchEvaluationTest {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    private record BaselineStats(
            int total,
            int matched,
            int tpBlock,
            int fpBlock,
            int fnBlock,
            int falsePassCount,
            int reviewRequiredCount
    ) {
        Map<String, Object> toMap() {
            double agreement = total == 0 ? 0.0 : (double) matched / total;
            double precision = (tpBlock + fpBlock) == 0 ? 0.0 : (double) tpBlock / (tpBlock + fpBlock);
            double recall = (tpBlock + fnBlock) == 0 ? 0.0 : (double) tpBlock / (tpBlock + fnBlock);
            double f1 = (precision + recall) == 0 ? 0.0 : (2.0 * precision * recall) / (precision + recall);
            double falsePassRate = total == 0 ? 0.0 : (double) falsePassCount / total;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("totalScenarios", total);
            m.put("exactAgreementCount", matched);
            m.put("exactAgreementRate", round4(agreement));
            m.put("blockPrecision", round4(precision));
            m.put("blockRecall", round4(recall));
            m.put("blockF1", round4(f1));
            m.put("falsePassCount", falsePassCount);
            m.put("falsePassRate", round4(falsePassRate));
            m.put("reviewRequiredDecisions", reviewRequiredCount);
            return m;
        }
    }

    @Test
    void runsControlledPolicyEvaluationAcrossSixBaselinesAndWritesArtifact() throws Exception {
        Path datasetPath = resolveRepoPath("research-dataset/phase8_policy_vectors.json");
        assertThat(Files.exists(datasetPath)).isTrue();
        JsonNode root = mapper.readTree(datasetPath.toFile());
        assertThat(root.path("recordOrigin").asText()).isEqualTo("SYNTHETIC_CONTROLLED");
        assertThat(root.path("liveIntelligenceMixed").asBoolean()).isFalse();

        Instant fixedNow = Instant.parse("2026-12-05T12:00:00Z");
        Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);
        PolicyRuleRegistry registry = new PolicyRuleRegistry();
        PolicyPrecedenceResolver precedenceResolver = new PolicyPrecedenceResolver(mock(SecurityPolicyRuleRepository.class));

        List<String> baselines = List.of(
                "RAW_SEVERITY_GATE",
                "CVSS_THRESHOLD_GATE",
                "KEV_ONLY_GATE",
                "CONFIGURATION_RULE_GATE",
                "CONTEXTUAL_RISK_GATE",
                "PROPOSED_CONTEXT_AWARE_POLICY_GATE"
        );

        Map<String, List<String>> predictionsByBaseline = new LinkedHashMap<>();
        baselines.forEach(b -> predictionsByBaseline.put(b, new ArrayList<>()));
        List<String> expectedList = new ArrayList<>();
        List<String> splitList = new ArrayList<>();
        List<Map<String, Object>> scenarioDetails = new ArrayList<>();

        long t0 = System.nanoTime();
        for (JsonNode sc : root.path("scenarios")) {
            String scId = sc.path("id").asText();
            String split = sc.path("split").asText("PRIMARY");
            String env = sc.path("environment").asText("PRODUCTION");
            String expected = sc.path("expectedDecision").asText();
            expectedList.add(expected);
            splitList.add(split);

            Organization org = new Organization("Eval Org", "eval-" + scId.toLowerCase(Locale.ROOT));
            ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
            User user = new User(org, "Eval User", "eval@example.test", "hash", Role.DEVELOPER);
            ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
            Environment scanEnv = "STAGING".equalsIgnoreCase(env) ? Environment.TESTING : Environment.valueOf(env);
            Project proj = new Project(org, user, "proj-" + scId, "Eval", scanEnv, RepoType.ZIP, "Docker");
            ReflectionTestUtils.setField(proj, "id", UUID.randomUUID());
            ProjectSource source = new ProjectSource(proj, user, SourceType.ZIP, scId + ".zip", 2048L);
            ReflectionTestUtils.setField(source, "id", UUID.randomUUID());

            Scan scan = new Scan(org, proj, source, user, scanEnv, "default",
                    "Vulnerabilities,Misconfigurations,Secrets,SBOM", "b".repeat(64));
            ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());
            long ageH = sc.path("scanAgeHours").asLong(1L);
            Instant completedAt = fixedNow.minus(ageH, ChronoUnit.HOURS);
            if (sc.path("scanCompleted").asBoolean(true)) {
                scan.transitionTo(ScanLifecycleState.COMPLETED);
                ReflectionTestUtils.setField(scan, "completedAt", completedAt);
            } else {
                scan.transitionTo(ScanLifecycleState.FAILED);
            }

            List<Finding> findings = new ArrayList<>();
            Map<String, List<VulnerabilityMetadataEntity>> metaByCve = new LinkedHashMap<>();
            Map<String, KevCatalogEntryEntity> kevByCve = new LinkedHashMap<>();
            Map<UUID, FindingRiskAssessmentEntity> riskByFinding = new LinkedHashMap<>();

            for (JsonNode fn : sc.path("findings")) {
                FindingType type = FindingType.valueOf(fn.path("type").asText());
                Severity sev = Severity.valueOf(fn.path("severity").asText());
                String title = fn.path("title").asText(fn.path("cve").asText("Synthetic Finding"));
                String ruleId = fn.hasNonNull("ruleId") ? fn.get("ruleId").asText() : null;
                String cve = fn.hasNonNull("cve") ? fn.get("cve").asText() : null;
                boolean fixAvail = fn.path("fixAvailable").asBoolean(false);
                String fixedVer = fn.hasNonNull("fixedVersion") ? fn.get("fixedVersion").asText() : null;

                Finding f = new Finding(
                        org, proj, scan, source.getId(), title, title, type, sev, sev.name(),
                        "trivy", "Trivy", "0.77.0", ruleId, cve != null ? "pkg-x" : "Dockerfile",
                        type == FindingType.SECRET ? "secrets.env" : "Dockerfile",
                        1, 1, cve, null, cve != null ? "pkg-x" : null, "1.0.0", fixedVer, fixAvail,
                        completedAt, completedAt, scanEnv, title, "Mitigate finding",
                        "[]", "Controlled eval", "fp-" + scId + "-" + findings.size()
                );
                ReflectionTestUtils.setField(f, "id", UUID.randomUUID());
                if (fn.hasNonNull("cvss")) {
                    f.setCvssBaseScore(BigDecimal.valueOf(fn.get("cvss").asDouble()));
                }
                findings.add(f);

                if (cve != null) {
                    if (fn.path("kev").asBoolean(false)) {
                        kevByCve.put(cve.toUpperCase(Locale.ROOT), new KevCatalogEntryEntity(
                                cve, "Vendor", "Product", title, LocalDate.of(2024, 1, 1),
                                title, "Upgrade", LocalDate.of(2024, 2, 1), "Unknown", "", "v1",
                                completedAt, completedAt));
                    }
                    if (fn.hasNonNull("epss")) {
                        VulnerabilityMetadataEntity vm = new VulnerabilityMetadataEntity(cve, "FIRST_EPSS", cve, completedAt, "CURRENT");
                        vm.setEpssScore(BigDecimal.valueOf(fn.get("epss").asDouble()));
                        metaByCve.put(cve.toUpperCase(Locale.ROOT), List.of(vm));
                    }
                }
                if (sc.path("hasRiskRun").asBoolean(true) && fn.hasNonNull("dcrs")) {
                    BigDecimal scVal = BigDecimal.valueOf(fn.get("dcrs").asDouble());
                    FindingRiskAssessmentEntity fra = new FindingRiskAssessmentEntity(
                            UUID.randomUUID(), org.getId(), proj.getId(), scan.getId(), f.getId(),
                            "dcrs-v1.0", "1.0.0", completedAt, completedAt, completedAt,
                            sev.name(), type.name(), scVal, scVal, scVal, RiskClassification.HIGH,
                            "0.0", BigDecimal.valueOf(sc.path("riskEvidenceCoverage").asDouble(90.0)), false,
                            fn.path("kev").asBoolean(false),
                            fn.hasNonNull("epss") ? BigDecimal.valueOf(fn.get("epss").asDouble()) : null,
                            BigDecimal.valueOf(80.0), "{}", "[]", "[]", "[]", "[]", "Controlled eval"
                    );
                    riskByFinding.put(f.getId(), fra);
                }
            }

            RiskEvaluationRunEntity riskRun = null;
            ProjectRiskSummaryEntity riskSummary = null;
            if (sc.path("hasRiskRun").asBoolean(true)) {
                riskRun = new RiskEvaluationRunEntity(
                        org.getId(), proj.getId(), scan.getId(), UUID.randomUUID(), UUID.randomUUID(),
                        "default", "1.0.0", "dcrs-v1.0", "MANUAL", "COMPLETED", user.getEmail(), completedAt);
                ReflectionTestUtils.setField(riskRun, "id", UUID.randomUUID());
                BigDecimal projRisk = BigDecimal.valueOf(sc.path("projectDcrsScore").asDouble(15.0));
                BigDecimal highScore = BigDecimal.valueOf(sc.path("maxFindingDcrs").asDouble(projRisk.doubleValue()));
                BigDecimal cov = BigDecimal.valueOf(sc.path("riskEvidenceCoverage").asDouble(90.0));
                riskSummary = new ProjectRiskSummaryEntity(
                        riskRun.getId(), org.getId(), proj.getId(), scan.getId(), projRisk, highScore,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, cov, kevByCve.size(), completedAt);
            }

            SecurityGraphSnapshotEntity graphSnap = null;
            List<PotentialSecurityPathEntity> graphPaths = new ArrayList<>();
            List<PathRiskAssessmentEntity> pathAssessments = new ArrayList<>();
            if (sc.path("hasGraph").asBoolean(true)) {
                boolean incomplete = sc.path("graphIncomplete").asBoolean(false);
                int highPaths = sc.path("graphHighPaths").asInt(0);
                graphSnap = new SecurityGraphSnapshotEntity(
                        UUID.randomUUID(), org.getId(), proj.getId(), scan.getId(),
                        riskRun != null ? riskRun.getId() : null, "rev1", "sg-v1.0", "pp-v1.0",
                        incomplete ? GraphCompletenessStatus.PARTIAL : GraphCompletenessStatus.COMPLETE_WITHIN_SUPPORTED_SCOPE,
                        BigDecimal.valueOf(incomplete ? 45.0 : 95.0), 4, 3, highPaths, incomplete ? 1 : 0,
                        incomplete, incomplete ? "[\"Truncated\"]" : "[]", null, completedAt);
                ReflectionTestUtils.setField(graphSnap, "id", UUID.randomUUID());
                for (int i = 0; i < highPaths; i++) {
                    PotentialSecurityPathEntity path = new PotentialSecurityPathEntity(
                            graphSnap.getId(), org.getId(), proj.getId(), scan.getId(),
                            "path-" + i, "Exposed Path #" + (i + 1), UUID.randomUUID(), UUID.randomUUID(),
                            2, "CONFIRMED", "[]", "Bounded potential path", "Static exposure path");
                    ReflectionTestUtils.setField(path, "id", UUID.randomUUID());
                    graphPaths.add(path);
                    pathAssessments.add(new PathRiskAssessmentEntity(
                            path.getId(), graphSnap.getId(), "pp-v1.0", BigDecimal.valueOf(82.0),
                            RiskClassification.CRITICAL, BigDecimal.valueOf(80.0), Math.max(1, findings.size()),
                            kevByCve.size(), true, true, "HIGH", BigDecimal.valueOf(90.0), "tie-" + i, "Exposed path"));
                }
            }

            SbomArtifact sbom = null;
            List<SbomComponent> sbomComps = new ArrayList<>();
            if (sc.path("hasSbom").asBoolean(true)) {
                sbom = new SbomArtifact(scan.getId(), org.getId(), proj.getId(), "CycloneDX", "1.7", 1, "c".repeat(64), "sbom.cdx.json", "urn:uuid:eval-" + scId, completedAt);
                ReflectionTestUtils.setField(sbom, "id", UUID.randomUUID());
                if (sc.has("components")) {
                    for (JsonNode cn : sc.path("components")) {
                        sbomComps.add(new SbomComponent(proj, scan, cn.asText(), "1.0.0", "maven",
                                DependencyType.DIRECT, "Apache-2.0", 0, "CLEAN", null));
                    }
                } else {
                    sbomComps.add(new SbomComponent(proj, scan, "spring-boot-starter", "3.5.0", "maven",
                            DependencyType.DIRECT, "Apache-2.0", 0, "CLEAN", null));
                }
            }

            PolicyEvidenceCollector.CollectedEvidence ev = new PolicyEvidenceCollector.CollectedEvidence(
                    org.getId(), proj.getId(), env, fixedNow, scan, source, source.getSha256Digest(),
                    scan.getLifecycleState() == ScanLifecycleState.COMPLETED
                            ? (ageH > 168 ? EvidenceFreshnessState.STALE : EvidenceFreshnessState.CURRENT)
                            : EvidenceFreshnessState.FAILED,
                    "Controlled scenario", ageH, scan.getLifecycleState() == ScanLifecycleState.COMPLETED,
                    findings, findings, metaByCve, kevByCve,
                    sc.path("kevPopulated").asBoolean(true), sc.path("epssPopulated").asBoolean(true),
                    sbom, sbomComps,
                    new DependencyGraphDto(scan.getId().toString(), sbomComps.size(), sbomComps.size(), 0, false, false, false, null, List.of(), List.of()),
                    riskRun, riskSummary, riskByFinding, null,
                    graphSnap, graphPaths, pathAssessments, List.of(), List.of(), List.of()
            );

            List<PolicyPrecedenceResolver.EffectiveRuleBinding> bindings = new ArrayList<>();
            for (JsonNode rn : sc.path("activePolicies")) {
                String rType = rn.path("ruleType").asText();
                var def = registry.getRequired(rType);
                PolicyScope scScope = PolicyScope.valueOf(rn.path("scope").asText("ORGANIZATION"));
                boolean mand = rn.path("mandatory").asBoolean(true);
                PolicyEnforcementMode mode = PolicyEnforcementMode.valueOf(rn.path("mode").asText("ENFORCE"));
                PolicyOperator op = PolicyOperator.valueOf(rn.path("op").asText("EQ"));
                MissingEvidenceBehavior missing = MissingEvidenceBehavior.valueOf(rn.path("missing").asText("REVIEW_REQUIRED"));
                boolean excEligible = rn.has("exceptionEligible")
                        ? rn.get("exceptionEligible").asBoolean() && def.defaultExceptionEligible()
                        : def.defaultExceptionEligible();
                if (!def.defaultExceptionEligible()) excEligible = false;

                SecurityPolicyEntity pol = new SecurityPolicyEntity(
                        org.getId(), scScope == PolicyScope.PROJECT ? proj.getId() : null,
                        "pol-" + bindings.size(), def.title(), "", scScope, env, mode,
                        PolicyStatus.ACTIVE, mand, user.getId(), user.getEmail(), fixedNow);
                SecurityPolicyVersionEntity ver = new SecurityPolicyVersionEntity(
                        org.getId(), pol.getId(), 1, "v1.0", PolicyStatus.ACTIVE, "Eval", "[]", "d".repeat(64),
                        null, user.getEmail(), fixedNow);
                SecurityPolicyRuleEntity rule = new SecurityPolicyRuleEntity(
                        org.getId(), ver.getId(), bindings.size() + 1, def.defaultRuleCode(), rType, def.title(),
                        def.category(), op, mapper.writeValueAsString(rn.get("threshold")), "[]",
                        def.evaluationScope(), def.defaultSeverity(), mode, missing, excEligible, "{observed}", "[]");
                bindings.add(new PolicyPrecedenceResolver.EffectiveRuleBinding(pol, ver, rule));
            }

            PolicyExceptionService excMock = mock(PolicyExceptionService.class);
            String excState = sc.path("exceptionState").asText("NONE");
            if ("APPROVED_ACTIVE".equals(excState)) {
                PolicyExceptionEntity activeExc = new PolicyExceptionEntity(
                        org.getId(), proj.getId(), null, "POL-VULN-HIGH", null, null,
                        "Controlled active exception", "Compensating firewall control verified",
                        "mTLS", "log", UUID.randomUUID(), "dev@example.test", fixedNow.plus(7, ChronoUnit.DAYS), fixedNow);
                ReflectionTestUtils.setField(activeExc, "id", UUID.randomUUID());
                ReflectionTestUtils.setField(activeExc, "status", PolicyExceptionStatus.APPROVED);
                when(excMock.findValidActiveException(any(), any(), any(), any(), any(), any())).thenReturn(activeExc);
            } else {
                when(excMock.findValidActiveException(any(), any(), any(), any(), any(), any())).thenReturn(null);
            }

            PolicyEvaluationService evalService = new PolicyEvaluationService(
                    mock(ProjectRepository.class), mock(PolicyScopeResolver.class), precedenceResolver,
                    mock(PolicyEvidenceCollector.class), new EvidenceCompletenessEvaluator(),
                    new VulnerabilityPolicyEvaluator(), new ConfigurationPolicyEvaluator(),
                    new SecretPolicyEvaluator(), new SupplyChainPolicyEvaluator(),
                    new ContextualRiskPolicyEvaluator(), new SecurityGraphPolicyEvaluator(),
                    excMock, mock(PolicyEvaluationRunRepository.class), mock(PolicyRuleResultRepository.class),
                    mock(PolicyViolationEvidenceRepository.class), mock(AuditService.class), mapper, fixedClock
            );

            var mem = evalService.evaluateBindingsInMemory(org.getId(), proj.getId(), UUID.randomUUID(), bindings, ev, true, fixedNow);
            boolean manualApproved = sc.path("manualReviewApproved").asBoolean(false);
            String proposedDecision;
            if (bindings.isEmpty()) {
                proposedDecision = "REVIEW_REQUIRED";
            } else if (mem.blockingViolations() > 0) {
                proposedDecision = "BLOCK";
            } else if (mem.reviewRequirements() > 0 || mem.unknownBlockingOrReview() > 0 || mem.errors() > 0) {
                proposedDecision = manualApproved ? "PASS" : "REVIEW_REQUIRED";
            } else {
                proposedDecision = "PASS";
            }

            String rawSev = findings.stream().anyMatch(f -> f.getSeverity() == Severity.CRITICAL) ? "BLOCK" : "PASS";
            String cvssGate = findings.stream().anyMatch(f -> f.getCvssBaseScore() != null && f.getCvssBaseScore().doubleValue() >= 7.0) ? "BLOCK" : "PASS";
            String kevGate = kevByCve.isEmpty() ? "PASS" : "BLOCK";
            String cfgGate = findings.stream().anyMatch(f -> f.getType() == FindingType.MISCONFIGURATION) ? "BLOCK" : "PASS";
            String ctxGate = (!sc.path("scanCompleted").asBoolean(true) || (riskSummary != null && riskSummary.getProjectRiskIndex().doubleValue() >= 65.0)) ? "BLOCK" : "PASS";

            predictionsByBaseline.get("RAW_SEVERITY_GATE").add(rawSev);
            predictionsByBaseline.get("CVSS_THRESHOLD_GATE").add(cvssGate);
            predictionsByBaseline.get("KEV_ONLY_GATE").add(kevGate);
            predictionsByBaseline.get("CONFIGURATION_RULE_GATE").add(cfgGate);
            predictionsByBaseline.get("CONTEXTUAL_RISK_GATE").add(ctxGate);
            predictionsByBaseline.get("PROPOSED_CONTEXT_AWARE_POLICY_GATE").add(proposedDecision);

            Map<String, Object> det = new LinkedHashMap<>();
            det.put("id", scId);
            det.put("split", split);
            det.put("expectedDecision", expected);
            det.put("proposedDecision", proposedDecision);
            det.put("rawSeverityGate", rawSev);
            det.put("cvssThresholdGate", cvssGate);
            det.put("kevOnlyGate", kevGate);
            det.put("configurationRuleGate", cfgGate);
            det.put("contextualRiskGate", ctxGate);
            det.put("matchedExpected", expected.equals(proposedDecision));
            scenarioDetails.add(det);
        }

        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;

        Map<String, Object> summaryByBaseline = new LinkedHashMap<>();
        for (String b : baselines) {
            summaryByBaseline.put(b, computeStats(expectedList, predictionsByBaseline.get(b)).toMap());
        }

        List<String> heldOutExpected = new ArrayList<>();
        List<String> heldOutProposed = new ArrayList<>();
        for (int i = 0; i < splitList.size(); i++) {
            if ("HELD_OUT".equals(splitList.get(i))) {
                heldOutExpected.add(expectedList.get(i));
                heldOutProposed.add(predictionsByBaseline.get("PROPOSED_CONTEXT_AWARE_POLICY_GATE").get(i));
            }
        }

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("phase", "Phase 8");
        report.put("engineVersion", PolicyEvaluationService.ENGINE_VERSION);
        report.put("ruleRegistryVersion", PolicyRuleRegistry.REGISTRY_VERSION);
        report.put("recordOrigin", "SYNTHETIC_CONTROLLED");
        report.put("totalScenarios", expectedList.size());
        report.put("primaryScenarios", expectedList.size() - heldOutExpected.size());
        report.put("heldOutScenarios", heldOutExpected.size());
        report.put("elapsedMs", elapsedMs);
        report.put("baselines", summaryByBaseline);
        report.put("heldOutProposedStats", computeStats(heldOutExpected, heldOutProposed).toMap());
        report.put("scenarios", scenarioDetails);

        Path resultsDir = resolveRepoPath("research-dataset/results");
        Files.createDirectories(resultsDir);
        Path outFile = resultsDir.resolve("phase8_evaluation_results.json");
        mapper.writeValue(outFile.toFile(), report);

        BaselineStats proposedStats = computeStats(expectedList, predictionsByBaseline.get("PROPOSED_CONTEXT_AWARE_POLICY_GATE"));
        assertThat(proposedStats.matched()).isEqualTo(expectedList.size());
        assertThat(proposedStats.falsePassCount()).isZero();
        assertThat(computeStats(heldOutExpected, heldOutProposed).matched()).isEqualTo(heldOutExpected.size());
    }

    private static BaselineStats computeStats(List<String> expected, List<String> predicted) {
        int total = expected.size();
        int matched = 0, tp = 0, fp = 0, fn = 0, falsePass = 0, reviewCount = 0;
        for (int i = 0; i < total; i++) {
            String e = expected.get(i);
            String p = predicted.get(i);
            if (e.equals(p)) matched++;
            if ("REVIEW_REQUIRED".equals(p)) reviewCount++;
            boolean eBlock = "BLOCK".equals(e);
            boolean pBlock = "BLOCK".equals(p);
            if (eBlock && pBlock) tp++;
            if (!eBlock && pBlock) fp++;
            if (eBlock && !pBlock) fn++;
            if (!"PASS".equals(e) && "PASS".equals(p)) falsePass++;
        }
        return new BaselineStats(total, matched, tp, fp, fn, falsePass, reviewCount);
    }

    private static double round4(double v) {
        return Math.round(v * 10000.0) / 10000.0;
    }

    private static Path resolveRepoPath(String rel) {
        Path p = Path.of(rel);
        if (Files.exists(p) || Files.exists(p.getParent())) return p;
        return Path.of("..").resolve(rel).normalize();
    }
}

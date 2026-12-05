package com.deployshield.remediation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.Environment;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.Severity;
import com.deployshield.graph.GraphEdgeType;
import com.deployshield.graph.GraphNodeType;
import com.deployshield.graph.PathExplanationService;
import com.deployshield.graph.PathPriorityService;
import com.deployshield.graph.PotentialPathAnalysisService;
import com.deployshield.graph.SecurityGraphEdgeEntity;
import com.deployshield.graph.SecurityGraphNodeEntity;
import com.deployshield.graph.SecurityGraphSnapshotEntity;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.RepoType;
import com.deployshield.project.SourceType;
import com.deployshield.risk.AssetCriticalityEvaluator;
import com.deployshield.risk.ContainerPrivilegeEvaluator;
import com.deployshield.risk.ContextualRiskEngine;
import com.deployshield.risk.DependencyContextEvaluator;
import com.deployshield.risk.DeploymentExposureEvaluator;
import com.deployshield.risk.ExploitationIntelligenceEvaluator;
import com.deployshield.risk.RiskAggregationService;
import com.deployshield.risk.RiskClassification;
import com.deployshield.risk.RiskConfidenceService;
import com.deployshield.risk.RiskDtos;
import com.deployshield.risk.RiskEvidenceState;
import com.deployshield.risk.RiskExplanationService;
import com.deployshield.risk.RiskFactorExtractor;
import com.deployshield.risk.RiskFactorKey;
import com.deployshield.risk.RiskUncertaintyService;
import com.deployshield.risk.SecurityControlEvaluator;
import com.deployshield.risk.VulnerabilitySeverityEvaluator;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * Repeatable synthetic Phase 7 performance & memory benchmark across finding counts (10, 50, 100, 500)
 * and action counts (5, 20, 50, 100), measuring recommendation build, isolated DCRS + graph simulation,
 * bounded greedy optimization time, and JVM heap delta.
 */
class RemediationPerformanceBenchmarkTest {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    @Test
    void benchmarksRemediationSimulationAndOptimizationAcrossScaleTiers() throws Exception {
        RemediationKnowledgeBaseService kb = new RemediationKnowledgeBaseService(
                mock(RemediationRuleRepository.class), mock(RemediationRuleVersionRepository.class), mapper);
        VulnerabilityRemediationProvider vulnProvider = new VulnerabilityRemediationProvider(
                kb, new DependencyRemediationProvider());
        RemediationPriorityService priorityService = new RemediationPriorityService();

        SimulatedRiskAssessmentService simRisk = new SimulatedRiskAssessmentService(
                new RiskFactorExtractor(
                        new VulnerabilitySeverityEvaluator(),
                        new ExploitationIntelligenceEvaluator(),
                        new DeploymentExposureEvaluator(),
                        new ContainerPrivilegeEvaluator(),
                        new AssetCriticalityEvaluator(),
                        new SecurityControlEvaluator(),
                        new DependencyContextEvaluator()
                ),
                new ContextualRiskEngine(new RiskConfidenceService(), new RiskUncertaintyService(), new RiskExplanationService()),
                new RiskAggregationService()
        );
        SimulatedGraphImpactService simGraph = new SimulatedGraphImpactService(
                new PotentialPathAnalysisService(new PathPriorityService(), new PathExplanationService(), mapper), mapper);

        WhatIfSimulationService simService = new WhatIfSimulationService(
                mock(ProjectRepository.class),
                mock(RemediationRecommendationRepository.class),
                mock(RemediationActionDependencyRepository.class),
                mock(RemediationSimulationRepository.class),
                mock(RemediationSimulationActionRepository.class),
                mock(RemediationSimulationResultRepository.class),
                mock(SimulationContextBuilder.class),
                new RemediationConflictService(),
                simRisk,
                simGraph,
                null,
                mapper);

        RiskDtos.ParsedProfileConfig profile = new RiskDtos.ParsedProfileConfig(
                "bench-v1", "1.0.0", "dcrs-v1.0",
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

        runTier(10, 5, profile, vulnProvider, priorityService, simService);

        int[][] matrix = {
                {10, 5},
                {50, 20},
                {100, 50},
                {500, 100}
        };

        List<Map<String, Object>> results = new ArrayList<>();
        for (int[] tier : matrix) {
            int findingCount = tier[0];
            int actionCount = tier[1];
            double genTotal = 0.0, singleSimTotal = 0.0, multiSimTotal = 0.0, optTotal = 0.0;
            long peakHeapBytes = 0;
            boolean optTruncated = false;

            int runs = 3;
            for (int r = 0; r < runs; r++) {
                TierMetrics m = runTier(findingCount, actionCount, profile, vulnProvider, priorityService, simService);
                genTotal += m.genMs;
                singleSimTotal += m.singleSimMs;
                multiSimTotal += m.multiSimMs;
                optTotal += m.optMs;
                peakHeapBytes = Math.max(peakHeapBytes, m.heapDeltaBytes);
                optTruncated = m.optTruncated;
            }

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findings", findingCount);
            row.put("candidateActions", actionCount);
            row.put("avgRecommendationGenMs", round2(genTotal / runs));
            row.put("avgSingleActionSimMs", round2(singleSimTotal / runs));
            row.put("avgMultiActionSimMs", round2(multiSimTotal / runs));
            row.put("avgOptimizationMs", round2(optTotal / runs));
            row.put("maxOptimizationBudgetCap", RemediationOptimizationService.MAX_CANDIDATE_ACTIONS);
            row.put("truncatedAtCap", optTruncated);
            row.put("peakHeapDeltaMb", round2(peakHeapBytes / (1024.0 * 1024.0)));
            results.add(row);
        }

        assertThat((Double) results.get(results.size() - 1).get("avgOptimizationMs")).isLessThan(5000.0);

        Path outPath = resolveRepoPath("research-dataset/results/phase7_performance_results.json");
        Files.createDirectories(outPath.getParent());
        mapper.writeValue(outPath.toFile(), Map.of(
                "phase", "Phase 7",
                "benchmarkType", "SYNTHETIC_CONTROLLED_SCALABILITY",
                "optimizerMaxCandidates", RemediationOptimizationService.MAX_CANDIDATE_ACTIONS,
                "optimizerMaxSimulations", RemediationOptimizationService.MAX_SIMULATIONS,
                "optimizerMaxTimeMs", RemediationOptimizationService.MAX_TIME_MS,
                "tiers", results
        ));
        assertThat(Files.exists(outPath)).isTrue();
    }

    private record TierMetrics(double genMs, double singleSimMs, double multiSimMs, double optMs, boolean optTruncated, long heapDeltaBytes) {
    }

    private TierMetrics runTier(
            int findingCount,
            int actionCount,
            RiskDtos.ParsedProfileConfig profile,
            VulnerabilityRemediationProvider vulnProvider,
            RemediationPriorityService priorityService,
            WhatIfSimulationService simService
    ) {
        Runtime rt = Runtime.getRuntime();
        long heapBefore = rt.totalMemory() - rt.freeMemory();

        Instant now = Instant.now();
        Organization org = new Organization("Bench", "bench");
        UUID orgId = UUID.randomUUID();
        ReflectionTestUtils.setField(org, "id", orgId);
        User owner = new User(org, "Bench", "b@example.test", "h", Role.DEVELOPER);
        ReflectionTestUtils.setField(owner, "id", UUID.randomUUID());
        Project proj = new Project(org, owner, "bench-proj", "b", Environment.PRODUCTION, RepoType.ZIP, "Maven");
        UUID projId = UUID.randomUUID();
        ReflectionTestUtils.setField(proj, "id", projId);
        ProjectSource src = new ProjectSource(proj, owner, SourceType.ZIP, "bench.zip", 1024L);
        ReflectionTestUtils.setField(src, "id", UUID.randomUUID());
        Scan scan = new Scan(org, proj, src, owner, Environment.PRODUCTION, "default", "Vulnerabilities,Misconfigurations,SBOM", "a".repeat(64));
        UUID scanId = UUID.randomUUID();
        ReflectionTestUtils.setField(scan, "id", scanId);
        scan.transitionTo(ScanLifecycleState.COMPLETED);

        List<Finding> findings = new ArrayList<>();
        for (int i = 0; i < findingCount; i++) {
            Severity sev = i % 3 == 0 ? Severity.CRITICAL : Severity.HIGH;
            Finding f = new Finding(
                    org, proj, scan, src.getId(), "CVE-2024-" + (1000 + i), "Bench vuln",
                    FindingType.VULNERABILITY, sev, sev.name(), "trivy", "Trivy", "0.77.0",
                    "CVE-2024-" + (1000 + i), "lib-" + i, "pom.xml", 10, 10,
                    "CVE-2024-" + (1000 + i), null, "lib-" + i, "1.0.0", "1.2.0", true,
                    now, now, Environment.PRODUCTION, "lib-" + i + "@1.0.0", "Upgrade to 1.2.0", "[]",
                    "Bench", "fp-" + i);
            ReflectionTestUtils.setField(f, "id", UUID.randomUUID());
            findings.add(f);
        }

        UUID snapId = UUID.randomUUID();
        SecurityGraphNodeEntity n1 = new SecurityGraphNodeEntity(
                snapId, orgId, projId, "k8s-ingress:edge",
                GraphNodeType.INGRESS, "edge", "k8s.yaml", RiskEvidenceState.KNOWN, "HIGH",
                null, null, "HIGH", new BigDecimal("70.00"), new BigDecimal("60.00"), new BigDecimal("80.00"),
                new BigDecimal("80.00"), "bench-v1", "dcrs-v1.0", now, "{}");
        n1.setId(UUID.randomUUID());
        SecurityGraphNodeEntity n2 = new SecurityGraphNodeEntity(
                snapId, orgId, projId, "vuln:lib-0",
                GraphNodeType.VULNERABILITY, "lib-0", "pom.xml", RiskEvidenceState.KNOWN, "CRITICAL",
                findings.get(0).getId(), null, "CRITICAL", new BigDecimal("85.00"), new BigDecimal("78.00"), new BigDecimal("92.00"),
                new BigDecimal("80.00"), "bench-v1", "dcrs-v1.0", now, "{}");
        n2.setId(UUID.randomUUID());
        SecurityGraphEdgeEntity e1 = new SecurityGraphEdgeEntity(
                snapId, orgId, projId, n1.getId(), n2.getId(),
                GraphEdgeType.AFFECTED_BY, true, "pom.xml", "CONFIRMED", now, "VULN", "sg-v1.0", "vuln", "k1");

        long tGen0 = System.nanoTime();
        List<RemediationRecommendationEntity> recs = new ArrayList<>();
        for (int i = 0; i < actionCount && i < findings.size(); i++) {
            Finding f = findings.get(i);
            CandidateRecommendation cand = vulnProvider.buildCandidate(f, null, null, null, "Trivy");
            var po = priorityService.evaluateCandidate(cand, BigDecimal.valueOf(8.0), 1);
            recs.add(new RemediationRecommendationEntity(
                    UUID.randomUUID(), orgId, projId, scanId, "1.0", null, null, f.getId(), null,
                    cand.ruleCode(), "VULNERABILITY", cand.actionType(), cand.applicabilityStatus(),
                    cand.title(), cand.description(), cand.correctiveAction(), f.getCve(), f.getPackageName(),
                    "Maven", f.getInstalledVersion(), f.getFixedVersion(), "Trivy", true, 1, "DIRECT", null,
                    false, new BigDecimal("72.00"), new BigDecimal("75.00"), true, false,
                    RemediationEffort.LOW, po.score(), i + 1, po.rationale(), "rk-v1.0", "pom.xml", 10,
                    false, null, null, null, "[]", null, null, null, "Rescan", "None", "[]",
                    RemediationPlanStatus.PROPOSED, now));
        }
        double genMs = (System.nanoTime() - tGen0) / 1_000_000.0;

        SecurityGraphSnapshotEntity benchSnap = mock(SecurityGraphSnapshotEntity.class);
        when(benchSnap.getId()).thenReturn(snapId);
        when(benchSnap.getCompletenessStatus()).thenReturn(com.deployshield.graph.GraphCompletenessStatus.COMPLETE_WITHIN_SUPPORTED_SCOPE);
        SimulationContextBuilder.ImmutableBaselineContext ctx = new SimulationContextBuilder.ImmutableBaselineContext(
                orgId, projId, scan, false, null, null, profile,
                findings, Map.of(), List.of(), Map.of(), Map.of(), Map.of(),
                null, null, null, null, benchSnap, List.of(n1, n2), List.of(e1));

        long tSingle0 = System.nanoTime();
        simService.previewInMemory(ctx, recs.subList(0, 1));
        double singleMs = (System.nanoTime() - tSingle0) / 1_000_000.0;

        long tMulti0 = System.nanoTime();
        simService.previewInMemory(ctx, recs.subList(0, Math.min(10, recs.size())));
        double multiMs = (System.nanoTime() - tMulti0) / 1_000_000.0;

        ProjectRepository projRepo = mock(ProjectRepository.class);
        when(projRepo.findByIdAndOrganizationId(projId, orgId)).thenReturn(Optional.of(proj));
        RemediationRecommendationRepository recRepo = mock(RemediationRecommendationRepository.class);
        when(recRepo.findAllByProjectIdAndOrganizationIdAndScanIdOrderByPriorityRankAsc(projId, orgId, scanId))
                .thenReturn(recs);
        RemediationActionDependencyRepository depRepo = mock(RemediationActionDependencyRepository.class);
        when(depRepo.findAllByProjectIdAndOrganizationIdAndScanId(projId, orgId, scanId)).thenReturn(List.of());
        SimulationContextBuilder ctxBuilder = mock(SimulationContextBuilder.class);
        when(ctxBuilder.build(orgId, projId, null)).thenReturn(ctx);

        RemediationOptimizationService optService = new RemediationOptimizationService(
                projRepo, recRepo, depRepo, ctxBuilder, simService);

        DeployShieldPrincipal principal = new DeployShieldPrincipal(owner);

        long tOpt0 = System.nanoTime();
        var optRes = optService.optimize(principal, projId, new RemediationDtos.OptimizationRequest(5, 12, false));
        double optMs = (System.nanoTime() - tOpt0) / 1_000_000.0;

        long heapAfter = rt.totalMemory() - rt.freeMemory();
        return new TierMetrics(genMs, singleMs, multiMs, optMs, optRes.truncated(), Math.max(0L, heapAfter - heapBefore));
    }

    private static Path resolveRepoPath(String relative) {
        Path p = Path.of(relative).toAbsolutePath().normalize();
        if (Files.exists(p) || Files.exists(p.getParent())) return p;
        return Path.of("..", relative).toAbsolutePath().normalize();
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }
}

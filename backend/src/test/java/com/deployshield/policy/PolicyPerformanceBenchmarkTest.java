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
import com.deployshield.graph.SecurityGraphSnapshotEntity;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.RepoType;
import com.deployshield.project.SourceType;
import com.deployshield.risk.ProjectRiskSummaryEntity;
import com.deployshield.risk.RiskEvaluationRunEntity;
import com.deployshield.sbom.DependencyGraphDto;
import com.deployshield.sbom.SbomArtifact;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * Repeatable latency & memory scale benchmark for Phase 8 policy evaluation engine
 * across (10, 50, 100, 500, 1000) findings and (5, 20, 50, 100) active rules.
 */
class PolicyPerformanceBenchmarkTest {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    @Test
    void benchmarkPolicyEvaluationAcrossFindingAndRuleScaleTiers() throws Exception {
        Instant fixedNow = Instant.parse("2026-12-05T12:00:00Z");
        Clock clock = Clock.fixed(fixedNow, ZoneOffset.UTC);
        PolicyRuleRegistry registry = new PolicyRuleRegistry();
        PolicyExceptionService excMock = mock(PolicyExceptionService.class);
        when(excMock.findValidActiveException(any(), any(), any(), any(), any(), any())).thenReturn(null);

        PolicyEvaluationService evalService = new PolicyEvaluationService(
                mock(ProjectRepository.class), mock(PolicyScopeResolver.class),
                new PolicyPrecedenceResolver(mock(SecurityPolicyRuleRepository.class)),
                mock(PolicyEvidenceCollector.class), new EvidenceCompletenessEvaluator(),
                new VulnerabilityPolicyEvaluator(), new ConfigurationPolicyEvaluator(),
                new SecretPolicyEvaluator(), new SupplyChainPolicyEvaluator(),
                new ContextualRiskPolicyEvaluator(), new SecurityGraphPolicyEvaluator(),
                excMock, mock(PolicyEvaluationRunRepository.class), mock(PolicyRuleResultRepository.class),
                mock(PolicyViolationEvidenceRepository.class), mock(AuditService.class), mapper, clock
        );

        int[] findingTiers = {10, 50, 100, 500, 1000};
        int[] ruleTiers = {5, 20, 50, 100};
        List<Map<String, Object>> measurements = new ArrayList<>();

        // Warmup JIT
        var warmEv = buildSyntheticEvidence(100, fixedNow);
        var warmBindings = buildRuleBindings(20, warmEv.organizationId(), registry, fixedNow);
        for (int i = 0; i < 5; i++) {
            evalService.evaluateBindingsInMemory(warmEv.organizationId(), warmEv.projectId(), UUID.randomUUID(), warmBindings, warmEv, true, fixedNow);
        }

        for (int fCount : findingTiers) {
            var ev = buildSyntheticEvidence(fCount, fixedNow);
            for (int rCount : ruleTiers) {
                var bindings = buildRuleBindings(rCount, ev.organizationId(), registry, fixedNow);
                double[] samplesMs = new double[7];
                Runtime rt = Runtime.getRuntime();
                long heapBefore = rt.totalMemory() - rt.freeMemory();
                for (int run = 0; run < samplesMs.length; run++) {
                    long t0 = System.nanoTime();
                    var res = evalService.evaluateBindingsInMemory(
                            ev.organizationId(), ev.projectId(), UUID.randomUUID(), bindings, ev, true, fixedNow);
                    long t1 = System.nanoTime();
                    assertThat(res.ruleEntities()).hasSize(rCount);
                    samplesMs[run] = (t1 - t0) / 1_000_000.0;
                }
                long heapAfter = rt.totalMemory() - rt.freeMemory();
                double[] sorted = Arrays.copyOf(samplesMs, samplesMs.length);
                Arrays.sort(sorted);
                double avg = Arrays.stream(samplesMs).average().orElse(0.0);
                double median = sorted[sorted.length / 2];
                double p95 = sorted[(int) Math.ceil(sorted.length * 0.95) - 1];
                double max = sorted[sorted.length - 1];

                Map<String, Object> row = new LinkedHashMap<>();
                row.put("findingCount", fCount);
                row.put("ruleCount", rCount);
                row.put("iterations", samplesMs.length);
                row.put("avgMs", round3(avg));
                row.put("medianMs", round3(median));
                row.put("p95Ms", round3(p95));
                row.put("maxMs", round3(max));
                row.put("approxHeapDeltaBytes", Math.max(0L, heapAfter - heapBefore));
                measurements.add(row);

                assertThat(p95).isLessThan(PolicyEvaluationService.MAX_EVALUATION_MS);
            }
        }

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("phase", "Phase 8");
        report.put("benchmark", "PolicyEvaluationInMemoryScale");
        report.put("maxAllowedMs", PolicyEvaluationService.MAX_EVALUATION_MS);
        report.put("jvmVersion", System.getProperty("java.version"));
        report.put("osName", System.getProperty("os.name"));
        report.put("measurements", measurements);

        Path resultsDir = Files.exists(Path.of("research-dataset"))
                ? Path.of("research-dataset/results")
                : Path.of("../research-dataset/results").normalize();
        Files.createDirectories(resultsDir);
        mapper.writeValue(resultsDir.resolve("phase8_performance_results.json").toFile(), report);
    }

    private PolicyEvidenceCollector.CollectedEvidence buildSyntheticEvidence(int count, Instant now) {
        Organization org = new Organization("Bench Org", "bench-" + count);
        ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
        User user = new User(org, "Bench", "bench@example.test", "h", Role.DEVELOPER);
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        Project proj = new Project(org, user, "bench-proj-" + count, "Bench", Environment.PRODUCTION, RepoType.ZIP, "Java");
        ReflectionTestUtils.setField(proj, "id", UUID.randomUUID());
        ProjectSource src = new ProjectSource(proj, user, SourceType.ZIP, "bench.zip", 1024L);
        ReflectionTestUtils.setField(src, "id", UUID.randomUUID());
        Scan scan = new Scan(org, proj, src, user, Environment.PRODUCTION, "default",
                "Vulnerabilities,Misconfigurations,Secrets,SBOM", "e".repeat(64));
        ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());
        scan.transitionTo(ScanLifecycleState.COMPLETED);
        ReflectionTestUtils.setField(scan, "completedAt", now.minusSeconds(120));

        List<Finding> findings = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            Severity sev = (i % 20 == 0) ? Severity.CRITICAL : (i % 5 == 0 ? Severity.HIGH : Severity.MEDIUM);
            Finding f = new Finding(
                    org, proj, scan, src.getId(), "Vuln #" + i, "Desc", FindingType.VULNERABILITY,
                    sev, sev.name(), "trivy", "Trivy", "0.77.0", null, "pkg-" + i, "pom.xml",
                    1, 1, "CVE-2024-" + (10000 + i), null, "pkg-" + i, "1.0.0", "1.0.1", true,
                    now, now, Environment.PRODUCTION, "Evidence", "Upgrade", "[]", "note", "fp-" + i);
            ReflectionTestUtils.setField(f, "id", UUID.randomUUID());
            f.setCvssBaseScore(BigDecimal.valueOf(7.5));
            findings.add(f);
        }

        RiskEvaluationRunEntity riskRun = new RiskEvaluationRunEntity(
                org.getId(), proj.getId(), scan.getId(), UUID.randomUUID(), UUID.randomUUID(),
                "default", "1.0.0", "dcrs-v1.0", "AUTO", "COMPLETED", "bench@example.test", now);
        ReflectionTestUtils.setField(riskRun, "id", UUID.randomUUID());
        ProjectRiskSummaryEntity riskSum = new ProjectRiskSummaryEntity(
                riskRun.getId(), org.getId(), proj.getId(), scan.getId(), BigDecimal.valueOf(48.5),
                BigDecimal.valueOf(68.0), 0, 5, 10, 0, 0, 0, 0, 0, 0, BigDecimal.valueOf(92.0), 0, now);
        SecurityGraphSnapshotEntity snap = new SecurityGraphSnapshotEntity(
                UUID.randomUUID(), org.getId(), proj.getId(), scan.getId(), riskRun.getId(),
                "rev", "sg-v1.0", "pp-v1.0", GraphCompletenessStatus.COMPLETE_WITHIN_SUPPORTED_SCOPE,
                BigDecimal.valueOf(95.0), 12, 18, 0, 0, false, "[]", null, now);
        ReflectionTestUtils.setField(snap, "id", UUID.randomUUID());
        SbomArtifact sbom = new SbomArtifact(scan.getId(), org.getId(), proj.getId(), "CycloneDX", "1.7", 1, "f".repeat(64), "sbom.cdx.json", "urn:uuid:bench", now);

        return new PolicyEvidenceCollector.CollectedEvidence(
                org.getId(), proj.getId(), "PRODUCTION", now, scan, src, src.getSha256Digest(),
                EvidenceFreshnessState.CURRENT, "Current", 0L, true,
                findings, findings, Map.of(), Map.of(), true, true, sbom, List.of(),
                new DependencyGraphDto(scan.getId().toString(), 0, 0, 0, false, false, false, null, List.of(), List.of()),
                riskRun, riskSum, Map.of(), null, snap, List.of(), List.of(), List.of(), List.of(), List.of()
        );
    }

    private List<PolicyPrecedenceResolver.EffectiveRuleBinding> buildRuleBindings(
            int count, UUID orgId, PolicyRuleRegistry registry, Instant now
    ) {
        SecurityPolicyEntity pol = new SecurityPolicyEntity(
                orgId, null, "bench-pol", "Bench", "", PolicyScope.ORGANIZATION, "PRODUCTION",
                PolicyEnforcementMode.ENFORCE, PolicyStatus.ACTIVE, true, UUID.randomUUID(), "bench@example.test", now);
        SecurityPolicyVersionEntity ver = new SecurityPolicyVersionEntity(
                orgId, pol.getId(), 1, "v1.0", PolicyStatus.ACTIVE, "Bench", "[]", "g".repeat(64),
                null, "bench@example.test", now);

        var defs = registry.allDefinitions().stream()
                .filter(d -> d.valueType() == PolicyRuleRegistry.ValueType.BOOLEAN
                        || d.valueType() == PolicyRuleRegistry.ValueType.INTEGER
                        || d.valueType() == PolicyRuleRegistry.ValueType.DECIMAL)
                .toList();

        List<PolicyPrecedenceResolver.EffectiveRuleBinding> list = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            var def = defs.get(i % defs.size());
            String thresh = switch (def.valueType()) {
                case BOOLEAN -> def.ruleType().startsWith("REQUIRE_") ? "true" : "false";
                case INTEGER -> "500";
                case DECIMAL -> "95.0";
                default -> "[]";
            };
            PolicyOperator op = def.valueType() == PolicyRuleRegistry.ValueType.BOOLEAN
                    ? PolicyOperator.EQ : PolicyOperator.LTE;
            SecurityPolicyRuleEntity rule = new SecurityPolicyRuleEntity(
                    orgId, ver.getId(), i + 1, def.defaultRuleCode() + "-" + i, def.ruleType(),
                    def.title(), def.category(), op, thresh, "[]", def.evaluationScope(),
                    def.defaultSeverity(), PolicyEnforcementMode.ENFORCE, def.defaultMissingBehavior(),
                    def.defaultExceptionEligible(), "{observed}", "[]");
            list.add(new PolicyPrecedenceResolver.EffectiveRuleBinding(pol, ver, rule));
        }
        return list;
    }

    private static double round3(double v) {
        return Math.round(v * 1000.0) / 1000.0;
    }
}

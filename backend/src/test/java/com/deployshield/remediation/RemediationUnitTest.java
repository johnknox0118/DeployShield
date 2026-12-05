package com.deployshield.remediation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.Environment;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.Severity;
import com.deployshield.graph.GraphEdgeType;
import com.deployshield.graph.GraphNodeType;
import com.deployshield.graph.PathExplanationService;
import com.deployshield.graph.PathPriorityService;
import com.deployshield.graph.PotentialPathAnalysisService;
import com.deployshield.graph.SecurityGraphEdgeEntity;
import com.deployshield.graph.SecurityGraphNodeEntity;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.RepoType;
import com.deployshield.project.SourceFileRepository;
import com.deployshield.project.SourceType;
import com.deployshield.risk.AssetCriticalityEvaluator;
import com.deployshield.risk.ContainerPrivilegeEvaluator;
import com.deployshield.risk.ContextualRiskEngine;
import com.deployshield.risk.DependencyContextEvaluator;
import com.deployshield.risk.DeploymentEvidenceEntity;
import com.deployshield.risk.DeploymentExposureEvaluator;
import com.deployshield.risk.ExploitationIntelligenceEvaluator;
import com.deployshield.risk.ProjectRiskSummaryRepository;
import com.deployshield.risk.RiskAggregationService;
import com.deployshield.risk.RiskClassification;
import com.deployshield.risk.RiskConfidenceService;
import com.deployshield.risk.RiskDtos;
import com.deployshield.risk.RiskEvaluationRunRepository;
import com.deployshield.risk.RiskEvidenceState;
import com.deployshield.risk.RiskExplanationService;
import com.deployshield.risk.RiskFactorExtractor;
import com.deployshield.risk.RiskFactorKey;
import com.deployshield.risk.RiskUncertaintyService;
import com.deployshield.risk.SecurityControlEvaluator;
import com.deployshield.risk.VulnerabilitySeverityEvaluator;
import com.deployshield.sbom.DependencyGraphDto;
import com.deployshield.sbom.DependencyType;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.sbom.SbomComponentRepository;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * Deterministic Phase 7 unit tests verifying knowledge base rules, safe diff previews,
 * unpatched/secret safety guarantees, isolated simulation, negative-delta tolerance,
 * conflict avoidance, graph compatibility, bounded optimization, and verification guards.
 */
class RemediationUnitTest {

    private final ObjectMapper mapper = new ObjectMapper();
    private final RemediationKnowledgeBaseService kb = new RemediationKnowledgeBaseService(
            mock(RemediationRuleRepository.class),
            mock(RemediationRuleVersionRepository.class),
            mapper);

    private static RiskDtos.ParsedProfileConfig defaultProfile() {
        return new RiskDtos.ParsedProfileConfig(
                "default-research-v1", "1.0.0", "dcrs-v1.0",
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
                Map.of(
                        "VULNERABILITY", Set.of(RiskFactorKey.values()),
                        "MISCONFIGURATION", Set.of(
                                RiskFactorKey.VULNERABILITY_SEVERITY,
                                RiskFactorKey.DEPLOYMENT_EXPOSURE,
                                RiskFactorKey.CONTAINER_PRIVILEGE,
                                RiskFactorKey.ASSET_CRITICALITY,
                                RiskFactorKey.SECURITY_CONTROL_WEAKNESS),
                        "SECRET", Set.of(RiskFactorKey.values())
                ),
                new BigDecimal("30.00")
        );
    }

    private static RiskFactorExtractor factorExtractor() {
        return new RiskFactorExtractor(
                new VulnerabilitySeverityEvaluator(),
                new ExploitationIntelligenceEvaluator(),
                new DeploymentExposureEvaluator(),
                new ContainerPrivilegeEvaluator(),
                new AssetCriticalityEvaluator(),
                new SecurityControlEvaluator(),
                new DependencyContextEvaluator()
        );
    }

    private static ContextualRiskEngine riskEngine() {
        return new ContextualRiskEngine(new RiskConfidenceService(), new RiskUncertaintyService(), new RiskExplanationService());
    }

    @Test
    void loadsVersionedBaselineRulesAndNeverFabricatesMissingFixedVersion() {
        assertThat(RemediationRuleRegistry.KNOWLEDGE_BASE_VERSION).isEqualTo("rk-v1.0");
        assertThat(RemediationRuleRegistry.baselineRules()).hasSize(13);

        Instant now = Instant.now();
        Organization org = new Organization("Org", "org");
        ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
        User owner = new User(org, "Dev", "dev@example.test", "hash", Role.DEVELOPER);
        ReflectionTestUtils.setField(owner, "id", UUID.randomUUID());
        Project proj = new Project(org, owner, "p", "d", Environment.PRODUCTION, RepoType.ZIP, "Maven");
        ReflectionTestUtils.setField(proj, "id", UUID.randomUUID());
        ProjectSource src = new ProjectSource(proj, owner, SourceType.ZIP, "app.zip", 1024L);
        ReflectionTestUtils.setField(src, "id", UUID.randomUUID());
        Scan scan = new Scan(org, proj, src, owner, Environment.PRODUCTION, "default", "Vulnerabilities", "a".repeat(64));
        ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());

        Finding fNoFix = new Finding(org, proj, scan, src.getId(), "CVE-2026-9999 in legacy-codec", "Unpatched vuln",
                FindingType.VULNERABILITY, Severity.CRITICAL, "CRITICAL", "trivy", "Trivy", "0.77.0",
                "CVE-2026-9999", "legacy-codec", "pom.xml", 12, 12, "CVE-2026-9999", null,
                "legacy-codec", "0.9.1", null, false, now, now, Environment.PRODUCTION,
                "legacy-codec@0.9.1", "No upstream fix", "[]", "Verified offline", "fp-nofix");
        ReflectionTestUtils.setField(fNoFix, "id", UUID.randomUUID());

        VulnerabilityRemediationProvider provider = new VulnerabilityRemediationProvider(
                kb, new DependencyRemediationProvider());
        CandidateRecommendation cand = provider.buildCandidate(fNoFix, null, null, null, null);

        assertThat(cand.ruleCode()).isEqualTo("REM-VULN-NOFIX");
        assertThat(cand.applicabilityStatus()).isEqualTo(RemediationApplicability.FIX_NOT_AVAILABLE);
        assertThat(cand.fixAvailable()).isFalse();
        assertThat(cand.fixedVersion()).isNull();
        assertThat(cand.simulationSupported()).isFalse();
        assertThat(cand.manualReviewRequired()).isTrue();
    }

    @Test
    void detectsTransitiveParentUpgradeAndIncompleteDependencyGraph() {
        Instant now = Instant.now();
        Organization org = new Organization("Org", "org-dep");
        ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
        User owner = new User(org, "Dev", "dev@example.test", "hash", Role.DEVELOPER);
        ReflectionTestUtils.setField(owner, "id", UUID.randomUUID());
        Project proj = new Project(org, owner, "p", "d", Environment.PRODUCTION, RepoType.ZIP, "Maven");
        ReflectionTestUtils.setField(proj, "id", UUID.randomUUID());
        ProjectSource src = new ProjectSource(proj, owner, SourceType.ZIP, "app.zip", 1024L);
        ReflectionTestUtils.setField(src, "id", UUID.randomUUID());
        Scan scan = new Scan(org, proj, src, owner, Environment.PRODUCTION, "default", "Vulnerabilities,SBOM", "b".repeat(64));
        ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());

        Finding fTrans = new Finding(org, proj, scan, src.getId(), "CVE-2022-1471 in snakeyaml", "Transitive YAML vuln",
                FindingType.VULNERABILITY, Severity.HIGH, "HIGH", "trivy", "Trivy", "0.77.0",
                "CVE-2022-1471", "snakeyaml", "pom.xml", 20, 20, "CVE-2022-1471", null,
                "snakeyaml", "1.30", "2.0", true, now, now, Environment.PRODUCTION,
                "snakeyaml@1.30", "Upgrade to 2.0", "[]", "Trivy", "fp-trans");
        ReflectionTestUtils.setField(fTrans, "id", UUID.randomUUID());

        SbomComponent comp = new SbomComponent(
                proj, scan, "snakeyaml", "1.30", "maven", DependencyType.TRANSITIVE,
                "Apache-2.0", 1, "FIXED", "spring-boot-starter");
        DependencyGraphDto depGraph = new DependencyGraphDto(
                scan.getId().toString(), 1, 1, 0, true, false, false, "Incomplete lockfile",
                List.of(new DependencyGraphDto.DependencyNodeDto(
                        "n1", "pkg:maven/snakeyaml@1.30", "snakeyaml", "1.30", "maven",
                        "transitive", "Apache-2.0", 1, "FIXED", 2, true, false,
                        List.of("app", "spring-boot-starter", "snakeyaml"))),
                List.of());

        VulnerabilityRemediationProvider provider = new VulnerabilityRemediationProvider(
                kb, new DependencyRemediationProvider());
        CandidateRecommendation cand = provider.buildCandidate(fTrans, null, comp, depGraph, "Trivy");

        assertThat(cand.applicabilityStatus()).isEqualTo(RemediationApplicability.CONDITIONALLY_APPLICABLE);
        assertThat(cand.fixedVersion()).isEqualTo("2.0");
        assertThat(cand.compatibilityNotes()).contains("incomplete");
    }

    @Test
    void generatesSafeConfigDiffsAndRedactsSecretCredentialsCompletely() {
        String dockerfile = "FROM node:latest\nWORKDIR /app\nCOPY . .\nCMD [\"node\",\"index.js\"]\n";
        var diff = SafeConfigDiffGenerator.generateForAction(
                RemediationActionType.CONFIGURE_NON_ROOT_USER, "Dockerfile", dockerfile, 1, null, null, null);
        assertThat(diff.available()).isTrue();
        assertThat(diff.proposedSnippet()).contains("USER appuser");
        assertThat(diff.unifiedDiff()).contains("+USER appuser");

        Instant now = Instant.now();
        Organization org = new Organization("Org", "org-sec");
        ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
        User owner = new User(org, "Dev", "dev@example.test", "hash", Role.DEVELOPER);
        ReflectionTestUtils.setField(owner, "id", UUID.randomUUID());
        Project proj = new Project(org, owner, "p", "d", Environment.PRODUCTION, RepoType.ZIP, "Env");
        ReflectionTestUtils.setField(proj, "id", UUID.randomUUID());
        ProjectSource src = new ProjectSource(proj, owner, SourceType.ZIP, "secrets.zip", 512L);
        ReflectionTestUtils.setField(src, "id", UUID.randomUUID());
        Scan scan = new Scan(org, proj, src, owner, Environment.PRODUCTION, "default", "Secrets", "c".repeat(64));
        ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());

        String rawToken = "AKIAIOSFODNN7EXAMPLE";
        Finding secFinding = new Finding(org, proj, scan, src.getId(), "AWS Access Key " + rawToken, "Exposed credential",
                FindingType.SECRET, Severity.CRITICAL, "CRITICAL", "trivy", "Trivy", "0.77.0",
                "aws-access-key-id", "secrets.env", "secrets.env", 2, 2, null, null,
                null, null, null, false, now, now, Environment.PRODUCTION,
                "Match: " + rawToken, "Revoke", "[]", "Trivy secret", "fp-sec");
        ReflectionTestUtils.setField(secFinding, "id", UUID.randomUUID());

        SecretRemediationProvider secretProvider = new SecretRemediationProvider(kb);
        CandidateRecommendation secCand = secretProvider.buildCandidate(secFinding, null);
        assertThat(secCand.applicabilityStatus()).isEqualTo(RemediationApplicability.MANUAL_REVIEW_REQUIRED);
        assertThat(secCand.manualReviewRequired()).isTrue();
        assertThat(secCand.title()).doesNotContain(rawToken);
        assertThat(secCand.description()).doesNotContain(rawToken);
        assertThat(secCand.correctiveAction()).doesNotContain(rawToken);
        assertThat(secCand.evidenceSummary()).doesNotContain(rawToken);
    }

    @Test
    void isolatedSimulationPreservesOriginalRecordsDoesNotInflateCoverageAndAllowsNegativeDelta() {
        Instant now = Instant.now();
        Organization org = new Organization("Org", "org-sim");
        ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
        User owner = new User(org, "Dev", "dev@example.test", "hash", Role.DEVELOPER);
        ReflectionTestUtils.setField(owner, "id", UUID.randomUUID());
        Project proj = new Project(org, owner, "sim-proj", "Sim", Environment.PRODUCTION, RepoType.ZIP, "Compose");
        ReflectionTestUtils.setField(proj, "id", UUID.randomUUID());
        ProjectSource src = new ProjectSource(proj, owner, SourceType.ZIP, "compose.zip", 512L);
        ReflectionTestUtils.setField(src, "id", UUID.randomUUID());
        Scan scan = new Scan(org, proj, src, owner, Environment.PRODUCTION, "default", "Misconfigurations", "d".repeat(64));
        ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());
        scan.transitionTo(ScanLifecycleState.COMPLETED);

        Finding fCfg = new Finding(org, proj, scan, src.getId(), "Privileged container enabled", "Privileged container",
                FindingType.MISCONFIGURATION, Severity.HIGH, "HIGH", "trivy", "Trivy", "0.77.0",
                "PRIV-001", "app-core", "docker-compose.yml", 12, 12, null, null,
                null, null, null, false, now, now, Environment.PRODUCTION,
                "privileged: true", "Disable privileged", "[]", "Trivy misconfig", "fp-priv");
        ReflectionTestUtils.setField(fCfg, "id", UUID.randomUUID());

        DeploymentEvidenceEntity evPriv = new DeploymentEvidenceEntity(
                org.getId(), proj.getId(), scan.getId(), src.getId(), "CONTAINER_PRIVILEGE", "app-core",
                "docker-compose.yml", 12, 12, "COMPOSE_SERVICE", "PRIVILEGED_MODE", "true", "CONFIRMED",
                new BigDecimal("0.90"), "Privileged mode enabled", now);

        SimulationContextBuilder.ImmutableBaselineContext ctx = new SimulationContextBuilder.ImmutableBaselineContext(
                org.getId(), proj.getId(), scan, false, null, null, defaultProfile(),
                List.of(fCfg), Map.of(), List.of(evPriv), Map.of(), Map.of(), Map.of(),
                null, null, null, null, null, List.of(), List.of()
        );

        RemediationRecommendationEntity disablePriv = new RemediationRecommendationEntity(
                UUID.randomUUID(), org.getId(), proj.getId(), scan.getId(), "1.0", null, null, fCfg.getId(), null,
                "REM-COMPOSE-PRIVILEGED", "MISCONFIGURATION", RemediationActionType.DISABLE_PRIVILEGED_MODE,
                RemediationApplicability.APPLICABLE, "Disable privileged", "d", "c", null, null, "Docker Compose",
                null, null, null, false, 1, "DIRECT", null, false, new BigDecimal("78.00"),
                new BigDecimal("60.00"), true, false, RemediationEffort.LOW, new BigDecimal("85.00"), 1, "r",
                "rk-v1.0", "docker-compose.yml", 12, false, null, null, null, "[]", null, null, null,
                "Rescan", "None", "[]", RemediationPlanStatus.PROPOSED, now);

        SimulatedRiskAssessmentService simRiskService = new SimulatedRiskAssessmentService(
                factorExtractor(), riskEngine(), new RiskAggregationService());
        SimulatedRiskAssessmentService.SimulatedRiskOutcome out = simRiskService.simulate(ctx, List.of(disablePriv), now);

        assertThat(out.baselineRiskIndex()).isGreaterThan(out.projectedRiskIndex());
        assertThat(out.deltaRisk()).isPositive();
        assertThat(fCfg.getStatus().name()).isEqualTo("OPEN");
        assertThat(out.projectedEvidenceCoverage()).isLessThanOrEqualTo(out.baselineEvidenceCoverage());
        assertThat(out.projectedLowerBound()).isLessThanOrEqualTo(out.projectedUpperBound());

        // Hypothetical negative delta tolerance: when stale baseline risk index (20.00) is lower than
        // recalculated score for unaddressed high-risk finding, negative deltaRisk (< 0) is preserved honestly (not clamped to 0).
        com.deployshield.risk.ProjectRiskSummaryEntity lowStaleSummary = new com.deployshield.risk.ProjectRiskSummaryEntity(
                UUID.randomUUID(), org.getId(), proj.getId(), scan.getId(),
                new BigDecimal("20.00"), new BigDecimal("20.00"),
                0, 0, 0, 1, 0, 0, 0, 0, 1, new BigDecimal("60.00"), 0, now);
        SimulationContextBuilder.ImmutableBaselineContext negativeBaselineCtx = new SimulationContextBuilder.ImmutableBaselineContext(
                org.getId(), proj.getId(), scan, false, null, lowStaleSummary, defaultProfile(),
                List.of(fCfg), Map.of(), List.of(evPriv), Map.of(), Map.of(), Map.of(),
                null, null, null, null, null, List.of(), List.of()
        );
        RemediationRecommendationEntity manualReviewNoop = new RemediationRecommendationEntity(
                UUID.randomUUID(), org.getId(), proj.getId(), scan.getId(), "1.0", null, null, fCfg.getId(), null,
                "REM-CFG-MANUAL", "MISCONFIGURATION", RemediationActionType.REVIEW_CONFIGURATION,
                RemediationApplicability.MANUAL_REVIEW_REQUIRED, "Manual review", "d", "c", null, null, "Docker Compose",
                null, null, null, false, 1, "DIRECT", null, false, new BigDecimal("40.00"),
                new BigDecimal("60.00"), true, true, RemediationEffort.MEDIUM, new BigDecimal("30.00"), 2, "r",
                "rk-v1.0", "docker-compose.yml", 4, false, null, null, null, "[]", null, null, null,
                "Rescan", "None", "[]", RemediationPlanStatus.PROPOSED, now);

        var negativeOut = simRiskService.simulate(negativeBaselineCtx, List.of(manualReviewNoop), now);
        assertThat(negativeOut.deltaRisk()).isNegative();
    }

    @Test
    void detectsConflictsAvoidsDoubleCountingAndFlagsGraphScopeIncompatibility() {
        Instant now = Instant.now();
        UUID orgId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();
        UUID scanId = UUID.randomUUID();
        UUID f1 = UUID.randomUUID();
        UUID f2 = UUID.randomUUID();

        RemediationRecommendationEntity upgrade = new RemediationRecommendationEntity(
                UUID.randomUUID(), orgId, projId, scanId, "1.0", null, null, f1, null,
                "REM-VULN-UPGRADE", "VULNERABILITY", RemediationActionType.UPGRADE_COMPONENT,
                RemediationApplicability.APPLICABLE, "Upgrade guava", "d", "c", "CVE-2023-2976",
                "guava", "maven", "31.0", "32.1.3", "Trivy", true, 1, "DIRECT", null, false,
                new BigDecimal("70.00"), new BigDecimal("80.00"), true, false, RemediationEffort.LOW,
                new BigDecimal("80.00"), 1, "r", "rk-v1.0", "pom.xml", 12, false, null, null, null,
                "[]", null, null, null, "Rescan", "None", "[]", RemediationPlanStatus.PROPOSED, now);

        RemediationRecommendationEntity remove = new RemediationRecommendationEntity(
                UUID.randomUUID(), orgId, projId, scanId, "1.0", null, null, f2, null,
                "REM-DEP-REMOVE", "VULNERABILITY", RemediationActionType.REMOVE_UNUSED_DEPENDENCY,
                RemediationApplicability.CONDITIONALLY_APPLICABLE, "Remove guava", "d", "c", "CVE-2023-2976",
                "guava", "maven", "31.0", null, null, false, 1, "DIRECT", null, false,
                new BigDecimal("70.00"), new BigDecimal("80.00"), true, false, RemediationEffort.MEDIUM,
                new BigDecimal("60.00"), 2, "r", "rk-v1.0", "pom.xml", 12, false, null, null, null,
                "[]", null, null, null, "Rescan", "None", "[]", RemediationPlanStatus.PROPOSED, now);

        RemediationConflictService conflictService = new RemediationConflictService();
        List<RemediationActionDependencyEntity> deps = conflictService.buildDependencies(orgId, projId, scanId, List.of(upgrade, remove), now);
        assertThat(deps).anyMatch(d -> d.getRelationType() == RemediationDependencyType.CONFLICTS_WITH);

        var resolved = conflictService.resolveForSimulation(List.of(upgrade, remove), deps);
        assertThat(resolved.executableOrder()).hasSize(1);
        assertThat(resolved.conflictDescriptions()).isNotEmpty();

        SimulatedGraphImpactService graphImpact = new SimulatedGraphImpactService(
                new PotentialPathAnalysisService(new PathPriorityService(), new PathExplanationService(), mapper), mapper);

        UUID snapId = UUID.randomUUID();
        SecurityGraphNodeEntity entry = new SecurityGraphNodeEntity(
                snapId, orgId, projId, "k8s-ingress:web",
                GraphNodeType.INGRESS, "web", "k8s.yaml", RiskEvidenceState.KNOWN, "HIGH",
                null, null, "HIGH", new BigDecimal("70.00"), new BigDecimal("60.00"), new BigDecimal("80.00"),
                new BigDecimal("80.00"), "balanced-v1.0", "dcrs-v1.0", now, "{}");
        entry.setId(UUID.randomUUID());
        SecurityGraphNodeEntity priv = new SecurityGraphNodeEntity(
                snapId, orgId, projId, "priv:app",
                GraphNodeType.PRIVILEGE_CONTEXT, "privileged", "docker-compose.yml", RiskEvidenceState.KNOWN, "CRITICAL",
                null, null, "CRITICAL", new BigDecimal("85.00"), new BigDecimal("80.00"), new BigDecimal("90.00"),
                new BigDecimal("80.00"), "balanced-v1.0", "dcrs-v1.0", now, "{}");
        priv.setId(UUID.randomUUID());
        SecurityGraphEdgeEntity edge = new SecurityGraphEdgeEntity(
                snapId, orgId, projId, entry.getId(), priv.getId(),
                GraphEdgeType.HAS_PRIVILEGE_CONTEXT, true, "docker-compose.yml", "CONFIRMED", now,
                "PRIV", "sg-v1.0", "Privilege", "edge-priv");

        SimulationContextBuilder.ImmutableBaselineContext noGraphCtx = new SimulationContextBuilder.ImmutableBaselineContext(
                orgId, projId, mock(Scan.class), false, null, null, defaultProfile(),
                List.of(), Map.of(), List.of(), Map.of(), Map.of(), Map.of(),
                null, null, null, null, null, List.of(entry, priv), List.of(edge));

        var gOut = graphImpact.simulateGraphImpact(noGraphCtx, List.of(upgrade), Map.of());
        assertThat(gOut.scopeCompatible()).isFalse();
        assertThat(edge.getRelationshipType()).isEqualTo(GraphEdgeType.HAS_PRIVILEGE_CONTEXT);
    }

    @Test
    void enforcesPlanManualVerificationGuardAndVerificationInconclusiveMissingFileGuards() {
        Instant now = Instant.now();
        UUID orgId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();
        UUID planId = UUID.randomUUID();
        UUID itemId = UUID.randomUUID();
        UUID recId = UUID.randomUUID();
        UUID baseScanId = UUID.randomUUID();
        UUID nextScanId = UUID.randomUUID();

        Organization org = new Organization("Org", "o");
        ReflectionTestUtils.setField(org, "id", orgId);
        User u = new User(org, "Dev", "dev@example.test", "h", Role.DEVELOPER);
        ReflectionTestUtils.setField(u, "id", UUID.randomUUID());
        DeployShieldPrincipal dev = new DeployShieldPrincipal(u);

        RemediationPlanRepository planRepo = mock(RemediationPlanRepository.class);
        RemediationPlanItemRepository itemRepo = mock(RemediationPlanItemRepository.class);
        RemediationRecommendationRepository recRepo = mock(RemediationRecommendationRepository.class);

        RemediationPlanEntity plan = new RemediationPlanEntity(
                orgId, projId, baseScanId, null, "Plan", "Notes",
                RemediationPlanStatus.PLANNED, null, dev.getUserId(), dev.getEmail(), now);
        ReflectionTestUtils.setField(plan, "id", planId);
        RemediationPlanItemEntity item = new RemediationPlanItemEntity(
                planId, orgId, recId, 1,
                RemediationPlanStatus.PROPOSED, null, null, null, null, now);
        ReflectionTestUtils.setField(item, "id", itemId);

        when(planRepo.findByIdAndOrganizationId(planId, orgId)).thenReturn(Optional.of(plan));
        when(itemRepo.findByIdAndPlanIdAndOrganizationId(itemId, planId, orgId)).thenReturn(Optional.of(item));

        RemediationPlanService planService = new RemediationPlanService(
                mock(ProjectRepository.class), mock(ScanRepository.class), mock(com.deployshield.user.UserRepository.class),
                recRepo, mock(RemediationSimulationRepository.class), planRepo, itemRepo,
                mock(RemediationVerificationRunRepository.class), mock(RemediationStatusHistoryRepository.class),
                mock(AuditService.class), mapper);

        assertThatThrownBy(() -> planService.updateItem(
                dev, planId, itemId,
                new RemediationDtos.UpdatePlanItemRequest(RemediationPlanStatus.VERIFIED, null, null, null, "Manual bypass"),
                "127.0.0.1"))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("rescan verification");

        Project proj = new Project(org, u, "p", "d", Environment.PRODUCTION, RepoType.ZIP, "Docker");
        ReflectionTestUtils.setField(proj, "id", projId);
        ProjectSource srcBase = new ProjectSource(proj, u, SourceType.ZIP, "v1.zip", 512L);
        ReflectionTestUtils.setField(srcBase, "id", UUID.randomUUID());
        ProjectSource srcNext = new ProjectSource(proj, u, SourceType.ZIP, "v2.zip", 512L);
        ReflectionTestUtils.setField(srcNext, "id", UUID.randomUUID());

        Scan baseScan = new Scan(org, proj, srcBase, u, Environment.PRODUCTION, "default", "Vulnerabilities,Misconfigurations", "e".repeat(64));
        ReflectionTestUtils.setField(baseScan, "id", baseScanId);
        baseScan.transitionTo(ScanLifecycleState.COMPLETED);
        Scan nextScan = new Scan(org, proj, srcNext, u, Environment.PRODUCTION, "default", "Vulnerabilities", "f".repeat(64));
        ReflectionTestUtils.setField(nextScan, "id", nextScanId);
        nextScan.transitionTo(ScanLifecycleState.COMPLETED);

        UUID findingId = UUID.randomUUID();
        Finding baseFinding = new Finding(org, proj, baseScan, srcBase.getId(), "Privileged container", "Priv",
                FindingType.MISCONFIGURATION, Severity.HIGH, "HIGH", "trivy", "Trivy", "0.77.0",
                "PRIV-001", "app", "deleted-compose.yml", 5, 5, null, null,
                null, null, null, false, now, now, Environment.PRODUCTION,
                "privileged: true", "Disable", "[]", "Trivy", "fp-1");
        ReflectionTestUtils.setField(baseFinding, "id", findingId);

        RemediationRecommendationEntity rec = new RemediationRecommendationEntity(
                recId, orgId, projId, baseScanId, "1.0", null, null, findingId, null,
                "REM-COMPOSE-PRIVILEGED", "MISCONFIGURATION", RemediationActionType.DISABLE_PRIVILEGED_MODE,
                RemediationApplicability.APPLICABLE, "Disable privileged", "d", "c", null, null, "Docker Compose",
                null, null, null, false, null, "DIRECT", null, false, new BigDecimal("70.00"),
                new BigDecimal("80.00"), true, false, RemediationEffort.LOW, new BigDecimal("80.00"), 1, "r",
                "rk-v1.0", "deleted-compose.yml", 5, false, null, null, null, "[]", null, null, null,
                "Rescan", "None", "[]", RemediationPlanStatus.PROPOSED, now);

        ScanRepository scanRepo = mock(ScanRepository.class);
        FindingRepository findingRepo = mock(FindingRepository.class);
        when(scanRepo.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(projId, orgId))
                .thenReturn(List.of(nextScan, baseScan));
        when(findingRepo.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projId, baseScanId)).thenReturn(List.of(baseFinding));
        when(findingRepo.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projId, nextScanId)).thenReturn(List.of());
        when(itemRepo.findAllByPlanIdOrderByDisplayOrderAsc(planId)).thenReturn(List.of(item));
        when(recRepo.findAllById(List.of(recId))).thenReturn(List.of(rec));
        when(recRepo.findByIdAndOrganizationId(recId, orgId)).thenReturn(Optional.of(rec));

        RemediationVerificationRunRepository verRepo = mock(RemediationVerificationRunRepository.class);
        when(verRepo.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(planRepo.save(any())).thenAnswer(inv -> inv.getArgument(0));

        RemediationVerificationService verificationService = new RemediationVerificationService(
                planRepo, itemRepo, recRepo, mock(RemediationSimulationRepository.class), verRepo,
                mock(RemediationStatusHistoryRepository.class), scanRepo, findingRepo,
                mock(SbomComponentRepository.class), mock(SourceFileRepository.class),
                mock(RiskEvaluationRunRepository.class), mock(ProjectRiskSummaryRepository.class),
                planService, mock(AuditService.class), mapper);

        RemediationDtos.VerificationRunDto verOut = verificationService.verifyPlan(dev, planId, nextScanId, "127.0.0.1");
        assertThat(verOut.overallOutcome()).isEqualTo(RemediationVerificationOutcome.INCONCLUSIVE.name());
        assertThat(verOut.inconclusiveCount()).isEqualTo(1);
        assertThat(verOut.verifiedResolvedCount()).isZero();
    }
}

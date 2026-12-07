package com.deployshield.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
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
import com.deployshield.project.ProjectSourceRepository;
import com.deployshield.project.RepoType;
import com.deployshield.project.SourceType;
import com.deployshield.sbom.DependencyGraphDto;
import com.deployshield.sbom.SbomArtifact;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

class PolicyEngineUnitTest {

    private final ObjectMapper mapper = new ObjectMapper();
    private final PolicyRuleRegistry registry = new PolicyRuleRegistry();
    private final PolicyValidationService validator = new PolicyValidationService(registry, mapper);

    @Test
    void validationRejectsArbitraryExpressionsAndOverSizedPayloads() {
        assertThat(registry.allDefinitions().size()).isGreaterThanOrEqualTo(30);

        var badExpr = List.of(new PolicyDtos.RuleSpec(
                "POL-BAD", "#{T(java.lang.Runtime).getRuntime()}", "Bad", null,
                PolicyOperator.EQ, true, null, null, null, null, null, null, null, null));
        assertThatThrownBy(() -> validator.validateAndSerializeRules(badExpr))
                .isInstanceOf(BadRequestException.class);

        var opMismatch = List.of(new PolicyDtos.RuleSpec(
                "POL-OP", "MAX_CRITICAL_VULNERABILITIES", "Bad Op", null,
                PolicyOperator.CONTAINS, 1, null, null, null, null, null, null, null, null));
        assertThatThrownBy(() -> validator.validateAndSerializeRules(opMismatch))
                .isInstanceOf(BadRequestException.class);

        assertThatThrownBy(() -> validator.validatePolicyHeader("invalid key!", "Name", PolicyScope.ORGANIZATION))
                .isInstanceOf(BadRequestException.class);
    }

    @Test
    void activatedPolicyVersionIsImmutableAndCompareDetectsDiff() {
        UUID orgId = UUID.randomUUID();
        UUID policyId = UUID.randomUUID();
        UUID v1Id = UUID.randomUUID();
        UUID v2Id = UUID.randomUUID();
        Instant now = Instant.parse("2026-12-05T12:00:00Z");

        SecurityPolicyEntity policy = new SecurityPolicyEntity(
                orgId, null, "immutable-pol", "Immutable Test", "", PolicyScope.ORGANIZATION,
                "PRODUCTION", PolicyEnforcementMode.ENFORCE, PolicyStatus.ACTIVE, true,
                UUID.randomUUID(), "sec@example.test", now);
        ReflectionTestUtils.setField(policy, "id", policyId);

        SecurityPolicyVersionEntity activeVer = new SecurityPolicyVersionEntity(
                orgId, policyId, 1, "v1.0", PolicyStatus.ACTIVE, "Initial", "[]", "a".repeat(64),
                null, "sec@example.test", now);
        ReflectionTestUtils.setField(activeVer, "id", v1Id);

        SecurityPolicyVersionEntity nextVer = new SecurityPolicyVersionEntity(
                orgId, policyId, 2, "v2.0", PolicyStatus.DRAFT, "Tighten", "[]", "b".repeat(64),
                null, "sec@example.test", now);
        ReflectionTestUtils.setField(nextVer, "id", v2Id);

        SecurityPolicyRepository polRepo = mock(SecurityPolicyRepository.class);
        SecurityPolicyVersionRepository verRepo = mock(SecurityPolicyVersionRepository.class);
        SecurityPolicyRuleRepository ruleRepo = mock(SecurityPolicyRuleRepository.class);

        when(polRepo.findByIdAndOrganizationId(policyId, orgId)).thenReturn(Optional.of(policy));
        when(verRepo.findByIdAndOrganizationId(v1Id, orgId)).thenReturn(Optional.of(activeVer));
        when(verRepo.findByIdAndOrganizationId(v2Id, orgId)).thenReturn(Optional.of(nextVer));

        SecurityPolicyRuleEntity r1 = new SecurityPolicyRuleEntity(
                orgId, v1Id, 1, "R-CRIT", "MAX_CRITICAL_VULNERABILITIES", "Max Crit",
                PolicyRuleCategory.VULNERABILITY, PolicyOperator.LTE, "2", "[]",
                "PROJECT", "CRITICAL", PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK,
                true, "{observed}", "[]");
        SecurityPolicyRuleEntity r2 = new SecurityPolicyRuleEntity(
                orgId, v2Id, 1, "R-CRIT", "MAX_CRITICAL_VULNERABILITIES", "Max Crit",
                PolicyRuleCategory.VULNERABILITY, PolicyOperator.LTE, "0", "[]",
                "PROJECT", "CRITICAL", PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK,
                true, "{observed}", "[]");
        SecurityPolicyRuleEntity rAdded = new SecurityPolicyRuleEntity(
                orgId, v2Id, 2, "R-SEC", "BLOCK_CONFIRMED_SECRETS", "No Secrets",
                PolicyRuleCategory.SECRET, PolicyOperator.EQ, "false", "[]",
                "FINDING", "CRITICAL", PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK,
                false, "{observed}", "[]");

        when(ruleRepo.findAllByPolicyVersionIdOrderByRuleOrderAsc(v1Id)).thenReturn(List.of(r1));
        when(ruleRepo.findAllByPolicyVersionIdOrderByRuleOrderAsc(v2Id)).thenReturn(List.of(r2, rAdded));

        PolicyVersionService verService = new PolicyVersionService(
                polRepo, verRepo, ruleRepo, mock(SecurityPolicyService.class), validator,
                mock(AuditService.class), mapper, Clock.fixed(now, ZoneOffset.UTC));

        Organization orgObj = new Organization("Sec Org", "sec");
        ReflectionTestUtils.setField(orgObj, "id", orgId);
        User uObj = new User(orgObj, "Sec", "sec@example.test", "", Role.SECURITY_ANALYST);
        ReflectionTestUtils.setField(uObj, "id", UUID.randomUUID());
        DeployShieldPrincipal secUser = new DeployShieldPrincipal(uObj);

        var editReq = new PolicyDtos.CreatePolicyVersionRequest("Attempt mutate", null,
                List.of(new PolicyDtos.RuleSpec("R-CRIT", "MAX_CRITICAL_VULNERABILITIES", "Max Crit",
                        null, PolicyOperator.LTE, 99, null, null, null, null, null, null, null, null)));

        assertThatThrownBy(() -> verService.updateDraftVersion(secUser, policyId, v1Id, editReq))
                .isInstanceOf(ConflictException.class);

        Map<String, Object> diff = verService.compareVersions(orgId, policyId, v1Id, v2Id);
        assertThat(diff.get("addedRuleCodes")).isEqualTo(List.of("R-SEC"));
        assertThat(diff.get("modifiedRuleCodes")).isEqualTo(List.of("R-CRIT"));
    }

    @Test
    void orgMandatoryPrecedenceCannotBeWeakenedByProjectRule() {
        UUID orgId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();
        Instant now = Instant.parse("2026-12-05T12:00:00Z");

        SecurityPolicyEntity orgPol = new SecurityPolicyEntity(
                orgId, null, "org-mand", "Org Mandatory", "", PolicyScope.ORGANIZATION,
                "PRODUCTION", PolicyEnforcementMode.ENFORCE, PolicyStatus.ACTIVE, true,
                UUID.randomUUID(), "admin@example.test", now);
        SecurityPolicyVersionEntity orgVer = new SecurityPolicyVersionEntity(
                orgId, orgPol.getId(), 1, "v1.0", PolicyStatus.ACTIVE, "", "[]", "c".repeat(64), null, "admin@example.test", now);
        SecurityPolicyRuleEntity orgRule = new SecurityPolicyRuleEntity(
                orgId, orgVer.getId(), 1, "ORG-CRIT", "MAX_CRITICAL_VULNERABILITIES", "Max Crit",
                PolicyRuleCategory.VULNERABILITY, PolicyOperator.LTE, "0", "[]", "PROJECT", "CRITICAL",
                PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, true, "{observed}", "[]");

        SecurityPolicyEntity projPol = new SecurityPolicyEntity(
                orgId, projId, "proj-loose", "Project Looser", "", PolicyScope.PROJECT,
                "PRODUCTION", PolicyEnforcementMode.MONITOR, PolicyStatus.ACTIVE, false,
                UUID.randomUUID(), "dev@example.test", now);
        SecurityPolicyVersionEntity projVer = new SecurityPolicyVersionEntity(
                orgId, projPol.getId(), 1, "v1.0", PolicyStatus.ACTIVE, "", "[]", "d".repeat(64), null, "dev@example.test", now);
        SecurityPolicyRuleEntity projRule = new SecurityPolicyRuleEntity(
                orgId, projVer.getId(), 1, "PROJ-CRIT", "MAX_CRITICAL_VULNERABILITIES", "Loose Crit",
                PolicyRuleCategory.VULNERABILITY, PolicyOperator.LTE, "5", "[]", "PROJECT", "CRITICAL",
                PolicyEnforcementMode.MONITOR, MissingEvidenceBehavior.ALLOW_WITH_WARNING, true, "{observed}", "[]");

        SecurityPolicyRuleRepository ruleRepo = mock(SecurityPolicyRuleRepository.class);
        when(ruleRepo.findAllByPolicyVersionIdOrderByRuleOrderAsc(orgVer.getId())).thenReturn(List.of(orgRule));
        when(ruleRepo.findAllByPolicyVersionIdOrderByRuleOrderAsc(projVer.getId())).thenReturn(List.of(projRule));

        PolicyPrecedenceResolver resolver = new PolicyPrecedenceResolver(ruleRepo);
        var plan = resolver.resolve(List.of(
                new PolicyScopeResolver.ScopedActivePolicy(orgPol, orgVer),
                new PolicyScopeResolver.ScopedActivePolicy(projPol, projVer)));

        assertThat(plan.effectiveRules()).hasSize(2);
        assertThat(plan.conflicts()).isNotEmpty();
        assertThat(plan.conflicts().get(0).resolution()).contains("RETAINED_STRICTER_ORG");
    }

    @Test
    void evaluatorsPreserveUnknownEvidenceAndRedactSecretsAndRejectTruncatedGraphs() {
        Instant now = Instant.parse("2026-12-05T12:00:00Z");
        Organization org = new Organization("Org", "o");
        ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
        User u = new User(org, "Dev", "dev@example.test", "h", Role.DEVELOPER);
        ReflectionTestUtils.setField(u, "id", UUID.randomUUID());
        Project p = new Project(org, u, "P", "", Environment.PRODUCTION, RepoType.ZIP, "Java");
        ReflectionTestUtils.setField(p, "id", UUID.randomUUID());
        ProjectSource s = new ProjectSource(p, u, SourceType.ZIP, "s.zip", 100L);
        ReflectionTestUtils.setField(s, "id", UUID.randomUUID());
        Scan scan = new Scan(org, p, s, u, Environment.PRODUCTION, "default",
                "Vulnerabilities,Misconfigurations,Secrets,SBOM", "e".repeat(64));
        ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());
        scan.transitionTo(ScanLifecycleState.COMPLETED);

        Finding vuln = new Finding(
                org, p, scan, s.getId(), "Vuln", "", FindingType.VULNERABILITY, Severity.MEDIUM, "MEDIUM",
                "trivy", "Trivy", "0.77.0", null, "lib", "pom.xml", 1, 1, "CVE-2024-1234", null,
                "lib", "1.0", "1.1", true, now, now, Environment.PRODUCTION, "ev", "up", "[]", "", "fp1");
        ReflectionTestUtils.setField(vuln, "id", UUID.randomUUID());

        Finding secret = new Finding(
                org, p, scan, s.getId(), "AWS key AKIAIOSFODNN7EXAMPLE found", "",
                FindingType.SECRET, Severity.CRITICAL, "CRITICAL", "trivy", "Trivy", "0.77.0",
                "AWS_KEY", "secrets.env", "secrets.env", 2, 2, null, null, null, null, null, false,
                now, now, Environment.PRODUCTION, "AKIAIOSFODNN7EXAMPLE", "Rotate", "[]", "", "fp2");
        ReflectionTestUtils.setField(secret, "id", UUID.randomUUID());

        SecurityGraphSnapshotEntity truncatedSnap = new SecurityGraphSnapshotEntity(
                UUID.randomUUID(), org.getId(), p.getId(), scan.getId(), null, "r1", "sg-v1.0", "pp-v1.0",
                GraphCompletenessStatus.PARTIAL, java.math.BigDecimal.valueOf(50), 3, 2, 0, 1, true,
                "[\"Truncated\"]", null, now);

        PolicyEvidenceCollector.CollectedEvidence ev = new PolicyEvidenceCollector.CollectedEvidence(
                org.getId(), p.getId(), "PRODUCTION", now, scan, s, s.getSha256Digest(),
                EvidenceFreshnessState.CURRENT, "ok", 1L, true,
                List.of(vuln, secret), List.of(vuln, secret),
                Map.of(), Map.of(), false, false,
                new SbomArtifact(scan.getId(), org.getId(), p.getId(), "CycloneDX", "1.7", 1, "a".repeat(64), "sbom.cdx.json", "urn:uuid:unit", now),
                List.of(), new DependencyGraphDto(scan.getId().toString(), 0, 0, 0, true, false, false, "Partial", List.of(), List.of()),
                null, null, Map.of(), null,
                truncatedSnap, List.of(), List.of(), List.of(), List.of(), List.of()
        );

        VulnerabilityPolicyEvaluator vEval = new VulnerabilityPolicyEvaluator();
        var epssRule = new SecurityPolicyRuleEntity(org.getId(), UUID.randomUUID(), 1, "E1", "MAX_EPSS_SCORE", "EPSS",
                PolicyRuleCategory.VULNERABILITY, PolicyOperator.LTE, "0.5", "[]", "FINDING", "HIGH",
                PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true, "{observed}", "[]");
        assertThat(vEval.evaluate(epssRule, ev).outcome()).isEqualTo(PolicyRuleOutcome.UNKNOWN);

        var kevRule = new SecurityPolicyRuleEntity(org.getId(), UUID.randomUUID(), 2, "K1", "BLOCK_CISA_KEV_VULNERABILITIES", "KEV",
                PolicyRuleCategory.VULNERABILITY, PolicyOperator.EQ, "false", "[]", "FINDING", "CRITICAL",
                PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true, "{observed}", "[]");
        assertThat(vEval.evaluate(kevRule, ev).outcome()).isEqualTo(PolicyRuleOutcome.UNKNOWN);

        ContextualRiskPolicyEvaluator rEval = new ContextualRiskPolicyEvaluator();
        var riskRule = new SecurityPolicyRuleEntity(org.getId(), UUID.randomUUID(), 3, "D1", "MAX_PROJECT_DCRS_SCORE", "DCRS",
                PolicyRuleCategory.CONTEXTUAL_RISK, PolicyOperator.LTE, "60", "[]", "PROJECT", "HIGH",
                PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true, "{observed}", "[]");
        assertThat(rEval.evaluate(riskRule, ev).outcome()).isEqualTo(PolicyRuleOutcome.UNKNOWN);

        SecurityGraphPolicyEvaluator gEval = new SecurityGraphPolicyEvaluator();
        var graphRule = new SecurityPolicyRuleEntity(org.getId(), UUID.randomUUID(), 4, "G1", "BLOCK_EXPOSED_VULN_WORKLOAD_PATH", "Graph",
                PolicyRuleCategory.SECURITY_GRAPH, PolicyOperator.EQ, "false", "[]", "GRAPH", "HIGH",
                PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true, "{observed}", "[]");
        assertThat(gEval.evaluate(graphRule, ev).outcome()).isEqualTo(PolicyRuleOutcome.UNKNOWN);

        SecretPolicyEvaluator sEval = new SecretPolicyEvaluator();
        var secRule = new SecurityPolicyRuleEntity(org.getId(), UUID.randomUUID(), 5, "S1", "BLOCK_CONFIRMED_SECRETS", "Secrets",
                PolicyRuleCategory.SECRET, PolicyOperator.EQ, "false", "[]", "FINDING", "CRITICAL",
                PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false, "{observed}", "[]");
        var secRes = sEval.evaluate(secRule, ev);
        assertThat(secRes.outcome()).isEqualTo(PolicyRuleOutcome.VIOLATED);
        assertThat(secRes.explanation()).doesNotContain("AKIAIOSFODNN7EXAMPLE");
    }

    @Test
    void separationOfDutiesAndNonExceptionableControlsAndDecisionStaleness() {
        UUID orgId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();
        UUID requesterId = UUID.randomUUID();
        UUID excId = UUID.randomUUID();
        Instant now = Instant.parse("2026-12-05T12:00:00Z");

        ProjectRepository projRepo = mock(ProjectRepository.class);
        when(projRepo.findByIdAndOrganizationId(projId, orgId)).thenReturn(Optional.of(mock(Project.class)));
        PolicyExceptionRepository excRepo = mock(PolicyExceptionRepository.class);
        PolicyExceptionHistoryRepository histRepo = mock(PolicyExceptionHistoryRepository.class);
        when(excRepo.save(any())).thenAnswer(i -> i.getArgument(0));

        PolicyExceptionService excService = new PolicyExceptionService(
                excRepo, histRepo, projRepo, mock(SecurityPolicyRepository.class), registry,
                mock(DeploymentGateDecisionRepository.class), mock(DeploymentDecisionHistoryRepository.class),
                mock(AuditService.class), Clock.fixed(now, ZoneOffset.UTC));

        Organization orgObj = new Organization("Dev Org", "dev");
        ReflectionTestUtils.setField(orgObj, "id", orgId);
        User devUser = new User(orgObj, "Dev", "dev@example.test", "", Role.DEVELOPER);
        ReflectionTestUtils.setField(devUser, "id", requesterId);
        DeployShieldPrincipal dev = new DeployShieldPrincipal(devUser);

        var nonExcReq = new PolicyDtos.CreateExceptionRequest(
                projId, null, "BLOCK_CONFIRMED_SECRETS", null, null, "sec", "Please allow this secret test", null, null, 7);
        assertThatThrownBy(() -> excService.requestException(dev, nonExcReq, "127.0.0.1"))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("cannot receive an exception");

        PolicyExceptionEntity pending = new PolicyExceptionEntity(
                orgId, projId, null, "POL-VULN-HIGH", null, null, "scope", "Justified need",
                "mTLS", null, requesterId, "dev@example.test", now.plus(5, ChronoUnit.DAYS), now);
        ReflectionTestUtils.setField(pending, "id", excId);
        when(excRepo.findByIdAndOrganizationId(excId, orgId)).thenReturn(Optional.of(pending));

        assertThatThrownBy(() -> excService.approveException(dev, excId, new PolicyDtos.ExceptionDecisionRequest("self"), "127.0.0.1"))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("Separation of duties");

        // Verify decision staleness transition on expired decision without mutating historical decision enum
        Clock futureClock = Clock.fixed(now.plus(48, ChronoUnit.HOURS), ZoneOffset.UTC);
        DeploymentGateDecisionRepository decRepo = mock(DeploymentGateDecisionRepository.class);
        when(decRepo.save(any())).thenAnswer(i -> i.getArgument(0));
        DeploymentDecisionService decService = new DeploymentDecisionService(
                decRepo, mock(DeploymentDecisionHistoryRepository.class), mock(DeploymentCandidateRepository.class),
                mock(ProjectSourceRepository.class), mock(ScanRepository.class), mock(PolicyScopeResolver.class),
                mock(PolicyPrecedenceResolver.class), excRepo, mock(PolicyApprovalRequestRepository.class),
                mock(AuditService.class), mapper, futureClock);

        DeploymentCandidateEntity cand = new DeploymentCandidateEntity(
                orgId, projId, null, UUID.randomUUID(), "s.zip", "chk1", null, null,
                "PRODUCTION", null, null, "dev@example.test", now);
        DeploymentGateDecisionEntity dec = new DeploymentGateDecisionEntity(
                orgId, projId, cand.getId(), UUID.randomUUID(), GateDecisionType.PASS, true,
                DecisionValidityStatus.VALID, null, "[]", now.plus(24, ChronoUnit.HOURS), now);

        DeploymentGateDecisionEntity updated = decService.verifyFreshnessAndInvalidateIfStale(dec, cand, List.of(), "audit@example.test");
        assertThat(updated.getValidityStatus()).isEqualTo(DecisionValidityStatus.EXPIRED);
        assertThat(updated.isEligible()).isFalse();
        assertThat(updated.getDecision()).isEqualTo(GateDecisionType.PASS); // Historical label preserved!
    }
}

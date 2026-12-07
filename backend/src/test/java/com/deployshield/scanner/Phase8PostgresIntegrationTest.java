package com.deployshield.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.deployshield.audit.AuditEventRepository;
import com.deployshield.common.Environment;
import com.deployshield.organization.Organization;
import com.deployshield.organization.OrganizationRepository;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.RepoType;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Phase8PostgresIntegrationTest {

    @DynamicPropertySource
    static void registerRunnerProps(DynamicPropertyRegistry registry) throws Exception {
        IsolatedScannerRunnerExtension.ensureStarted();
        registry.add("deployshield.scanner.runner.url", IsolatedScannerRunnerExtension::getUrl);
        registry.add("deployshield.scanner.runner.token", IsolatedScannerRunnerExtension::getToken);
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private AuditEventRepository auditEventRepository;
    @Autowired private PasswordEncoder passwordEncoder;

    @Test
    void phase8RealPolicyGateBlockExceptionCleanRescanPassInvalidationAndTenantIsolation() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        Organization orgA = organizationRepository.save(new Organization("Phase8 Org A " + tag, "p8-a-" + tag));
        Organization orgB = organizationRepository.save(new Organization("Phase8 Org B " + tag, "p8-b-" + tag));

        userRepository.save(new User(orgA, "Phase8 Analyst", "p8-analyst-" + tag + "@example.test",
                passwordEncoder.encode("StrongP8Pass#2026"), Role.SECURITY_ANALYST));
        User devA = userRepository.save(new User(orgA, "Phase8 Dev", "p8-dev-" + tag + "@example.test",
                passwordEncoder.encode("StrongP8Pass#2026"), Role.DEVELOPER));
        userRepository.save(new User(orgA, "Phase8 Reviewer", "p8-rev-" + tag + "@example.test",
                passwordEncoder.encode("StrongP8Pass#2026"), Role.REVIEWER));
        userRepository.save(new User(orgB, "Phase8 Outsider", "p8-out-" + tag + "@example.test",
                passwordEncoder.encode("StrongP8Pass#2026"), Role.ADMINISTRATOR));

        MockHttpSession analystSession = login("p8-analyst-" + tag + "@example.test", "StrongP8Pass#2026");
        MockHttpSession devSession = login("p8-dev-" + tag + "@example.test", "StrongP8Pass#2026");
        MockHttpSession reviewerSession = login("p8-rev-" + tag + "@example.test", "StrongP8Pass#2026");
        MockHttpSession outsiderSession = login("p8-out-" + tag + "@example.test", "StrongP8Pass#2026");

        Project proj = projectRepository.save(new Project(
                orgA, devA, "Policy Gate App " + tag, "Phase 8 Postgres test project",
                Environment.PRODUCTION, RepoType.ZIP, "Docker/Maven"));

        // 1. Verify registry + templates
        mockMvc.perform(get("/api/v1/policy-rule-registry").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").isNumber());
        mockMvc.perform(get("/api/v1/policy-templates").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(9));

        // 2. Developer cannot create/activate policy (RBAC 403), Analyst can
        String createPolicyBody = """
                {
                  "policyKey": "p8-prod-%s",
                  "name": "Phase8 Prod Baseline",
                  "description": "Blocks critical CVEs and confirmed secrets",
                  "scope": "ORGANIZATION",
                  "environmentScope": "PRODUCTION",
                  "enforcementMode": "ENFORCE",
                  "mandatory": true,
                  "rules": [
                    { "ruleCode": "R-SCAN", "ruleType": "REQUIRE_COMPLETED_SCAN", "operator": "EQ", "thresholdValue": true, "enforcementMode": "ENFORCE", "missingEvidenceBehavior": "BLOCK", "exceptionEligible": false },
                    { "ruleCode": "R-CRIT", "ruleType": "MAX_CRITICAL_VULNERABILITIES", "operator": "LTE", "thresholdValue": 0, "enforcementMode": "ENFORCE", "missingEvidenceBehavior": "BLOCK", "exceptionEligible": true },
                    { "ruleCode": "R-SEC", "ruleType": "BLOCK_CONFIRMED_SECRETS", "operator": "EQ", "thresholdValue": false, "enforcementMode": "ENFORCE", "missingEvidenceBehavior": "BLOCK", "exceptionEligible": false }
                  ]
                }
                """.formatted(tag);

        mockMvc.perform(post("/api/v1/policies").session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content(createPolicyBody))
                .andExpect(status().isForbidden());

        // Missing CSRF rejected
        mockMvc.perform(post("/api/v1/policies").session(analystSession)
                        .contentType(MediaType.APPLICATION_JSON).content(createPolicyBody))
                .andExpect(status().isForbidden());

        MvcResult polRes = mockMvc.perform(post("/api/v1/policies").session(analystSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content(createPolicyBody))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("DRAFT"))
                .andReturn();
        JsonNode polJson = objectMapper.readTree(polRes.getResponse().getContentAsString());
        String policyId = polJson.path("id").asText();
        String v1Id = polJson.path("versions").get(0).path("id").asText();

        // Activate v1.0 -> immutable!
        mockMvc.perform(post("/api/v1/policies/" + policyId + "/activate").session(analystSession).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACTIVE"));

        mockMvc.perform(patch("/api/v1/policies/" + policyId + "/versions/" + v1Id).session(analystSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"changeDescription\":\"Illegal edit\",\"rules\":[{\"ruleType\":\"REQUIRE_COMPLETED_SCAN\",\"operator\":\"EQ\",\"thresholdValue\":true}]}"))
                .andExpect(status().isConflict());

        // 3. Upload vulnerable fixture (policy-kev-block -> real Trivy CRITICAL CVE) and scan
        Path vulnDir = Path.of("..", "test-projects", "policy-kev-block").normalize();
        if (!Files.exists(vulnDir)) vulnDir = Path.of("test-projects", "policy-kev-block");
        String vulnSrcId = uploadZip(devSession, proj.getId(), "policy-kev-block.zip", zipFromDir(vulnDir));
        String vulnScanId = startAndWaitCompleted(devSession, proj.getId(), vulnSrcId);

        // 4. Dry-run draft simulation must NOT authorize deployment
        mockMvc.perform(post("/api/v1/projects/" + proj.getId() + "/policy-simulations")
                        .session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"scanId\":\"" + vulnScanId + "\",\"environment\":\"PRODUCTION\",\"draftVersionId\":\"" + v1Id + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authoritative").value(false))
                .andExpect(jsonPath("$.simulatedDecision").value("BLOCK"));

        // 5. Evaluate vulnerable candidate -> BLOCK with Phase 7 remediation hints
        MvcResult blockRes = mockMvc.perform(post("/api/v1/projects/" + proj.getId() + "/policy-gates/evaluate")
                        .session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"scanId\":\"" + vulnScanId + "\",\"environment\":\"PRODUCTION\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decision").value("BLOCK"))
                .andExpect(jsonPath("$.eligible").value(false))
                .andExpect(jsonPath("$.imageDigest").doesNotExist())
                .andExpect(jsonPath("$.artifactType").value("SOURCE_REVISION"))
                .andReturn();
        String blockedCandId = objectMapper.readTree(blockRes.getResponse().getContentAsString()).path("candidateId").asText();

        // 6. Exception workflow: dev requests, dev self-approval blocked (400), reviewer approves -> PASS, revoke -> INVALIDATED!
        MvcResult excRes = mockMvc.perform(post("/api/v1/policy-exceptions").session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"projectId\":\"" + proj.getId() + "\",\"policyId\":\"" + policyId
                                + "\",\"ruleCode\":\"R-CRIT\",\"candidateId\":\"" + blockedCandId
                                + "\",\"justification\":\"Mitigated temporarily via isolated network egress policy\",\"durationDays\":7}"))
                .andExpect(status().isCreated())
                .andReturn();
        String excId = objectMapper.readTree(excRes.getResponse().getContentAsString()).path("id").asText();

        // Self-approval blocked!
        mockMvc.perform(post("/api/v1/policy-exceptions/" + excId + "/approve").session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"comment\":\"self\"}"))
                .andExpect(status().isForbidden());

        // Non-exceptionable secret rule rejected
        mockMvc.perform(post("/api/v1/policy-exceptions").session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"projectId\":\"" + proj.getId() + "\",\"ruleCode\":\"BLOCK_CONFIRMED_SECRETS\",\"justification\":\"Try waive secret\",\"durationDays\":5}"))
                .andExpect(status().isBadRequest());

        // Reviewer approves exception -> re-evaluate blocked candidate -> PASS
        mockMvc.perform(post("/api/v1/policy-exceptions/" + excId + "/approve").session(reviewerSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"comment\":\"Approved compensating filter\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"));

        mockMvc.perform(post("/api/v1/deployment-candidates/" + blockedCandId + "/evaluate")
                        .session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decision").value("PASS"))
                .andExpect(jsonPath("$.eligible").value(true));

        // Revoke exception -> eligibility immediately INVALIDATED!
        mockMvc.perform(post("/api/v1/policy-exceptions/" + excId + "/revoke").session(reviewerSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"comment\":\"Revoke temp bypass\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REVOKED"));

        mockMvc.perform(get("/api/v1/deployment-candidates/" + blockedCandId + "/eligibility").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.validityStatus").value("INVALIDATED"))
                .andExpect(jsonPath("$.eligible").value(false));

        // 7. Upload clean hardened source -> rescan -> evaluate -> PASS without exceptions!
        Path cleanDir = Path.of("..", "test-projects", "policy-clean-pass").normalize();
        if (!Files.exists(cleanDir)) cleanDir = Path.of("test-projects", "policy-clean-pass");
        String cleanSrcId = uploadZip(devSession, proj.getId(), "policy-clean-pass.zip", zipFromDir(cleanDir));
        String cleanScanId = startAndWaitCompleted(devSession, proj.getId(), cleanSrcId);

        MvcResult passRes = mockMvc.perform(post("/api/v1/projects/" + proj.getId() + "/policy-gates/evaluate")
                        .session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"scanId\":\"" + cleanScanId + "\",\"environment\":\"PRODUCTION\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decision").value("PASS"))
                .andExpect(jsonPath("$.eligible").value(true))
                .andReturn();
        String cleanCandId = objectMapper.readTree(passRes.getResponse().getContentAsString()).path("candidateId").asText();

        // 8. Activate new policy v2 -> prior clean PASS automatically becomes INVALIDATED due to active policy drift!
        mockMvc.perform(post("/api/v1/policies/" + policyId + "/versions/" + v1Id + "/restore")
                        .session(analystSession).with(csrf()))
                .andExpect(status().isCreated());
        mockMvc.perform(post("/api/v1/policies/" + policyId + "/activate").session(analystSession).with(csrf()))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/deployment-candidates/" + cleanCandId + "/eligibility").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.validityStatus").value("INVALIDATED"))
                .andExpect(jsonPath("$.eligible").value(false))
                .andExpect(jsonPath("$.decision").value("PASS")); // Historical label preserved!

        // 9. Cross-tenant Org B isolation
        mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/deployment-decisions").session(outsiderSession))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/deployment-candidates/" + cleanCandId + "/eligibility").session(outsiderSession))
                .andExpect(status().isNotFound());

        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM security_policies", Long.class)).isGreaterThan(0L);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM deployment_candidates", Long.class)).isGreaterThanOrEqualTo(2L);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM policy_evaluation_runs", Long.class)).isGreaterThan(0L);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM deployment_gate_decisions", Long.class)).isGreaterThan(0L);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM policy_exceptions", Long.class)).isGreaterThan(0L);
        assertThat(auditEventRepository.count()).isGreaterThan(0);
    }

    private MockHttpSession login(String email, String password) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/auth/login").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) res.getRequest().getSession(false);
    }

    private String uploadZip(MockHttpSession session, UUID projectId, String name, byte[] zipBytes) throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", name, "application/zip", zipBytes);
        MvcResult res = mockMvc.perform(multipart("/api/v1/projects/" + projectId + "/uploads")
                        .file(file).session(session).with(csrf()))
                .andExpect(status().isCreated())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString()).path("source").path("id").asText();
    }

    private String startAndWaitCompleted(MockHttpSession session, UUID projectId, String sourceId) throws Exception {
        MvcResult start = mockMvc.perform(post("/api/v1/scans").session(session).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"projectId\":\"" + projectId + "\",\"sourceId\":\"" + sourceId
                                + "\",\"scanners\":[\"Vulnerabilities\",\"Misconfigurations\",\"Secrets\",\"SBOM\"],\"environment\":\"Production\",\"policyProfile\":\"Production\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        String scanId = objectMapper.readTree(start.getResponse().getContentAsString()).path("scanId").asText();
        for (int i = 0; i < 60; i++) {
            MvcResult poll = mockMvc.perform(get("/api/v1/scans/" + scanId).session(session))
                    .andExpect(status().isOk()).andReturn();
            String st = objectMapper.readTree(poll.getResponse().getContentAsString()).path("status").asText();
            if ("COMPLETED".equals(st)) {
                return scanId;
            }
            if ("FAILED".equals(st) || "CANCELLED".equals(st)) {
                throw new AssertionError("Scan finished unexpectedly: " + st);
            }
            Thread.sleep(500);
        }
        throw new AssertionError("Timed out waiting for scan " + scanId);
    }

    private static byte[] zipFromDir(Path dir) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipArchiveOutputStream zos = new ZipArchiveOutputStream(baos)) {
            try (var stream = Files.walk(dir)) {
                for (Path p : stream.filter(Files::isRegularFile).toList()) {
                    String rel = dir.relativize(p).toString().replace('\\', '/');
                    ZipArchiveEntry entry = new ZipArchiveEntry(rel);
                    zos.putArchiveEntry(entry);
                    zos.write(Files.readAllBytes(p));
                    zos.closeArchiveEntry();
                }
            }
        }
        return baos.toByteArray();
    }
}

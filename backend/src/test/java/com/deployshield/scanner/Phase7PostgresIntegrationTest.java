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
import com.deployshield.finding.FindingRepository;
import com.deployshield.graph.SecurityGraphSnapshotRepository;
import com.deployshield.organization.Organization;
import com.deployshield.organization.OrganizationRepository;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.RepoType;
import com.deployshield.remediation.RemediationPlanRepository;
import com.deployshield.remediation.RemediationRecommendationRepository;
import com.deployshield.remediation.RemediationSimulationRepository;
import com.deployshield.remediation.RemediationVerificationRunRepository;
import com.deployshield.risk.RiskEvaluationRunRepository;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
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
class Phase7PostgresIntegrationTest {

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
    @Autowired private FindingRepository findingRepository;
    @Autowired private RiskEvaluationRunRepository riskRunRepository;
    @Autowired private SecurityGraphSnapshotRepository graphSnapshotRepository;
    @Autowired private RemediationRecommendationRepository recommendationRepository;
    @Autowired private RemediationSimulationRepository simulationRepository;
    @Autowired private RemediationPlanRepository planRepository;
    @Autowired private RemediationVerificationRunRepository verificationRepository;
    @Autowired private AuditEventRepository auditEventRepository;
    @Autowired private PasswordEncoder passwordEncoder;

    @Test
    void phase7EndToEndRemediationSimulationOptimizationPlanRescanVerificationAndTenantIsolation() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        Organization orgA = organizationRepository.save(new Organization("Phase7 Org A " + tag, "p7-a-" + tag));
        Organization orgB = organizationRepository.save(new Organization("Phase7 Org B " + tag, "p7-b-" + tag));

        User devA = userRepository.save(new User(orgA, "Phase7 Dev", "p7-dev-" + tag + "@example.test",
                passwordEncoder.encode("StrongP7Pass#2026"), Role.DEVELOPER));
        userRepository.save(new User(orgA, "Phase7 Reviewer", "p7-rev-" + tag + "@example.test",
                passwordEncoder.encode("StrongP7Pass#2026"), Role.REVIEWER));
        userRepository.save(new User(orgB, "Phase7 Outsider", "p7-out-" + tag + "@example.test",
                passwordEncoder.encode("StrongP7Pass#2026"), Role.ADMINISTRATOR));

        MockHttpSession devSession = login("p7-dev-" + tag + "@example.test", "StrongP7Pass#2026");
        MockHttpSession reviewerSession = login("p7-rev-" + tag + "@example.test", "StrongP7Pass#2026");
        MockHttpSession outsiderSession = login("p7-out-" + tag + "@example.test", "StrongP7Pass#2026");

        // 1. Upload vulnerable Compose + Dockerfile baseline
        Project proj = projectRepository.save(new Project(
                orgA, devA, "p7-compose-" + tag, "Phase 7 remediation lifecycle fixture",
                Environment.PRODUCTION, RepoType.ZIP, "Docker Compose"));

        byte[] baseZip = zipFromDir(Path.of("../test-projects/remed-compose-exposure").toAbsolutePath().normalize());
        String baseSourceId = uploadZip(devSession, proj.getId(), "remed-base.zip", baseZip);
        String baseScanId = startAndWaitCompleted(devSession, proj.getId(), baseSourceId);

        long baseFindingsCount = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(proj.getId(), UUID.fromString(baseScanId)).size();
        long baseRiskRunsCount = riskRunRepository.count();
        long baseGraphsCount = graphSnapshotRepository.count();
        assertThat(baseFindingsCount).isGreaterThan(0);

        // 2. Verify recommendations generated automatically with safe diffs and no fabricated fixes
        MvcResult recRes = mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/remediations/recommendations").session(devSession))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode recs = objectMapper.readTree(recRes.getResponse().getContentAsString());
        assertThat(recs.isArray()).isTrue();
        assertThat(recs.size()).isGreaterThan(0);

        List<String> simIds = new ArrayList<>();
        String firstRecId = recs.get(0).path("id").asText();
        for (JsonNode r : recs) {
            if (r.path("simulationSupported").asBoolean()) {
                simIds.add(r.path("id").asText());
            }
            if (simIds.size() >= 3) break;
        }
        assertThat(simIds).isNotEmpty();

        mockMvc.perform(get("/api/v1/remediations/" + firstRecId).session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.recommendation.id").value(firstRecId));

        // 3. Run What-If Simulation & check baseline entities untouched in PostgreSQL
        MvcResult simRes = mockMvc.perform(post("/api/v1/projects/" + proj.getId() + "/remediation-simulations")
                        .session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(java.util.Map.of(
                                "name", "Harden Compose Stack",
                                "recommendationIds", simIds))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMPLETED"))
                .andExpect(jsonPath("$.simulationAlgorithmVersion").value("sim-dcrs-v1.0"))
                .andReturn();
        JsonNode simJson = objectMapper.readTree(simRes.getResponse().getContentAsString());
        String simulationId = simJson.path("id").asText();

        assertThat(findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(proj.getId(), UUID.fromString(baseScanId)).size())
                .isEqualTo(baseFindingsCount);
        assertThat(riskRunRepository.count()).isEqualTo(baseRiskRunsCount);
        assertThat(graphSnapshotRepository.count()).isEqualTo(baseGraphsCount);

        // 4. Bounded Optimization check
        mockMvc.perform(post("/api/v1/projects/" + proj.getId() + "/remediation-optimization")
                        .session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"maxActions\":3,\"maxEffortPoints\":10,\"quickWinsOnly\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.algorithmName").value("bounded-greedy-marginal-v1.0"))
                .andExpect(jsonPath("$.selectedSteps.length()").isNumber());

        // 5. Create Remediation Plan & confirm manual VERIFIED guard rejects fake completion
        MvcResult planRes = mockMvc.perform(post("/api/v1/projects/" + proj.getId() + "/remediation-plans")
                        .session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(java.util.Map.of(
                                "title", "Phase 7 Hardening Plan",
                                "notes", "PostgreSQL E2E validation",
                                "sourceSimulationId", simulationId,
                                "recommendationIds", simIds))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items.length()").value(simIds.size()))
                .andReturn();
        JsonNode planJson = objectMapper.readTree(planRes.getResponse().getContentAsString());
        String planId = planJson.path("id").asText();
        String itemId = planJson.path("items").get(0).path("id").asText();

        mockMvc.perform(patch("/api/v1/remediation-plans/" + planId + "/items/" + itemId)
                        .session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"VERIFIED\",\"notes\":\"Cannot bypass verification\"}"))
                .andExpect(status().isBadRequest());

        mockMvc.perform(patch("/api/v1/remediation-plans/" + planId + "/items/" + itemId)
                        .session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"IN_PROGRESS\",\"notes\":\"Hardening applied locally\"}"))
                .andExpect(status().isOk());

        // 6. Upload hardened revision, rescan, and run real verification against subsequent scan
        byte[] fixedZip = zipFromDir(Path.of("../test-projects/remed-compose-hardened").toAbsolutePath().normalize());
        String fixedSourceId = uploadZip(devSession, proj.getId(), "remed-hardened.zip", fixedZip);
        String nextScanId = startAndWaitCompleted(devSession, proj.getId(), fixedSourceId);

        mockMvc.perform(post("/api/v1/remediation-plans/" + planId + "/verify")
                        .session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"verificationScanId\":\"" + nextScanId + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verificationScanId").value(nextScanId))
                .andExpect(jsonPath("$.overallOutcome").value("VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE"))
                .andExpect(jsonPath("$.verifiedResolvedCount").value(3));

        // Analytics check
        mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/remediations/analytics").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalActionableRecommendations").isNumber())
                .andExpect(jsonPath("$.verifiedCorrectiveActionsCount").value(3));

        // 7. RBAC, CSRF & Tenant Isolation
        mockMvc.perform(post("/api/v1/projects/" + proj.getId() + "/remediations/generate").session(reviewerSession).with(csrf()))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/projects/" + proj.getId() + "/remediation-simulations")
                        .session(devSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"No CSRF\",\"recommendationIds\":[]}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/remediations/recommendations").session(outsiderSession))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/remediation-plans/" + planId).session(outsiderSession))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/remediation-simulations/" + simulationId).session(outsiderSession))
                .andExpect(status().isNotFound());

        // 8. Secret redaction enforcement on remed-no-fix-and-secret fixture
        Project projSec = projectRepository.save(new Project(
                orgA, devA, "p7-secrets-" + tag, "Secret redaction",
                Environment.DEVELOPMENT, RepoType.ZIP, "Env"));
        byte[] secretZip = zipFromDir(Path.of("../test-projects/remed-no-fix-and-secret").toAbsolutePath().normalize());
        String secSrc = uploadZip(devSession, projSec.getId(), "secrets.zip", secretZip);
        startAndWaitCompleted(devSession, projSec.getId(), secSrc);

        MvcResult secRecRes = mockMvc.perform(get("/api/v1/projects/" + projSec.getId() + "/remediations/recommendations").session(devSession))
                .andExpect(status().isOk()).andReturn();
        assertThat(secRecRes.getResponse().getContentAsString()).doesNotContain("AKIAIOSFODNN7EXAMPLE");

        assertThat(recommendationRepository.count()).isGreaterThan(0);
        assertThat(simulationRepository.count()).isGreaterThan(0);
        assertThat(planRepository.count()).isGreaterThan(0);
        assertThat(verificationRepository.count()).isGreaterThan(0);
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
                throw new AssertionError("Scan finished with unexpected state: " + st);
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

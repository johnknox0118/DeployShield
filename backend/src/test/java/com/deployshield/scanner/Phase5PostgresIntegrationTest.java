package com.deployshield.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.deployshield.audit.AuditEventRepository;
import com.deployshield.common.Environment;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.organization.Organization;
import com.deployshield.organization.OrganizationRepository;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.RepoType;
import com.deployshield.risk.AssetContextHistoryRepository;
import com.deployshield.risk.DeploymentEvidenceRepository;
import com.deployshield.risk.FindingRiskAssessmentRepository;
import com.deployshield.risk.RiskEvaluationRunRepository;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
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
class Phase5PostgresIntegrationTest {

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
    @Autowired private AuditEventRepository auditEventRepository;
    @Autowired private RiskEvaluationRunRepository runRepository;
    @Autowired private FindingRiskAssessmentRepository assessmentRepository;
    @Autowired private DeploymentEvidenceRepository evidenceRepository;
    @Autowired private AssetContextHistoryRepository assetContextHistoryRepository;
    @Autowired private PasswordEncoder passwordEncoder;

    @Test
    void phase5ContextualRiskLifecycleProfilesAssetContextHistoryAndTenantIsolationWorkEndToEnd() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        Organization orgA = organizationRepository.save(new Organization("Phase5 Org A " + tag, "p5-a-" + tag));
        Organization orgB = organizationRepository.save(new Organization("Phase5 Org B " + tag, "p5-b-" + tag));

        User adminA = userRepository.save(new User(orgA, "Phase5 Admin", "p5-admin-" + tag + "@example.test",
                passwordEncoder.encode("StrongPass#2026"), Role.ADMINISTRATOR));
        userRepository.save(new User(orgA, "Phase5 Reviewer", "p5-rev-" + tag + "@example.test",
                passwordEncoder.encode("StrongPass#2026"), Role.REVIEWER));
        userRepository.save(new User(orgB, "Phase5 Outsider", "p5-out-" + tag + "@example.test",
                passwordEncoder.encode("StrongPass#2026"), Role.ADMINISTRATOR));

        MockHttpSession adminSession = login("p5-admin-" + tag + "@example.test", "StrongPass#2026");
        MockHttpSession reviewerSession = login("p5-rev-" + tag + "@example.test", "StrongPass#2026");
        MockHttpSession outsiderSession = login("p5-out-" + tag + "@example.test", "StrongPass#2026");

        // Project name misleadingly says "production-gateway" while Asset Context starts unconfigured!
        Project projPublic = projectRepository.save(new Project(
                orgA, adminA, "production-gateway-" + tag, "Public K8s fixture",
                Environment.PRODUCTION, RepoType.ZIP, "Node.js"));
        Project projRestricted = projectRepository.save(new Project(
                orgA, adminA, "internal-sandbox-" + tag, "Restricted internal fixture",
                Environment.DEVELOPMENT, RepoType.ZIP, "Java"));

        byte[] publicZip = zipFromDir(Path.of("../test-projects/risk-moderate-kev-public").toAbsolutePath().normalize());
        byte[] restrictedZip = zipFromDir(Path.of("../test-projects/risk-high-cvss-restricted").toAbsolutePath().normalize());

        String srcPublic = uploadZip(adminSession, projPublic.getId(), "public.zip", publicZip);
        String scanPublicId = startAndWaitCompleted(adminSession, projPublic.getId(), srcPublic);

        String srcRestricted = uploadZip(adminSession, projRestricted.getId(), "restricted.zip", restrictedZip);
        startAndWaitCompleted(adminSession, projRestricted.getId(), srcRestricted);

        // 1. Verify initial DCRS summary, runs, static deployment evidence & default unconfigured asset context
        mockMvc.perform(get("/api/v1/projects/" + projPublic.getId() + "/asset-context").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.configured").value(false))
                .andExpect(jsonPath("$.environmentTier").value("UNKNOWN"));

        assertThat(evidenceRepository.findAllByScanIdOrderByFilePathAscLineStartAsc(UUID.fromString(scanPublicId))).isNotEmpty();
        assertThat(runRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projPublic.getId(), orgA.getId())).hasSize(1);

        mockMvc.perform(get("/api/v1/projects/" + projPublic.getId() + "/risk/summary").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.profileKey").value("default-research-v1"))
                .andExpect(jsonPath("$.algorithmVersion").value("dcrs-v1.0"))
                .andExpect(jsonPath("$.projectRiskIndex").isNumber());

        // Verify legacy endpoint compatibility (/projects/{id}/risk)
        mockMvc.perform(get("/api/v1/projects/" + projPublic.getId() + "/risk").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].findingId").isString())
                .andExpect(jsonPath("$[0].contextualRiskScore").isNumber());

        // Verify finding-level explainability endpoint
        List<Finding> pubFindings = findingRepository.findAllByScanIdOrderByCreatedAtAsc(UUID.fromString(scanPublicId));
        assertThat(pubFindings).isNotEmpty();
        UUID targetFindingId = pubFindings.get(0).getId();

        mockMvc.perform(get("/api/v1/findings/" + targetFindingId + "/risk").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingId").value(targetFindingId.toString()))
                .andExpect(jsonPath("$.factors.length()").value(8))
                .andExpect(jsonPath("$.explanation").isString());

        // 2. Configure Asset Context + trigger reassessment -> verify immutable run history appends Run #2
        mockMvc.perform(put("/api/v1/projects/" + projPublic.getId() + "/asset-context").session(adminSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"environmentTier\":\"PRODUCTION\",\"businessCriticality\":\"CRITICAL\",\"dataSensitivity\":\"RESTRICTED\",\"serviceImportance\":\"TIER_1\",\"justification\":\"Public customer checkout API\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.configured").value(true))
                .andExpect(jsonPath("$.environmentTier").value("PRODUCTION"));

        assertThat(assetContextHistoryRepository.findAllByProjectIdAndOrganizationIdOrderByChangedAtDesc(projPublic.getId(), orgA.getId())).hasSize(1);

        MvcResult reassessRes = mockMvc.perform(post("/api/v1/projects/" + projPublic.getId() + "/risk/reassess")
                        .session(adminSession).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.projectRiskIndex").isNumber())
                .andReturn();
        double publicIndexAfter = objectMapper.readTree(reassessRes.getResponse().getContentAsString()).path("projectRiskIndex").asDouble();

        MvcResult restrictedRes = mockMvc.perform(get("/api/v1/projects/" + projRestricted.getId() + "/risk/summary").session(adminSession))
                .andExpect(status().isOk()).andReturn();
        double restrictedIndex = objectMapper.readTree(restrictedRes.getResponse().getContentAsString()).path("projectRiskIndex").asDouble();
        assertThat(publicIndexAfter).isGreaterThan(restrictedIndex);

        mockMvc.perform(get("/api/v1/projects/" + projPublic.getId() + "/risk/history").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2));

        // 3. Risk Scoring Profiles: baseline protected against overwrite, custom profile creation/activation works
        mockMvc.perform(post("/api/v1/admin/risk-profiles").session(adminSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"profileKey\":\"default-research-v1\",\"name\":\"OverwriteAttempt\",\"weights\":{\"VULNERABILITY_SEVERITY\":0.25,\"EPSS_PROBABILITY\":0.15,\"KEV_EVIDENCE\":0.15,\"DEPLOYMENT_EXPOSURE\":0.15,\"CONTAINER_PRIVILEGE\":0.10,\"DEPENDENCY_CONTEXT\":0.05,\"ASSET_CRITICALITY\":0.10,\"SECURITY_CONTROL_WEAKNESS\":0.05},\"thresholds\":{\"CRITICAL\":80,\"HIGH\":60,\"MEDIUM\":40,\"LOW\":20,\"MINIMAL\":0},\"minEvidenceCoverage\":30}"))
                .andExpect(status().isConflict());

        MvcResult profRes = mockMvc.perform(post("/api/v1/admin/risk-profiles").session(adminSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"profileKey\":\"org-exposure-focus-" + tag + "\",\"name\":\"Exposure Priority\",\"description\":\"Exposure-weighted profile\",\"weights\":{\"VULNERABILITY_SEVERITY\":0.20,\"EPSS_PROBABILITY\":0.10,\"KEV_EVIDENCE\":0.10,\"DEPLOYMENT_EXPOSURE\":0.25,\"CONTAINER_PRIVILEGE\":0.15,\"DEPENDENCY_CONTEXT\":0.05,\"ASSET_CRITICALITY\":0.10,\"SECURITY_CONTROL_WEAKNESS\":0.05},\"thresholds\":{\"CRITICAL\":75,\"HIGH\":55,\"MEDIUM\":35,\"LOW\":15,\"MINIMAL\":0},\"minEvidenceCoverage\":30}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.activeVersionLabel").value("1.0.0"))
                .andReturn();
        String customProfId = objectMapper.readTree(profRes.getResponse().getContentAsString()).path("id").asText();

        mockMvc.perform(post("/api/v1/admin/risk-profiles/" + customProfId + "/activate").session(adminSession).with(csrf()))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/risk/analytics").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assessedFindingsCount").isNumber());

        // 4. RBAC & Cross-Tenant Isolation
        mockMvc.perform(post("/api/v1/admin/risk-profiles").session(reviewerSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"profileKey\":\"rev-fail\",\"name\":\"Fail\",\"weights\":{},\"thresholds\":{}}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(put("/api/v1/projects/" + projPublic.getId() + "/asset-context").session(reviewerSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"environmentTier\":\"PRODUCTION\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/projects/" + projPublic.getId() + "/risk/summary").session(outsiderSession))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/findings/" + targetFindingId + "/risk").session(outsiderSession))
                .andExpect(status().isNotFound());

        assertThat(assessmentRepository.count()).isGreaterThan(0);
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

package com.deployshield.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.deployshield.audit.AuditEventRepository;
import com.deployshield.common.Environment;
import com.deployshield.graph.SecurityGraphSnapshotRepository;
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
class Phase6PostgresIntegrationTest {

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
    @Autowired private SecurityGraphSnapshotRepository snapshotRepository;
    @Autowired private AuditEventRepository auditEventRepository;
    @Autowired private PasswordEncoder passwordEncoder;

    @Test
    void phase6SecurityGraphLifecyclePathsComparisonRedactionAndTenantIsolationWorkAgainstRealPostgresAndTrivy() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        Organization orgA = organizationRepository.save(new Organization("Phase6 Org A " + tag, "p6-a-" + tag));
        Organization orgB = organizationRepository.save(new Organization("Phase6 Org B " + tag, "p6-b-" + tag));

        User devA = userRepository.save(new User(orgA, "Phase6 Dev", "p6-dev-" + tag + "@example.test",
                passwordEncoder.encode("StrongP6Pass#2026"), Role.DEVELOPER));
        userRepository.save(new User(orgA, "Phase6 Reviewer", "p6-rev-" + tag + "@example.test",
                passwordEncoder.encode("StrongP6Pass#2026"), Role.REVIEWER));
        userRepository.save(new User(orgB, "Phase6 Outsider", "p6-out-" + tag + "@example.test",
                passwordEncoder.encode("StrongP6Pass#2026"), Role.ADMINISTRATOR));

        MockHttpSession devSession = login("p6-dev-" + tag + "@example.test", "StrongP6Pass#2026");
        MockHttpSession reviewerSession = login("p6-rev-" + tag + "@example.test", "StrongP6Pass#2026");
        MockHttpSession outsiderSession = login("p6-out-" + tag + "@example.test", "StrongP6Pass#2026");

        // 1. Project A: K8s Ingress + Selector Match + Orphan Selector Mismatch
        Project projK8s = projectRepository.save(new Project(
                orgA, devA, "k8s-selector-stack-" + tag, "Phase 6 K8s graph fixture",
                Environment.PRODUCTION, RepoType.ZIP, "Kubernetes"));

        byte[] k8sZip = zipFromDir(Path.of("../test-projects/graph-k8s-selector-mismatch").toAbsolutePath().normalize());
        String k8sSourceId = uploadZip(devSession, projK8s.getId(), "graph-k8s.zip", k8sZip);
        String k8sScanId = startAndWaitCompleted(devSession, projK8s.getId(), k8sSourceId);

        // Verify scan-triggered Phase 6 snapshot exists automatically in PostgreSQL
        assertThat(snapshotRepository.findAllByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(projK8s.getId(), orgA.getId()))
                .hasSize(1);

        MvcResult graphRes1 = mockMvc.perform(get("/api/v1/projects/" + projK8s.getId() + "/security-graph").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.snapshot.id").isString())
                .andExpect(jsonPath("$.snapshot.triggerType").value("INITIAL_SCAN"))
                .andExpect(jsonPath("$.snapshot.completenessStatus").value("PARTIAL"))
                .andExpect(jsonPath("$.nodes.length()").value(org.hamcrest.Matchers.greaterThan(4)))
                .andExpect(jsonPath("$.paths.length()").value(org.hamcrest.Matchers.greaterThan(0)))
                .andReturn();
        JsonNode g1 = objectMapper.readTree(graphRes1.getResponse().getContentAsString());
        String snap1Id = g1.path("snapshot").path("id").asText();
        String firstNodeId = g1.path("nodes").get(0).path("id").asText();
        String firstEdgeId = g1.path("edges").get(0).path("id").asText();
        String firstPathId = g1.path("paths").get(0).path("id").asText();

        // Confirm unmatched orphan-svc does NOT have a fabricated ROUTES_TO edge to internal-worker
        boolean fabricatedOrphanRoute = false;
        for (JsonNode e : g1.path("edges")) {
            if ("ROUTES_TO".equals(e.path("relationshipType").asText())
                    && e.path("explanation").asText().contains("orphan-svc")) {
                fabricatedOrphanRoute = true;
            }
        }
        assertThat(fabricatedOrphanRoute).isFalse();

        // Inspect scan graph, node detail, edge detail, path detail, and analytics
        mockMvc.perform(get("/api/v1/scans/" + k8sScanId + "/security-graph").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.snapshot.id").value(snap1Id));

        mockMvc.perform(get("/api/v1/projects/" + projK8s.getId() + "/graph").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nodes.length()").value(org.hamcrest.Matchers.greaterThan(4)));

        mockMvc.perform(get("/api/v1/security-graphs/" + snap1Id + "/nodes/" + firstNodeId).session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.node.id").value(firstNodeId));

        mockMvc.perform(get("/api/v1/security-graphs/" + snap1Id + "/edges/" + firstEdgeId).session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.edge.id").value(firstEdgeId));

        mockMvc.perform(get("/api/v1/security-graphs/" + snap1Id + "/paths/" + firstPathId).session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(firstPathId))
                .andExpect(jsonPath("$.priorityRationale").isString())
                .andExpect(jsonPath("$.limitationsNote").isString());

        mockMvc.perform(get("/api/v1/projects/" + projK8s.getId() + "/security-graph/analytics").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalSnapshots").value(1));

        // 2. Regenerate snapshot -> creates immutable snapshot #2 without overwriting snapshot #1
        MvcResult regenRes = mockMvc.perform(post("/api/v1/projects/" + projK8s.getId() + "/security-graph/regenerate")
                        .session(devSession).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.snapshot.triggerType").value("MANUAL_REGENERATE"))
                .andReturn();
        String snap2Id = objectMapper.readTree(regenRes.getResponse().getContentAsString()).path("snapshot").path("id").asText();
        assertThat(snap2Id).isNotEqualTo(snap1Id);

        mockMvc.perform(get("/api/v1/projects/" + projK8s.getId() + "/security-graphs").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2));

        mockMvc.perform(get("/api/v1/projects/" + projK8s.getId() + "/security-graphs/compare")
                        .param("baselineGraphId", snap1Id)
                        .param("targetGraphId", snap2Id)
                        .session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.interpretationNote").isString());

        // 3. RBAC & Cross-Tenant Isolation
        mockMvc.perform(post("/api/v1/projects/" + projK8s.getId() + "/security-graph/regenerate")
                        .session(reviewerSession).with(csrf()))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/projects/" + projK8s.getId() + "/security-graph").session(outsiderSession))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/security-graphs/" + snap1Id).session(outsiderSession))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/security-graphs/" + snap1Id + "/nodes/" + firstNodeId).session(outsiderSession))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/security-graphs/" + snap1Id + "/paths/" + firstPathId).session(outsiderSession))
                .andExpect(status().isNotFound());

        // 4. Secret Redaction Enforcement on synthetic-secrets fixture
        Project projSec = projectRepository.save(new Project(
                orgA, devA, "secret-redaction-graph-" + tag, "Redaction check",
                Environment.DEVELOPMENT, RepoType.ZIP, "Env"));
        byte[] secretZip = zipFromDir(Path.of("../test-projects/synthetic-secrets").toAbsolutePath().normalize());
        String secretSrc = uploadZip(devSession, projSec.getId(), "secrets.zip", secretZip);
        startAndWaitCompleted(devSession, projSec.getId(), secretSrc);

        MvcResult secGraphRes = mockMvc.perform(get("/api/v1/projects/" + projSec.getId() + "/security-graph").session(devSession))
                .andExpect(status().isOk())
                .andReturn();
        String secJson = secGraphRes.getResponse().getContentAsString();
        assertThat(secJson).doesNotContain("AKIAIOSFODNN7EXAMPLE");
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

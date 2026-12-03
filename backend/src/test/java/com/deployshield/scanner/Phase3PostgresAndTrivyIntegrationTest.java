package com.deployshield.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.deployshield.audit.AuditEvent;
import com.deployshield.audit.AuditEventRepository;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.organization.Organization;
import com.deployshield.organization.OrganizationRepository;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.ProjectSourceRepository;
import com.deployshield.project.RepoType;
import com.deployshield.sbom.SbomArtifact;
import com.deployshield.sbom.SbomArtifactRepository;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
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

/**
 * Full Phase 3 integration verification against real PostgreSQL 16 (Flyway V1..V3)
 * and real isolated Trivy 0.77.0 container execution through the out-of-process scanner-runner.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Phase3PostgresAndTrivyIntegrationTest {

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
    @Autowired private ProjectSourceRepository projectSourceRepository;
    @Autowired private ScanRepository scanRepository;
    @Autowired private FindingRepository findingRepository;
    @Autowired private SbomArtifactRepository sbomArtifactRepository;
    @Autowired private ScanEventRepository scanEventRepository;
    @Autowired private AuditEventRepository auditEventRepository;
    @Autowired private ScanJobDispatcher scanJobDispatcher;
    @Autowired private PasswordEncoder passwordEncoder;

    @Test
    void realTrivyScanNormalizationRedactionSbomSseAndIsolationWorkAgainstPostgres() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        Organization orgA = organizationRepository.saveAndFlush(new Organization("P3 Org A " + suffix, "p3-org-a-" + suffix));
        Organization orgB = organizationRepository.saveAndFlush(new Organization("P3 Org B " + suffix, "p3-org-b-" + suffix));

        String pw = "StrongP3TestPass!123";
        User devA = userRepository.saveAndFlush(new User(orgA, "Dev A", "p3-dev-" + suffix + "@example.com", passwordEncoder.encode(pw), Role.DEVELOPER));
        User analystA = userRepository.saveAndFlush(new User(orgA, "Analyst A", "p3-analyst-" + suffix + "@example.com", passwordEncoder.encode(pw), Role.SECURITY_ANALYST));
        User adminA = userRepository.saveAndFlush(new User(orgA, "Admin A", "p3-admin-" + suffix + "@example.com", passwordEncoder.encode(pw), Role.ADMINISTRATOR));
        User devB = userRepository.saveAndFlush(new User(orgB, "Dev B", "p3-devb-" + suffix + "@example.com", passwordEncoder.encode(pw), Role.DEVELOPER));

        MockHttpSession devSession = signIn(devA.getEmail(), pw);
        MockHttpSession analystSession = signIn(analystA.getEmail(), pw);
        MockHttpSession adminSession = signIn(adminA.getEmail(), pw);
        MockHttpSession orgBSession = signIn(devB.getEmail(), pw);

        // 1. Verify Admin scanner-health and user /scans/health report real Trivy 0.77.0 Connected
        mockMvc.perform(get("/api/v1/admin/scanner-health").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].status").value("Connected"))
                .andExpect(jsonPath("$[0].version").isNotEmpty())
                .andExpect(jsonPath("$[0].dbAvailable").value(true));

        mockMvc.perform(get("/api/v1/scans/health").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].status").value("Connected"));

        // 2. Create project & upload combined synthetic ZIP (mixed-project + insecure stack + synthetic secret)
        MvcResult projRes = mockMvc.perform(post("/api/v1/projects")
                        .session(devSession)
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"p3-real-scan-" + suffix + "\",\"environment\":\"Production\",\"repoType\":\"ZIP\",\"technology\":\"Docker / Python\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        UUID projectId = UUID.fromString(objectMapper.readTree(projRes.getResponse().getContentAsString()).get("id").asText());

        byte[] zipPayload = zipDirectories(List.of(
                Path.of("..", "test-projects", "mixed-project"),
                Path.of("..", "test-projects", "insecure-container-stack"),
                Path.of("..", "test-projects", "synthetic-secrets")
        ));
        MockMultipartFile zipPart = new MockMultipartFile("file", "p3-bundle.zip", "application/zip", zipPayload);

        MvcResult upRes = mockMvc.perform(multipart("/api/v1/projects/{id}/uploads", projectId)
                        .file(zipPart)
                        .session(devSession)
                        .with(csrf()))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.source.status").value("READY"))
                .andReturn();
        UUID sourceId = UUID.fromString(objectMapper.readTree(upRes.getResponse().getContentAsString()).get("source").get("id").asText());

        // 3. Start real scan
        MvcResult startRes = mockMvc.perform(post("/api/v1/scans")
                        .session(devSession)
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "projectId": "%s",
                                  "sourceId": "%s",
                                  "scanners": ["Vulnerabilities", "Misconfigurations", "Secrets", "SBOM"],
                                  "environment": "Production",
                                  "policyProfile": "Production"
                                }
                                """.formatted(projectId, sourceId)))
                .andExpect(status().isCreated())
                .andReturn();
        UUID scanId = UUID.fromString(objectMapper.readTree(startRes.getResponse().getContentAsString()).get("scanId").asText());

        // 4. Active-source deletion must be blocked (409) OR after fast completion re-verified via queued test below
        // Poll real scan until terminal state (real Trivy execution!)
        JsonNode scanSummary = pollUntilDone(devSession, scanId);
        assertThat(scanSummary.get("status").asText()).isEqualTo("COMPLETED");
        assertThat(scanSummary.get("findings").asInt()).isGreaterThan(5);
        assertThat(scanSummary.get("scannerVersion").asText()).isNotBlank();
        assertThat(scanSummary.get("durationMs").asLong()).isGreaterThan(0L);

        // 5. Verify persisted findings + secret redaction + triage RBAC + org isolation
        List<Finding> dbFindings = findingRepository.findAllByScanIdOrderByCreatedAtAsc(scanId);
        assertThat(dbFindings).isNotEmpty();
        assertThat(dbFindings).anyMatch(f -> f.getType().name().equals("VULNERABILITY"));
        assertThat(dbFindings).anyMatch(f -> f.getType().name().equals("MISCONFIGURATION"));
        assertThat(dbFindings).anyMatch(f -> f.getType().name().equals("SECRET"));

        // Ensure NO raw secret value ever hit PostgreSQL!
        for (Finding f : dbFindings) {
            String combined = (f.getTitle() + " " + f.getDescription() + " " + f.getEvidence());
            assertThat(combined).doesNotContain("AKIAIOSFODNN7EXAMPLE");
            assertThat(combined).doesNotContain("wJalrXUtnFEMI");
            assertThat(combined).doesNotContain("synthetic-insecure-default");
        }

        UUID firstFindingId = dbFindings.getFirst().getId();
        mockMvc.perform(get("/api/v1/findings").session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").isNotEmpty());

        // Developer cannot change finding status (403); Security Analyst can (200)
        mockMvc.perform(patch("/api/v1/findings/{id}", firstFindingId)
                        .session(devSession)
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ACCEPTED\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(patch("/api/v1/findings/{id}", firstFindingId)
                        .session(analystSession)
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ACCEPTED\",\"justification\":\"Verified compensating network controls in Phase 3 test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACCEPTED"));

        // Org B isolation: cannot read finding, scan, SBOM, or SSE events
        mockMvc.perform(get("/api/v1/findings/{id}", firstFindingId).session(orgBSession))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/scans/{id}", scanId).session(orgBSession))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/projects/{id}/sbom", projectId).session(orgBSession))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/scans/{id}/events", scanId).session(orgBSession))
                .andExpect(status().isNotFound());

        // 6. Verify persisted CycloneDX SBOM artifact + API
        SbomArtifact sbomArt = sbomArtifactRepository.findByScanIdAndOrganizationId(scanId, orgA.getId()).orElseThrow();
        assertThat(sbomArt.getFormat()).isEqualTo("CycloneDX");
        assertThat(sbomArt.getComponentCount()).isGreaterThanOrEqualTo(1);

        mockMvc.perform(get("/api/v1/projects/{id}/sbom", projectId).session(devSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.format").value("CycloneDX"))
                .andExpect(jsonPath("$.components.length()").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)));

        // 7. Verify persisted scan_events + SSE replay endpoint for owner
        List<ScanEventEntity> persistedEvents = scanEventRepository.findAllByScanIdOrderBySequenceNumAsc(scanId);
        assertThat(persistedEvents).isNotEmpty();
        assertThat(persistedEvents.getLast().getEventType()).isEqualTo(ScanEventType.SCAN_COMPLETED);

        mockMvc.perform(get("/api/v1/scans/{id}/events", scanId).session(devSession))
                .andExpect(status().isOk());

        // 8. Verify active scan protects source deletion + abandoned job recovery works
        Project projEntity = projectRepository.findById(projectId).orElseThrow();
        ProjectSource srcEntity = projectSourceRepository.findById(sourceId).orElseThrow();
        Scan staleRunning = new Scan(orgA, projEntity, srcEntity, devA,
                com.deployshield.common.Environment.PRODUCTION, "Production", "Vulnerabilities", srcEntity.getSha256Digest());
        staleRunning.transitionTo(ScanLifecycleState.RUNNING);
        staleRunning.setHeartbeatAt(Instant.now().minusSeconds(600));
        staleRunning = scanRepository.saveAndFlush(staleRunning);

        mockMvc.perform(delete("/api/v1/projects/{pid}/sources/{sid}", projectId, sourceId)
                        .session(devSession)
                        .with(csrf()))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("SCAN_IN_PROGRESS"));

        mockMvc.perform(delete("/api/v1/projects/{pid}", projectId)
                        .session(adminSession)
                        .with(csrf()))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("SCAN_IN_PROGRESS"));

        scanJobDispatcher.recoverAbandonedJobsOnStartup();
        Scan recovered = scanRepository.findById(staleRunning.getId()).orElseThrow();
        assertThat(recovered.getLifecycleState()).isEqualTo(ScanLifecycleState.FAILED);
        assertThat(recovered.getErrorCode()).isEqualTo("WORKER_INTERRUPTED");

        // Verify audit trail captured Phase 3 events
        List<String> actions = auditEventRepository.findAll().stream()
                .filter(e -> e.getOrganizationId().equals(orgA.getId()) || e.getOrganizationId().equals(orgB.getId()))
                .map(AuditEvent::getAction)
                .toList();
        assertThat(actions).contains("SCAN_REQUESTED", "SCAN_STARTED", "SCAN_COMPLETED", "FINDING_STATUS_UPDATED", "SCAN_ACCESS_DENIED");
    }

    private JsonNode pollUntilDone(MockHttpSession session, UUID scanId) throws Exception {
        long deadline = System.currentTimeMillis() + 120_000L;
        while (System.currentTimeMillis() < deadline) {
            MvcResult res = mockMvc.perform(get("/api/v1/scans/{id}", scanId).session(session))
                    .andExpect(status().isOk())
                    .andReturn();
            JsonNode node = objectMapper.readTree(res.getResponse().getContentAsString());
            String st = node.get("status").asText();
            if (!"RUNNING".equals(st)) {
                return node;
            }
            Thread.sleep(750);
        }
        throw new AssertionError("Timed out waiting for real Trivy scan " + scanId);
    }

    private MockHttpSession signIn(String email, String password) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/auth/login")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) res.getRequest().getSession(false);
    }

    private static byte[] zipDirectories(List<Path> dirs) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipArchiveOutputStream zos = new ZipArchiveOutputStream(baos)) {
            for (Path rawDir : dirs) {
                Path dir = rawDir.toAbsolutePath().normalize();
                String prefix = dir.getFileName().toString();
                try (Stream<Path> walk = Files.walk(dir)) {
                    for (Path p : walk.filter(Files::isRegularFile).toList()) {
                        String entryName = prefix + "/" + dir.relativize(p).toString().replace('\\', '/');
                        ZipArchiveEntry entry = new ZipArchiveEntry(entryName);
                        zos.putArchiveEntry(entry);
                        zos.write(Files.readAllBytes(p));
                        zos.closeArchiveEntry();
                    }
                }
            }
        }
        return baos.toByteArray();
    }
}

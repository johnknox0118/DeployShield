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
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.intelligence.KevCatalogEntryEntity;
import com.deployshield.intelligence.KevCatalogEntryRepository;
import com.deployshield.intelligence.VulnerabilityMetadataEntity;
import com.deployshield.intelligence.VulnerabilityMetadataRepository;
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
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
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
class Phase4PostgresIntegrationTest {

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
    @Autowired private AuditEventRepository auditEventRepository;
    @Autowired private KevCatalogEntryRepository kevCatalogEntryRepository;
    @Autowired private VulnerabilityMetadataRepository metadataRepository;
    @Autowired private PasswordEncoder passwordEncoder;

    @Test
    void phase4SupplyChainIntelligenceComparisonGovernanceAndTenantIsolationWorkEndToEnd() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        Organization orgA = organizationRepository.save(new Organization("Phase4 Org A " + tag, "p4-a-" + tag));
        Organization orgB = organizationRepository.save(new Organization("Phase4 Org B " + tag, "p4-b-" + tag));

        User adminA = userRepository.save(new User(orgA, "Phase4 Admin", "p4-admin-" + tag + "@example.test",
                passwordEncoder.encode("StrongPass#2026"), Role.ADMINISTRATOR));
        userRepository.save(new User(orgB, "Phase4 Outsider", "p4-out-" + tag + "@example.test",
                passwordEncoder.encode("StrongPass#2026"), Role.ADMINISTRATOR));

        MockHttpSession adminSession = login("p4-admin-" + tag + "@example.test", "StrongPass#2026");
        MockHttpSession outsiderSession = login("p4-out-" + tag + "@example.test", "StrongPass#2026");

        Project proj = projectRepository.save(new Project(
                orgA, adminA, "phase4-maven-" + tag, "Comparison test",
                Environment.PRODUCTION, RepoType.ZIP, "Java"));

        byte[] rev1Zip = zipFromDir(Path.of("../test-projects/comparison-rev1").toAbsolutePath().normalize());
        byte[] rev2Zip = zipFromDir(Path.of("../test-projects/comparison-rev2").toAbsolutePath().normalize());

        String src1 = uploadZip(adminSession, proj.getId(), "rev1.zip", rev1Zip);
        String scan1Id = startAndWaitCompleted(adminSession, proj.getId(), src1);

        String src2 = uploadZip(adminSession, proj.getId(), "rev2.zip", rev2Zip);
        String scan2Id = startAndWaitCompleted(adminSession, proj.getId(), src2);

        // Upsert deterministic cached intelligence metadata for CVE-2021-44228 so repeat runs stay idempotent
        Instant now = Instant.now();
        KevCatalogEntryEntity kevEntry = kevCatalogEntryRepository.findById("CVE-2021-44228")
                .orElseGet(() -> new KevCatalogEntryEntity(
                        "CVE-2021-44228", "Apache", "Log4j2", "Log4j2 JNDI RCE",
                        java.time.LocalDate.of(2021, 12, 10), "JNDI injection in Log4j2",
                        "Apply updates", java.time.LocalDate.of(2021, 12, 24), "Known", null,
                        "2026.12.01", now, now));
        kevCatalogEntryRepository.save(kevEntry);

        VulnerabilityMetadataEntity epssMeta = metadataRepository.findByCveIdAndProvider("CVE-2021-44228", "FIRST_EPSS")
                .orElseGet(() -> new VulnerabilityMetadataEntity("CVE-2021-44228", "FIRST_EPSS", "CVE-2021-44228", now, "FRESH"));
        epssMeta.setEpssScore(new BigDecimal("0.97565"));
        epssMeta.setEpssPercentile(new BigDecimal("0.99990"));
        metadataRepository.save(epssMeta);

        List<Finding> scan1Findings = findingRepository.findAllByScanIdOrderByCreatedAtAsc(UUID.fromString(scan1Id));
        assertThat(scan1Findings).isNotEmpty();
        UUID sampleFindingId = scan1Findings.stream()
                .filter(f -> f.getCve() != null && f.getCve().startsWith("CVE-"))
                .map(Finding::getId)
                .findFirst()
                .orElse(scan1Findings.get(0).getId());

        // Finding Intelligence
        mockMvc.perform(get("/api/v1/findings/" + sampleFindingId + "/intelligence").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingId").value(sampleFindingId.toString()));

        // Governed Review: reject ACCEPTED without >=8 char justification
        mockMvc.perform(post("/api/v1/findings/" + sampleFindingId + "/review").session(adminSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ACCEPTED\",\"justification\":\"short\"}"))
                .andExpect(status().isBadRequest());

        // Governed Review: accept with valid justification and verify history persistence
        mockMvc.perform(post("/api/v1/findings/" + sampleFindingId + "/review").session(adminSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ACCEPTED\",\"justification\":\"Compensating WAF and upgrade tracked in sprint 14\",\"scope\":\"project-wide\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACCEPTED"));

        mockMvc.perform(get("/api/v1/findings/" + sampleFindingId + "/history").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].toStatus").value("ACCEPTED"))
                .andExpect(jsonPath("$[0].justification").value("Compensating WAF and upgrade tracked in sprint 14"));

        // SBOM Artifacts, Download, Components, Dependency Graph, Licenses
        MvcResult artRes = mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/sbom/artifacts").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].format").value("CycloneDX"))
                .andReturn();
        List<SbomArtifact> arts = sbomArtifactRepository.findAllByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(proj.getId(), orgA.getId());
        assertThat(arts).hasSizeGreaterThanOrEqualTo(2);
        String latestArtId = arts.get(0).getId().toString();
        assertThat(artRes.getResponse().getContentAsString()).contains(latestArtId);

        mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/sbom/artifacts/" + latestArtId + "/download").session(adminSession))
                .andExpect(status().isOk());

        MvcResult compRes = mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/components?page=0&size=20").session(adminSession))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode compArray = objectMapper.readTree(compRes.getResponse().getContentAsString());
        assertThat(compArray.size()).isGreaterThan(0);
        String compId = compArray.get(0).get("id").asText();

        mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/components/" + compId).session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(compId));

        mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/dependency-graph").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nodes").isArray());

        mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/licenses").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.policyDisclaimer").isString());

        // Scan Comparison rev1 -> rev2
        mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/scans/compare")
                        .param("baselineScanId", scan1Id)
                        .param("targetScanId", scan2Id)
                        .session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.projectId").value(proj.getId().toString()));

        // Failed scan comparison guard
        ProjectSource srcEntity2 = projectSourceRepository.findById(UUID.fromString(src2)).orElseThrow();
        Scan failedScan = new Scan(orgA, proj, srcEntity2, adminA, Environment.PRODUCTION, "DEFAULT", "TRIVY,CONFIG", "sha2");
        failedScan.transitionTo(ScanLifecycleState.FAILED);
        failedScan.setCompletedAt(Instant.now());
        failedScan = scanRepository.save(failedScan);

        mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/scans/compare")
                        .param("baselineScanId", scan1Id)
                        .param("targetScanId", failedScan.getId().toString())
                        .session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.comparisonIncomplete").value(true));

        // Analytics & Admin Intelligence Health
        mockMvc.perform(get("/api/v1/analytics").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalComponents").isNumber());

        mockMvc.perform(get("/api/v1/admin/intelligence-health").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].providerKey").isString());

        // Cross-tenant Organization B isolation
        mockMvc.perform(get("/api/v1/findings/" + sampleFindingId + "/intelligence").session(outsiderSession))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/sbom/artifacts/" + latestArtId + "/download").session(outsiderSession))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/projects/" + proj.getId() + "/scans/compare")
                        .param("baselineScanId", scan1Id)
                        .param("targetScanId", scan2Id)
                        .session(outsiderSession))
                .andExpect(status().isForbidden());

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

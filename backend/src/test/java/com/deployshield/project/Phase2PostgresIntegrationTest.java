package com.deployshield.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.deployshield.audit.AuditEventRepository;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.organization.Organization;
import com.deployshield.organization.OrganizationRepository;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Tag("postgres")
@EnabledIfEnvironmentVariable(named = "TEST_DB_PASSWORD", matches = ".+")
class Phase2PostgresIntegrationTest {

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private OrganizationRepository organizationRepository;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private ProjectRepository projectRepository;
    @Autowired
    private ProjectSourceRepository projectSourceRepository;
    @Autowired
    private SourceFileRepository sourceFileRepository;
    @Autowired
    private AuditEventRepository auditEventRepository;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private SourceStorageService storageService;

    private DeployShieldPrincipal orgADev;
    private DeployShieldPrincipal orgAAnalyst;
    private DeployShieldPrincipal orgAAdmin;
    private DeployShieldPrincipal orgAReviewer;
    private DeployShieldPrincipal orgBAdmin;

    @BeforeEach
    void setupUsers() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        Organization orgA = organizationRepository.save(new Organization("Org A " + suffix, "org-a-" + suffix));
        Organization orgB = organizationRepository.save(new Organization("Org B " + suffix, "org-b-" + suffix));

        String hash = passwordEncoder.encode("TestPassword123!");
        orgADev = new DeployShieldPrincipal(userRepository.save(new User(orgA, "Dev A", "dev-a-" + suffix + "@test.local", hash, Role.DEVELOPER)));
        orgAAnalyst = new DeployShieldPrincipal(userRepository.save(new User(orgA, "Analyst A", "analyst-a-" + suffix + "@test.local", hash, Role.SECURITY_ANALYST)));
        orgAAdmin = new DeployShieldPrincipal(userRepository.save(new User(orgA, "Admin A", "admin-a-" + suffix + "@test.local", hash, Role.ADMINISTRATOR)));
        orgAReviewer = new DeployShieldPrincipal(userRepository.save(new User(orgA, "Rev A", "rev-a-" + suffix + "@test.local", hash, Role.REVIEWER)));
        orgBAdmin = new DeployShieldPrincipal(userRepository.save(new User(orgB, "Admin B", "admin-b-" + suffix + "@test.local", hash, Role.ADMINISTRATOR)));
    }

    @Test
    void fullProjectCrudZipUploadInventoryOrgIsolationRbacAndAuditWorkAgainstPostgres() throws Exception {
        // 1. Reviewer cannot create projects
        mockMvc.perform(post("/api/v1/projects")
                        .with(user(orgAReviewer)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"forbidden-proj\",\"environment\":\"Development\",\"repoType\":\"ZIP\",\"technology\":\"Java\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("ACCESS_DENIED"));

        // 2. Developer creates project in Org A
        String createBody = mockMvc.perform(post("/api/v1/projects")
                        .with(user(orgADev)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"payments-svc\",\"description\":\"Core payment API\",\"environment\":\"Production\",\"repoType\":\"ZIP\",\"technology\":\"Java / Spring\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value("payments-svc"))
                .andExpect(jsonPath("$.description").value("Core payment API"))
                .andReturn().getResponse().getContentAsString();
        String projectId = objectMapper.readTree(createBody).get("id").asText();

        // 3. Duplicate project name in Org A rejected (409), same name allowed in Org B
        mockMvc.perform(post("/api/v1/projects")
                        .with(user(orgADev)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"PAYMENTS-SVC\",\"environment\":\"Development\",\"repoType\":\"ZIP\",\"technology\":\"Java\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("PROJECT_NAME_EXISTS"));

        mockMvc.perform(post("/api/v1/projects")
                        .with(user(orgBAdmin)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"payments-svc\",\"environment\":\"Development\",\"repoType\":\"ZIP\",\"technology\":\"Java\"}"))
                .andExpect(status().isCreated());

        // 4. Org B Admin cannot access, update, delete, or upload to Org A project
        mockMvc.perform(get("/api/v1/projects/" + projectId).with(user(orgBAdmin)))
                .andExpect(status().isForbidden());
        mockMvc.perform(patch("/api/v1/projects/" + projectId)
                        .with(user(orgBAdmin)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"hijacked\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/api/v1/projects/" + projectId).with(user(orgBAdmin)).with(csrf()))
                .andExpect(status().isForbidden());

        // 5. Pagination & filtering in Org A
        mockMvc.perform(get("/api/v1/projects?search=payments&page=0&size=5").with(user(orgADev)))
                .andExpect(status().isOk())
                .andExpect(header().exists("X-Total-Count"))
                .andExpect(jsonPath("$[0].id").value(projectId));

        // 6. Update project in Org A
        mockMvc.perform(patch("/api/v1/projects/" + projectId)
                        .with(user(orgADev)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"description\":\"Updated description\",\"status\":\"Archived\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.description").value("Updated description"))
                .andExpect(jsonPath("$.status").value("Archived"));

        // 7. Reject ZIP Slip upload cleanly
        byte[] evilZip = buildZip("../../../etc/passwd", "root:x:0:0");
        mockMvc.perform(multipart("/api/v1/projects/" + projectId + "/uploads")
                        .file(new MockMultipartFile("file", "evil.zip", "application/zip", evilZip))
                        .with(user(orgADev)).with(csrf()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_ARCHIVE_PATH"));

        // 8. Valid ZIP upload + file inventory persisted in PostgreSQL (and no storagePath leaked!)
        byte[] goodZip = buildMultiFileZip();
        String uploadRes = mockMvc.perform(multipart("/api/v1/projects/" + projectId + "/uploads")
                        .file(new MockMultipartFile("file", "service.zip", "application/zip", goodZip))
                        .with(user(orgADev)).with(csrf()))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.source.status").value("READY"))
                .andExpect(jsonPath("$.source.fileCount").value(2))
                .andExpect(jsonPath("$.source.storagePath").doesNotExist())
                .andReturn().getResponse().getContentAsString();
        String sourceId = objectMapper.readTree(uploadRes).get("source").get("id").asText();

        assertThat(Files.exists(storageService.resolveSourceDir(
                orgADev.getOrganizationId(), UUID.fromString(projectId), UUID.fromString(sourceId)))).isTrue();

        mockMvc.perform(get("/api/v1/projects/" + projectId + "/sources/" + sourceId + "/files?category=CONTAINER")
                        .with(user(orgADev)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].relativePath").value("Dockerfile"))
                .andExpect(jsonPath("$[0].category").value("CONTAINER"));

        // 9. Reject SSRF Git URL before cloning
        mockMvc.perform(post("/api/v1/projects/" + projectId + "/repository")
                        .with(user(orgADev)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"repositoryUrl\":\"https://169.254.169.254/latest/meta-data\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("IP_LITERAL_FORBIDDEN"));

        // 10. Admin endpoints: Developer denied, Admin sees org users (without passwordHash) and audit events
        mockMvc.perform(get("/api/v1/admin/users").with(user(orgADev)))
                .andExpect(status().isForbidden());

        String usersJson = mockMvc.perform(get("/api/v1/admin/users").with(user(orgAAdmin)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(usersJson).doesNotContain("passwordHash");
        JsonNode usersArr = objectMapper.readTree(usersJson);
        assertThat(usersArr.size()).isEqualTo(4);

        // Cross-org admin cannot modify Org A user
        mockMvc.perform(patch("/api/v1/admin/users/" + orgADev.getUserId() + "/role")
                        .with(user(orgBAdmin)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"role\":\"Reviewer\"}"))
                .andExpect(status().isNotFound());

        // Org A Admin updates Org A dev role -> Security Analyst
        mockMvc.perform(patch("/api/v1/admin/users/" + orgADev.getUserId() + "/role")
                        .with(user(orgAAdmin)).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"role\":\"Security Analyst\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("Security Analyst"));

        // Audit events visible & filterable for Org A Admin
        mockMvc.perform(get("/api/v1/admin/audit?action=SOURCE_UPLOAD_COMPLETED").with(user(orgAAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].action").value("SOURCE_UPLOAD_COMPLETED"))
                .andExpect(jsonPath("$[0].result").value("Success"));

        // 11. Delete source cleans DB and disk
        mockMvc.perform(delete("/api/v1/projects/" + projectId + "/sources/" + sourceId)
                        .with(user(orgADev)).with(csrf()))
                .andExpect(status().isNoContent());
        assertThat(projectSourceRepository.findById(UUID.fromString(sourceId))).isEmpty();
        assertThat(Files.exists(storageService.resolveSourceDir(
                orgADev.getOrganizationId(), UUID.fromString(projectId), UUID.fromString(sourceId)))).isFalse();

        // 12. Developer cannot delete project; Analyst can delete project
        mockMvc.perform(delete("/api/v1/projects/" + projectId).with(user(orgADev)).with(csrf()))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/api/v1/projects/" + projectId).with(user(orgAAnalyst)).with(csrf()))
                .andExpect(status().isNoContent());
        assertThat(projectRepository.findById(UUID.fromString(projectId))).isEmpty();
        assertThat(auditEventRepository.findTop100ByOrganizationIdOrderByOccurredAtDesc(orgADev.getOrganizationId()))
                .isNotEmpty();
    }

    private static byte[] buildZip(String name, String content) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            zos.putNextEntry(new ZipEntry(name));
            zos.write(content.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return baos.toByteArray();
    }

    private static byte[] buildMultiFileZip() throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            zos.putNextEntry(new ZipEntry("Dockerfile"));
            zos.write("FROM alpine:3.20\n".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("package.json"));
            zos.write("{\"name\":\"svc\"}\n".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return baos.toByteArray();
    }
}

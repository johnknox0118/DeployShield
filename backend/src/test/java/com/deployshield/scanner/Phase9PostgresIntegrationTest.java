package com.deployshield.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.deployshield.audit.AuditEventRepository;
import com.deployshield.common.Environment;
import com.deployshield.integration.security.WebhookSignatureVerifier;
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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import org.eclipse.jgit.api.Git;
import org.eclipse.jgit.revwalk.RevCommit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@TestPropertySource(properties = {
        "deployshield.integration.allow-test-local-git-repo=true"
})
class Phase9PostgresIntegrationTest {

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
    @Autowired private WebhookSignatureVerifier hmacVerifier;
    @Autowired private PasswordEncoder passwordEncoder;

    @TempDir
    Path tempGitRoot;

    @Test
    void phase9EndToEndCiCdGateBlockPassDriftWebhookAndSecurityIsolation() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        Organization orgA = organizationRepository.save(new Organization("Phase9 Org A " + tag, "p9-a-" + tag));
        Organization orgB = organizationRepository.save(new Organization("Phase9 Org B " + tag, "p9-b-" + tag));

        userRepository.save(new User(orgA, "Phase9 Analyst", "p9-analyst-" + tag + "@example.test",
                passwordEncoder.encode("StrongP9Pass#2026"), Role.SECURITY_ANALYST));
        User devA = userRepository.save(new User(orgA, "Phase9 Dev", "p9-dev-" + tag + "@example.test",
                passwordEncoder.encode("StrongP9Pass#2026"), Role.DEVELOPER));
        userRepository.save(new User(orgB, "Phase9 Outsider", "p9-out-" + tag + "@example.test",
                passwordEncoder.encode("StrongP9Pass#2026"), Role.ADMINISTRATOR));

        MockHttpSession analystSession = login("p9-analyst-" + tag + "@example.test", "StrongP9Pass#2026");
        MockHttpSession devSession = login("p9-dev-" + tag + "@example.test", "StrongP9Pass#2026");
        MockHttpSession outsiderSession = login("p9-out-" + tag + "@example.test", "StrongP9Pass#2026");

        Project proj = projectRepository.save(new Project(
                orgA, devA, "CI Gate Service " + tag, "Phase 9 test repo",
                Environment.PRODUCTION, RepoType.GIT, "Java / Docker"));

        // 1. Initialize real offline Git repository with vulnerable commit followed by clean commit
        Path repoDir = tempGitRoot.resolve("org-" + tag).resolve("service-repo");
        Files.createDirectories(repoDir);
        String vulnCommitSha;
        String cleanCommitSha;

        try (Git git = Git.init().setDirectory(repoDir.toFile()).setInitialBranch("main").call()) {
            copyFixture(resolveFixture("policy-kev-block"), repoDir);
            git.add().addFilepattern(".").call();
            RevCommit vulnCommit = git.commit()
                    .setAuthor("CI Test", "ci@example.test")
                    .setMessage("Commit 1: vulnerable dependency fixture")
                    .call();
            vulnCommitSha = vulnCommit.getId().getName();

            clearWorkingTreeExceptGit(repoDir);
            copyFixture(resolveFixture("policy-clean-pass"), repoDir);
            git.add().setUpdate(true).addFilepattern(".").call();
            git.add().addFilepattern(".").call();
            RevCommit cleanCommit = git.commit()
                    .setAuthor("CI Test", "ci@example.test")
                    .setMessage("Commit 2: remediated clean source")
                    .call();
            cleanCommitSha = cleanCommit.getId().getName();
        }

        // 2. Configure and activate mandatory PRODUCTION security policy (Phase 8 engine reused)
        String polBody = """
                {
                  "policyKey": "p9-prod-%s",
                  "name": "Phase9 Production Gate",
                  "description": "Blocks critical CVEs and confirmed secrets",
                  "scope": "ORGANIZATION",
                  "environmentScope": "PRODUCTION",
                  "enforcementMode": "ENFORCE",
                  "mandatory": true,
                  "rules": [
                    { "ruleCode": "R9-SCAN", "ruleType": "REQUIRE_COMPLETED_SCAN", "operator": "EQ", "thresholdValue": true, "enforcementMode": "ENFORCE", "missingEvidenceBehavior": "BLOCK", "exceptionEligible": false },
                    { "ruleCode": "R9-CRIT", "ruleType": "MAX_CRITICAL_VULNERABILITIES", "operator": "LTE", "thresholdValue": 0, "enforcementMode": "ENFORCE", "missingEvidenceBehavior": "BLOCK", "exceptionEligible": true }
                  ]
                }
                """.formatted(tag);
        MvcResult polRes = mockMvc.perform(post("/api/v1/policies").session(analystSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content(polBody))
                .andExpect(status().isCreated())
                .andReturn();
        String policyId = objectMapper.readTree(polRes.getResponse().getContentAsString()).path("id").asText();
        mockMvc.perform(post("/api/v1/policies/" + policyId + "/activate").session(analystSession).with(csrf()))
                .andExpect(status().isOk());

        // 3. RBAC: Developer blocked (403) from creating CI integration; Analyst succeeds
        String repoUri = repoDir.toUri().toString();
        String canonicalRepo = ("org-" + tag + "/service-repo").toLowerCase();
        String createIntegrationJson = """
                {
                  "projectId": "%s",
                  "integrationName": "gh-main-%s",
                  "providerType": "GITHUB_ACTIONS",
                  "repositoryUrl": "%s",
                  "canonicalRepoIdentity": "%s",
                  "allowedGitRefs": ["refs/heads/main"],
                  "allowedEnvironments": ["PRODUCTION"]
                }
                """.formatted(proj.getId(), tag, repoUri, canonicalRepo);

        mockMvc.perform(post("/api/v1/integrations").session(devSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content(createIntegrationJson))
                .andExpect(status().isForbidden());

        MvcResult intRes = mockMvc.perform(post("/api/v1/integrations").session(analystSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content(createIntegrationJson))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andReturn();
        String integrationId = objectMapper.readTree(intRes.getResponse().getContentAsString()).path("id").asText();

        // Outsider organization cannot see integration (404)
        mockMvc.perform(get("/api/v1/integrations/" + integrationId).session(outsiderSession))
                .andExpect(status().isNotFound());

        // 4. Generate scoped opaque machine credential (shown once, hashed in PostgreSQL)
        MvcResult credRes = mockMvc.perform(post("/api/v1/integrations/" + integrationId + "/credentials")
                        .session(analystSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"label\":\"gh-actions-gate\",\"scopes\":[\"pipeline:trigger\",\"pipeline:read\",\"gate:read\"],\"expiresInDays\":30}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.plaintextToken").isString())
                .andReturn();
        JsonNode credJson = objectMapper.readTree(credRes.getResponse().getContentAsString());
        String credId = credJson.path("credential").path("id").asText();
        String rawToken = credJson.path("plaintextToken").asText();
        assertThat(rawToken).startsWith("dsp_m_dsc_");

        // Plaintext token NEVER persisted in database!
        String storedHash = jdbcTemplate.queryForObject(
                "SELECT token_hash FROM ci_integration_credentials WHERE id = ?::uuid",
                String.class, credId);
        assertThat(storedHash).hasSize(64).doesNotContain(rawToken);

        // 5. Boundary enforcement: browser session cookie rejected on /api/v1/ci/** (401), machine token rejected on browser API (401)
        mockMvc.perform(get("/api/v1/ci/pipelines/" + UUID.randomUUID()).session(analystSession))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/v1/integrations").header("Authorization", "Bearer " + rawToken))
                .andExpect(status().isUnauthorized());
        // Token lacking PIPELINE_CANCEL scope gets 403 when attempting cancel
        mockMvc.perform(post("/api/v1/ci/pipelines/" + UUID.randomUUID() + "/cancel")
                        .header("Authorization", "Bearer " + rawToken))
                .andExpect(status().isForbidden());

        // 6. Webhook HMAC configuration + invalid signature rejected (401) + signed ping verified + delivery replay dedup
        String webhookSecret = "p9-whsec-test-entropy-value-987654321";
        mockMvc.perform(post("/api/v1/integrations/" + integrationId + "/webhook-secret")
                        .session(analystSession).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"secret\":\"" + webhookSecret + "\"}"))
                .andExpect(status().isOk());

        byte[] pingBody = ("{\"zen\":\"Keep it fail-closed\",\"repository\":{\"full_name\":\"" + canonicalRepo + "\"}}")
                .getBytes(StandardCharsets.UTF_8);
        String validPingSig = hmacVerifier.computeGitHubSha256Header(webhookSecret, pingBody);

        // Tampered HMAC -> 401
        mockMvc.perform(post("/api/v1/webhooks/github/" + integrationId)
                        .header("X-Hub-Signature-256", "sha256=" + "f".repeat(64))
                        .header("X-GitHub-Event", "ping")
                        .header("X-GitHub-Delivery", "del-bad-" + tag)
                        .contentType(MediaType.APPLICATION_JSON).content(pingBody))
                .andExpect(status().isUnauthorized());

        // Valid signed ping -> 200 & duplicate delivery rejected cleanly without side effects
        mockMvc.perform(post("/api/v1/webhooks/github/" + integrationId)
                        .header("X-Hub-Signature-256", validPingSig)
                        .header("X-GitHub-Event", "ping")
                        .header("X-GitHub-Delivery", "del-ping-" + tag)
                        .contentType(MediaType.APPLICATION_JSON).content(pingBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("VERIFIED_PING"));

        mockMvc.perform(post("/api/v1/webhooks/github/" + integrationId)
                        .header("X-Hub-Signature-256", validPingSig)
                        .header("X-GitHub-Event", "ping")
                        .header("X-GitHub-Delivery", "del-ping-" + tag)
                        .contentType(MediaType.APPLICATION_JSON).content(pingBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("DUPLICATE_IGNORED"));

        // 7. Trigger pipeline for VULNERABLE commit -> real JGit checkout + real Trivy scan + Phase 8 BLOCK
        String triggerVuln = """
                {
                  "repository": "%s",
                  "gitRef": "refs/heads/main",
                  "commitSha": "%s",
                  "environment": "Production",
                  "idempotencyKey": "idem-vuln-%s"
                }
                """.formatted(canonicalRepo, vulnCommitSha, tag);

        MvcResult trigVulnRes = mockMvc.perform(post("/api/v1/ci/pipelines/trigger")
                        .header("Authorization", "Bearer " + rawToken)
                        .contentType(MediaType.APPLICATION_JSON).content(triggerVuln))
                .andExpect(status().isOk())
                .andReturn();
        String vulnExecId = objectMapper.readTree(trigVulnRes.getResponse().getContentAsString()).path("id").asText();

        JsonNode vulnFinal = pollExecutionUntilTerminal(rawToken, vulnExecId);
        assertThat(vulnFinal.path("status").asText()).isEqualTo("COMPLETED");
        assertThat(vulnFinal.path("sourceVerificationStatus").asText()).isEqualTo("VERIFIED_COMMIT");
        assertThat(vulnFinal.path("gateDecision").asText()).isEqualTo("BLOCK");
        assertThat(vulnFinal.path("continuationAllowed").asBoolean()).isFalse();
        assertThat(vulnFinal.path("authorizationScope").asText()).isEqualTo("SOURCE_STAGE_ONLY");

        // Revalidate confirms denial
        mockMvc.perform(post("/api/v1/ci/pipelines/" + vulnExecId + "/revalidate")
                        .header("Authorization", "Bearer " + rawToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"repository\":\"" + canonicalRepo + "\",\"gitRef\":\"refs/heads/main\",\"commitSha\":\"" + vulnCommitSha + "\",\"environment\":\"Production\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decision").value("BLOCK"))
                .andExpect(jsonPath("$.continuationAllowed").value(false))
                .andExpect(jsonPath("$.authorizationScope").value("SOURCE_STAGE_ONLY"));

        // 8. Trigger pipeline for CLEAN remediated commit -> real Trivy scan + Phase 8 PASS + SOURCE_STAGE_ONLY
        String triggerClean = """
                {
                  "repository": "%s",
                  "gitRef": "refs/heads/main",
                  "commitSha": "%s",
                  "environment": "Production",
                  "idempotencyKey": "idem-clean-%s"
                }
                """.formatted(canonicalRepo, cleanCommitSha, tag);

        MvcResult trigCleanRes = mockMvc.perform(post("/api/v1/ci/pipelines/trigger")
                        .header("Authorization", "Bearer " + rawToken)
                        .contentType(MediaType.APPLICATION_JSON).content(triggerClean))
                .andExpect(status().isOk())
                .andReturn();
        String cleanExecId = objectMapper.readTree(trigCleanRes.getResponse().getContentAsString()).path("id").asText();

        JsonNode cleanFinal = pollExecutionUntilTerminal(rawToken, cleanExecId);
        assertThat(cleanFinal.path("status").asText()).isEqualTo("COMPLETED");
        assertThat(cleanFinal.path("sourceVerificationStatus").asText()).isEqualTo("VERIFIED_COMMIT");
        assertThat(cleanFinal.path("gateDecision").asText()).isEqualTo("PASS");
        assertThat(cleanFinal.path("continuationAllowed").asBoolean()).isTrue();
        assertThat(cleanFinal.path("authorizationScope").asText()).isEqualTo("SOURCE_STAGE_ONLY");

        // Context mismatch check on /revalidate denies continuation cleanly
        mockMvc.perform(post("/api/v1/ci/pipelines/" + cleanExecId + "/revalidate")
                        .header("Authorization", "Bearer " + rawToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"commitSha\":\"" + vulnCommitSha + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.continuationAllowed").value(false));

        // 9. Disabling integration blocks continuation during /revalidate even for PASS execution
        mockMvc.perform(post("/api/v1/integrations/" + integrationId + "/disable")
                        .session(analystSession).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("DISABLED"));

        mockMvc.perform(post("/api/v1/ci/pipelines/" + cleanExecId + "/revalidate")
                        .header("Authorization", "Bearer " + rawToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("INTEGRATION_DISABLED"));

        // 10. Revoke credential -> immediately returns 401
        mockMvc.perform(post("/api/v1/integrations/" + integrationId + "/credentials/" + credId + "/revoke")
                        .session(analystSession).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REVOKED"));

        mockMvc.perform(get("/api/v1/ci/pipelines/" + cleanExecId)
                        .header("Authorization", "Bearer " + rawToken))
                .andExpect(status().isUnauthorized());

        // 11. Notifications & PostgreSQL persistence verified
        mockMvc.perform(get("/api/v1/notifications").session(analystSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").isNumber());

        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM ci_integrations", Long.class)).isGreaterThan(0L);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM ci_pipeline_executions", Long.class)).isGreaterThanOrEqualTo(2L);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM ci_pipeline_gate_bindings", Long.class)).isGreaterThanOrEqualTo(2L);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM notifications", Long.class)).isGreaterThan(0L);
        assertThat(auditEventRepository.count()).isGreaterThan(0L);
    }

    private JsonNode pollExecutionUntilTerminal(String rawToken, String execId) throws Exception {
        for (int i = 0; i < 120; i++) {
            MvcResult res = mockMvc.perform(get("/api/v1/ci/pipelines/" + execId)
                            .header("Authorization", "Bearer " + rawToken))
                    .andExpect(status().isOk())
                    .andReturn();
            JsonNode json = objectMapper.readTree(res.getResponse().getContentAsString());
            String statusStr = json.path("status").asText();
            if ("COMPLETED".equals(statusStr) || "FAILED".equals(statusStr)
                    || "CANCELLED".equals(statusStr) || "TIMED_OUT".equals(statusStr)) {
                return json;
            }
            Thread.sleep(500);
        }
        throw new AssertionError("Timed out waiting for CI pipeline execution " + execId);
    }

    private MockHttpSession login(String email, String password) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/auth/login").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) res.getRequest().getSession(false);
    }

    private static Path resolveFixture(String name) {
        Path candidate = Path.of("..", "test-projects", name).normalize();
        return Files.exists(candidate) ? candidate : Path.of("test-projects", name);
    }

    private static void copyFixture(Path sourceDir, Path targetDir) throws Exception {
        try (var stream = Files.walk(sourceDir)) {
            for (Path src : stream.toList()) {
                Path rel = sourceDir.relativize(src);
                Path dest = targetDir.resolve(rel);
                if (Files.isDirectory(src)) {
                    Files.createDirectories(dest);
                } else {
                    if (dest.getParent() != null) Files.createDirectories(dest.getParent());
                    Files.copy(src, dest, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                }
            }
        }
    }

    private static void clearWorkingTreeExceptGit(Path repoDir) throws Exception {
        try (var stream = Files.walk(repoDir)) {
            for (Path p : stream.sorted(java.util.Comparator.reverseOrder()).toList()) {
                if (p.equals(repoDir) || p.toString().contains(".git")) continue;
                Files.deleteIfExists(p);
            }
        }
    }
}

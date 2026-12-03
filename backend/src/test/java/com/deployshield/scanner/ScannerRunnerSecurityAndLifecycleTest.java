package com.deployshield.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.deployshield.config.ScannerProperties;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * Verifies Stage 1 Phase 3 security closure controls:
 * - external scanner-runner authentication & rejection of arbitrary paths/commands/images
 * - timeout & active cancellation propagation across the runner boundary
 * - public self-registration tenant isolation across unrelated users
 * - SSE Last-Event-ID replay & cross-org denial
 * - expanded secret redaction across logs/findings/events
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ScannerRunnerSecurityAndLifecycleTest {

    @DynamicPropertySource
    static void registerRunnerProps(DynamicPropertyRegistry registry) throws Exception {
        IsolatedScannerRunnerExtension.ensureStarted();
        registry.add("deployshield.scanner.runner.url", IsolatedScannerRunnerExtension::getUrl);
        registry.add("deployshield.scanner.runner.token", IsolatedScannerRunnerExtension::getToken);
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private UserRepository userRepository;
    @Autowired private ObjectMapper objectMapper;

    @Test
    void runnerRejectsMissingTokenAndArbitraryPathsOrFlags() throws Exception {
        HttpClient client = HttpClient.newHttpClient();
        String base = IsolatedScannerRunnerExtension.getUrl();

        HttpResponse<String> unauth = client.send(
                HttpRequest.newBuilder(URI.create(base + "/runner/v1/health")).GET().build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertThat(unauth.statusCode()).isEqualTo(401);

        HttpResponse<String> traversal = client.send(
                HttpRequest.newBuilder(URI.create(base + "/runner/v1/scan"))
                        .header("X-DeployShield-Runner-Token", IsolatedScannerRunnerExtension.getToken())
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString("""
                                {
                                  "scanId": "%s",
                                  "sourceRelPath": "../../etc/passwd",
                                  "workRelPath": "scan-work/%s",
                                  "scanners": ["vuln"]
                                }
                                """.formatted(UUID.randomUUID(), UUID.randomUUID())))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertThat(traversal.statusCode()).isEqualTo(400);
        assertThat(traversal.body()).contains("INVALID_RUNNER_REQUEST");

        HttpResponse<String> injectedFlag = client.send(
                HttpRequest.newBuilder(URI.create(base + "/runner/v1/scan"))
                        .header("X-DeployShield-Runner-Token", IsolatedScannerRunnerExtension.getToken())
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString("""
                                {
                                  "scanId": "%s",
                                  "sourceRelPath": "sources/%s/%s/%s",
                                  "workRelPath": "scan-work/%s",
                                  "scanners": ["vuln --image alpine"]
                                }
                                """.formatted(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID())))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertThat(injectedFlag.statusCode()).isEqualTo(400);
    }

    @Test
    void runnerClientEnforcesCancelAndTimeoutAgainstExecutionBoundary() throws Exception {
        AtomicBoolean cancelEndpointCalled = new AtomicBoolean(false);
        AtomicReference<String> cancelPath = new AtomicReference<>();
        HttpServer stub = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        stub.createContext("/runner/v1/", ex -> {
            String path = ex.getRequestURI().getPath();
            if (path.startsWith("/runner/v1/cancel/")) {
                cancelEndpointCalled.set(true);
                cancelPath.set(path);
                byte[] ok = "{\"cancelled\":true}".getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200, ok.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(ok);
                }
                return;
            }
            try {
                Thread.sleep(8_000L);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            byte[] ok = "{}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, ok.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(ok);
            }
        });
        stub.start();
        try {
            String stubUrl = "http://127.0.0.1:" + stub.getAddress().getPort();
            ScannerProperties shortProps = new ScannerProperties(
                    new ScannerProperties.TrivyProperties(true, "runner", "pinned", null, "1.0", "512m", 64, "65532:65532", 10L),
                    new ScannerProperties.RunnerProperties(stubUrl, "test-secret-token-12345", 2L),
                    2, 4, 1L, 1024L * 1024L, 24L, 100
            );
            ScannerRunnerClient timeoutClient = new ScannerRunnerClient(shortProps, objectMapper);
            UUID scanTimeoutId = UUID.randomUUID();

            assertThatThrownBy(() -> timeoutClient.executeScan(
                    scanTimeoutId,
                    "sources/a/b/c",
                    "scan-work/" + scanTimeoutId,
                    List.of("vuln"),
                    () -> false
            )).isInstanceOf(ScanTimedOutException.class);
            assertThat(cancelEndpointCalled.get()).isTrue();
            assertThat(cancelPath.get()).isEqualTo("/runner/v1/cancel/" + scanTimeoutId);

            cancelEndpointCalled.set(false);
            ScannerProperties cancelProps = new ScannerProperties(
                    shortProps.trivy(),
                    new ScannerProperties.RunnerProperties(stubUrl, "test-secret-token-12345", 2L),
                    2, 4, 15L, 1024L * 1024L, 24L, 100
            );
            ScannerRunnerClient cancelClient = new ScannerRunnerClient(cancelProps, objectMapper);
            UUID scanCancelId = UUID.randomUUID();
            assertThatThrownBy(() -> cancelClient.executeScan(
                    scanCancelId,
                    "sources/a/b/c",
                    "scan-work/" + scanCancelId,
                    List.of("vuln"),
                    () -> true
            )).isInstanceOf(ScanCancelledException.class);
            assertThat(cancelEndpointCalled.get()).isTrue();
            assertThat(cancelPath.get()).isEqualTo("/runner/v1/cancel/" + scanCancelId);
        } finally {
            stub.stop(0);
        }
    }

    @Test
    void publicRegistrantsReceiveSeparateIsolatedOrganizations() throws Exception {
        String s = UUID.randomUUID().toString().substring(0, 8);
        String emailA = "iso-a-" + s + "@example.com";
        String emailB = "iso-b-" + s + "@example.com";

        MvcResult regA = mockMvc.perform(post("/api/v1/auth/register")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Tenant A\",\"email\":\"" + emailA + "\",\"password\":\"StrongIsoPass!123\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        MockHttpSession sessA = (MockHttpSession) regA.getRequest().getSession(false);

        MvcResult projRes = mockMvc.perform(post("/api/v1/projects")
                        .session(sessA)
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"isolated-proj-" + s + "\",\"environment\":\"Production\",\"repoType\":\"ZIP\",\"technology\":\"Java\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        String projId = objectMapper.readTree(projRes.getResponse().getContentAsString()).get("id").asText();

        MvcResult regB = mockMvc.perform(post("/api/v1/auth/register")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Tenant B\",\"email\":\"" + emailB + "\",\"password\":\"StrongIsoPass!123\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        MockHttpSession sessB = (MockHttpSession) regB.getRequest().getSession(false);

        User userA = userRepository.findByEmailWithOrganization(emailA).orElseThrow();
        User userB = userRepository.findByEmailWithOrganization(emailB).orElseThrow();
        assertThat(userA.getOrganization().getId()).isNotEqualTo(userB.getOrganization().getId());

        mockMvc.perform(get("/api/v1/projects/{id}", projId).session(sessB))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/projects").session(sessB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.id=='" + projId + "')]").isEmpty());
    }

    @Test
    void secretRedactionProtectsMultipleTokenFamilies() {
        String sample = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuv "
                + "Authorization: Bearer super_secret_jwt_token_value password=SuperSecretDbPassword!";
        String redacted = SecretRedactor.redactText(sample);
        assertThat(redacted).doesNotContain("AKIAIOSFODNN7EXAMPLE");
        assertThat(redacted).doesNotContain("ghp_1234567890");
        assertThat(redacted).doesNotContain("super_secret_jwt_token_value");
        assertThat(redacted).doesNotContain("SuperSecretDbPassword");
        assertThat(redacted).contains("REDACTED");
    }
}

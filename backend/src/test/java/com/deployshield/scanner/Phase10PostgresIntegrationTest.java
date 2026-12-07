package com.deployshield.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.deployshield.artifact.model.*;
import com.deployshield.artifact.oci.OciReferenceParser;
import com.deployshield.artifact.oci.OciRegistryClient;
import com.deployshield.artifact.repository.*;
import com.deployshield.artifact.service.TrustPolicyService;
import com.deployshield.common.Environment;
import com.deployshield.integration.provider.AuthorizationScope;
import com.deployshield.organization.Organization;
import com.deployshield.organization.OrganizationRepository;
import com.deployshield.policy.DecisionValidityStatus;
import com.deployshield.policy.GateDecisionType;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.RepoType;
import com.deployshield.report.service.ReportGenerationService;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import java.util.zip.GZIPOutputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Phase10PostgresIntegrationTest {

    @DynamicPropertySource
    static void registerRunnerProps(DynamicPropertyRegistry registry) throws Exception {
        IsolatedScannerRunnerExtension.ensureStarted();
        registry.add("deployshield.scanner.runner.url", IsolatedScannerRunnerExtension::getUrl);
        registry.add("deployshield.scanner.runner.token", IsolatedScannerRunnerExtension::getToken);
        registry.add("deployshield.artifact.allow-private-network-registry-for-testing", () -> "true");
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private OciRegistryClient ociRegistryClient;
    @Autowired private ContainerArtifactRepository artifactRepository;
    @Autowired private ArtifactScanJobRepository scanJobRepository;
    @Autowired private ArtifactPolicyEvaluationRepository policyEvalRepository;
    @Autowired private ArtifactDeploymentAuthorizationRepository authorizationRepository;
    @Autowired private TrustPolicyService trustPolicyService;

    @TempDir
    Path tempDir;

    @Test
    void fullPhase10LifecycleRegistryDigestK8sAdmissionReportingAndSchedules() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        Organization organization = organizationRepository.saveAndFlush(new Organization("P10 Org " + suffix, "p10-" + suffix));
        User admin = userRepository.saveAndFlush(new User(organization, "Admin P10", "p10-" + suffix + "@example.com",
                passwordEncoder.encode("P@ssword123!"), Role.ADMINISTRATOR));
        Project project = projectRepository.saveAndFlush(new Project(
                organization, admin, "K8s Payment Service " + suffix, "Production microservice",
                Environment.PRODUCTION, RepoType.CONTAINER, "Java / Spring Boot"));

        MockHttpSession session = loginSession(admin.getEmail(), "P@ssword123!");

        // 1. SSRF Protection + Mock OCI Registry Manifest & Blob SHA-256 Verification
        ArtifactRegistryEntity metadataSsrf = new ArtifactRegistryEntity();
        metadataSsrf.setBaseUrl("http://169.254.169.254/latest");
        metadataSsrf.setAllowPrivateNetwork(true);
        metadataSsrf.setTlsVerify(false);
        assertThrows(OciRegistryClient.RegistryAccessException.class,
                () -> ociRegistryClient.validateRegistryTarget(metadataSsrf));

        byte[] layerTgz = minimalGzipLayer();
        String layerDigest = "sha256:" + sha256Hex(layerTgz);
        byte[] configBytes = ("{\"architecture\":\"amd64\",\"os\":\"linux\",\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[\"" + layerDigest + "\"]}}")
                .getBytes(StandardCharsets.UTF_8);
        String configDigest = "sha256:" + sha256Hex(configBytes);
        byte[] manifestBytes = objectMapper.writeValueAsBytes(Map.of(
                "schemaVersion", 2,
                "mediaType", "application/vnd.oci.image.manifest.v1+json",
                "config", Map.of("mediaType", "application/vnd.oci.image.config.v1+json", "digest", configDigest, "size", configBytes.length),
                "layers", java.util.List.of(Map.of("mediaType", "application/vnd.oci.image.layer.v1.tar+gzip", "digest", layerDigest, "size", layerTgz.length))
        ));
        String manifestDigest = "sha256:" + sha256Hex(manifestBytes);

        HttpServer mockOci = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 8);
        mockOci.createContext("/v2/", ex -> {
            String path = ex.getRequestURI().getPath();
            if ("/v2/".equals(path)) {
                ex.sendResponseHeaders(200, -1);
            } else if (path.endsWith("/manifests/" + manifestDigest) || path.endsWith("/manifests/v1")) {
                ex.getResponseHeaders().set("Content-Type", "application/vnd.oci.image.manifest.v1+json");
                ex.getResponseHeaders().set("Docker-Content-Digest", manifestDigest);
                ex.sendResponseHeaders(200, manifestBytes.length);
                ex.getResponseBody().write(manifestBytes);
            } else if (path.endsWith("/blobs/" + configDigest)) {
                ex.sendResponseHeaders(200, configBytes.length);
                ex.getResponseBody().write(configBytes);
            } else if (path.endsWith("/blobs/" + layerDigest)) {
                ex.sendResponseHeaders(200, layerTgz.length);
                ex.getResponseBody().write(layerTgz);
            } else {
                ex.sendResponseHeaders(404, -1);
            }
            ex.close();
        });
        mockOci.start();
        try {
            int port = mockOci.getAddress().getPort();
            MvcResult regRes = mockMvc.perform(post("/api/v1/registries")
                            .session(session).with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Mock OCI " + suffix,
                                    "baseUrl", "http://127.0.0.1:" + port,
                                    "registryType", "LOCAL_DEV",
                                    "tlsVerify", false,
                                    "allowPrivateNetwork", true))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.registryHost").value("127.0.0.1:" + port))
                    .andReturn();
            UUID registryId = UUID.fromString(objectMapper.readTree(regRes.getResponse().getContentAsString()).path("id").asText());

            mockMvc.perform(post("/api/v1/registries/" + registryId + "/test").session(session).with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.connectivityStatus").value("VERIFIED"));

            // Verify OciRegistryClient acquires & checks exact digest bytes and throws DIGEST_MISMATCH on wrong pin
            ArtifactRegistryEntity localReg = new ArtifactRegistryEntity();
            localReg.setRegistryHost("127.0.0.1:" + port);
            localReg.setBaseUrl("http://127.0.0.1:" + port);
            localReg.setAllowPrivateNetwork(true);
            localReg.setTlsVerify(false);
            var acquired = ociRegistryClient.acquireAndVerifyOciArchive(
                    localReg,
                    OciReferenceParser.parse("127.0.0.1:" + port + "/demo/app@" + manifestDigest),
                    tempDir.resolve("verified.tar"));
            assertThat(acquired.resolvedManifestDigest()).isEqualTo(manifestDigest);
            assertThat(acquired.layerDigests()).containsExactly(layerDigest);

            assertThrows(OciRegistryClient.RegistryAccessException.class,
                    () -> ociRegistryClient.acquireAndVerifyOciArchive(
                            localReg,
                            OciReferenceParser.parse("127.0.0.1:" + port + "/demo/app@sha256:" + "0".repeat(64)),
                            tempDir.resolve("bad.tar")));

            // 2. Trust Policy Creation & Rotation invalidation check
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256);
            KeyPair kp = kpg.generateKeyPair();
            String pem = "-----BEGIN PUBLIC KEY-----\n" + Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()) + "\n-----END PUBLIC KEY-----";

            MvcResult tpRes = mockMvc.perform(post("/api/v1/trust-policies")
                            .session(session).with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Org Key " + suffix,
                                    "signerType", "COSIGN_KEY",
                                    "publicKeyPem", pem))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("ACTIVE"))
                    .andReturn();
            UUID tpId = UUID.fromString(objectMapper.readTree(tpRes.getResponse().getContentAsString()).path("id").asText());

            // 3. Register Tag-Only Artifact -> Fails Gate cleanly
            MvcResult tagArtRes = mockMvc.perform(post("/api/v1/projects/" + project.getId() + "/artifacts")
                            .session(session).with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "imageReference", "127.0.0.1:" + port + "/demo/app:latest",
                                    "registryId", registryId.toString()))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.digestVerificationStatus").value("TAG_ONLY_UNPINNED"))
                    .andReturn();
            UUID tagArtId = UUID.fromString(objectMapper.readTree(tagArtRes.getResponse().getContentAsString()).path("id").asText());

            mockMvc.perform(post("/api/v1/artifacts/" + tagArtId + "/evaluate-gate")
                            .session(session).with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"environment\":\"PRODUCTION\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.decision").value("BLOCK"))
                    .andExpect(jsonPath("$.eligible").value(false))
                    .andExpect(jsonPath("$.authorizationScope").value("ARTIFACT_DEPLOYMENT"));

            // 4. Register K8s Cluster & Test Real AdmissionReview v1 Enforcement
            MvcResult clusterRes = mockMvc.perform(post("/api/v1/clusters")
                            .session(session).with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Kind Prod " + suffix,
                                    "clusterIdentifier", "kind-p10-" + suffix,
                                    "environment", "PRODUCTION",
                                    "enforcementMode", "ENFORCE"))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.webhookBearerToken").isNotEmpty())
                    .andReturn();
            JsonNode clusterJson = objectMapper.readTree(clusterRes.getResponse().getContentAsString());
            UUID clusterId = UUID.fromString(clusterJson.path("cluster").path("id").asText());
            String clusterToken = clusterJson.path("webhookBearerToken").asText();

            mockMvc.perform(post("/api/v1/clusters/" + clusterId + "/bindings")
                            .session(session).with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "projectId", project.getId().toString(),
                                    "namespaceName", "prod-payments",
                                    "environment", "PRODUCTION"))))
                    .andExpect(status().isOk());

            // Reject missing auth or query-string token
            mockMvc.perform(post("/internal/admission/v1/validate")
                            .contentType(MediaType.APPLICATION_JSON).content("{}"))
                    .andExpect(status().isUnauthorized());
            mockMvc.perform(post("/internal/admission/v1/validate?token=" + clusterToken)
                            .header("Authorization", "Bearer " + clusterToken)
                            .contentType(MediaType.APPLICATION_JSON).content("{}"))
                    .andExpect(status().isUnauthorized());

            // 4a. Exempt kube-system pod -> ALLOWED
            String kubeSysReview = admissionReviewJson("uid-kubesys", "Pod", "kube-system", "coredns",
                    false, "registry.k8s.io/coredns/coredns:v1.11.1", false, null);
            mockMvc.perform(post("/internal/admission/v1/validate")
                            .header("Authorization", "Bearer " + clusterToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(kubeSysReview))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.response.allowed").value(true));

            // 4b. Mutable tag + privileged + docker.sock in protected namespace -> DENIED
            String badPod = admissionReviewJson("uid-bad", "Deployment", "prod-payments", "evil-app",
                    true, "127.0.0.1:" + port + "/demo/app:latest", false, "/var/run/docker.sock");
            mockMvc.perform(post("/internal/admission/v1/validate")
                            .header("Authorization", "Bearer " + clusterToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(badPod))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.response.allowed").value(false))
                    .andExpect(jsonPath("$.response.status.code").value(403));

            // 4c. Valid ARTIFACT_DEPLOYMENT PASS bound to cluster & digest -> ALLOWED
            ContainerArtifactEntity validArt = new ContainerArtifactEntity();
            validArt.setOrganizationId(organization.getId());
            validArt.setProjectId(project.getId());
            validArt.setRegistryId(registryId);
            validArt.setRegistryHost("127.0.0.1:" + port);
            validArt.setRepositoryName("demo/app");
            validArt.setRequestedRef("127.0.0.1:" + port + "/demo/app@" + manifestDigest);
            validArt.setManifestDigest(manifestDigest);
            validArt.setImmutableReference(validArt.getRequestedRef());
            validArt.setDigestVerificationStatus(DigestVerificationStatus.VERIFIED);
            validArt.setCreatedByEmail(admin.getEmail());
            validArt = artifactRepository.saveAndFlush(validArt);

            ArtifactScanJobEntity completedScan = new ArtifactScanJobEntity();
            completedScan.setOrganizationId(organization.getId());
            completedScan.setProjectId(project.getId());
            completedScan.setArtifactId(validArt.getId());
            completedScan.setStatus(ArtifactScanStatus.COMPLETED);
            completedScan.setTriggeredByEmail(admin.getEmail());
            completedScan.setStartedAt(Instant.now().minusSeconds(5));
            completedScan.setCompletedAt(Instant.now());
            completedScan = scanJobRepository.saveAndFlush(completedScan);

            ArtifactPolicyEvaluationEntity eval = new ArtifactPolicyEvaluationEntity();
            eval.setOrganizationId(organization.getId());
            eval.setProjectId(project.getId());
            eval.setArtifactId(validArt.getId());
            eval.setArtifactScanId(completedScan.getId());
            eval.setEnvironment("PRODUCTION");
            eval.setDecision(GateDecisionType.PASS);
            eval.setEligible(true);
            eval.setPolicyVersionsJson("{}");
            eval.setRuleResultsJson("[]");
            eval.setExplanation("PASS");
            eval.setEvaluatedByEmail(admin.getEmail());
            eval = policyEvalRepository.saveAndFlush(eval);

            ArtifactDeploymentAuthorizationEntity validAuth = new ArtifactDeploymentAuthorizationEntity();
            validAuth.setOrganizationId(organization.getId());
            validAuth.setProjectId(project.getId());
            validAuth.setArtifactId(validArt.getId());
            validAuth.setPolicyEvaluationId(eval.getId());
            validAuth.setArtifactScanId(completedScan.getId());
            validAuth.setManifestDigest(manifestDigest);
            validAuth.setImmutableReference(validArt.getImmutableReference());
            validAuth.setClusterId(clusterId);
            validAuth.setNamespaceName("prod-payments");
            validAuth.setEnvironment("PRODUCTION");
            validAuth.setAuthorizationScope(AuthorizationScope.ARTIFACT_DEPLOYMENT);
            validAuth.setDecision(GateDecisionType.PASS);
            validAuth.setEligible(true);
            validAuth.setValidityStatus(DecisionValidityStatus.VALID);
            validAuth.setPolicyVersionsJson("{}");
            validAuth.setTrustPolicyVersionChecksum(trustPolicyService.computeActiveTrustChecksum(organization.getId(), project.getId()));
            validAuth.setValidUntil(Instant.now().plusSeconds(3600));
            authorizationRepository.saveAndFlush(validAuth);

            String goodDeploy = admissionReviewJson("uid-good", "Deployment", "prod-payments", "safe-app",
                    false, validArt.getImmutableReference(), false, null);
            mockMvc.perform(post("/internal/admission/v1/validate")
                            .header("Authorization", "Bearer " + clusterToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(goodDeploy))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.response.uid").value("uid-good"))
                    .andExpect(jsonPath("$.response.allowed").value(true));

            // 4d. Trust policy revocation immediately invalidates VALID authorization -> Admission DENIED
            mockMvc.perform(post("/api/v1/trust-policies/" + tpId + "/revoke").session(session).with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("REVOKED"));

            mockMvc.perform(post("/internal/admission/v1/validate")
                            .header("Authorization", "Bearer " + clusterToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(goodDeploy))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.response.allowed").value(false));

            // 4e. Cluster AUDIT mode allows bad pod with warnings[]
            mockMvc.perform(patch("/api/v1/clusters/" + clusterId + "/mode")
                            .session(session).with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"enforcementMode\":\"AUDIT\"}"))
                    .andExpect(status().isOk());

            mockMvc.perform(post("/internal/admission/v1/validate")
                            .header("Authorization", "Bearer " + clusterToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(badPod))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.response.allowed").value(true))
                    .andExpect(jsonPath("$.response.warnings").isNotEmpty());

            // 5. Real PDF, CSV, JSON Reports & Formula-Injection Safety
            MvcResult pdfRes = mockMvc.perform(post("/api/v1/reports")
                            .session(session).with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "name", "Phase 10 Audit PDF",
                                    "format", "PDF",
                                    "reportType", "COMPLIANCE_MAPPING",
                                    "projectId", project.getId().toString()))))
                    .andExpect(status().isOk())
                    .andReturn();
            String pdfId = objectMapper.readTree(pdfRes.getResponse().getContentAsString()).path("id").asText();
            byte[] pdfBytes = mockMvc.perform(get("/api/v1/reports/" + pdfId + "/download").session(session))
                    .andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsByteArray();
            assertThat(new String(pdfBytes, 0, 5, StandardCharsets.US_ASCII)).isEqualTo("%PDF-");
            assertThat(ReportGenerationService.csvCell("=CMD('calc')")).isEqualTo("\"'=CMD('calc')\"");

            // 6. Scheduled Scanning & Continuous Reassessment
            mockMvc.perform(post("/api/v1/schedules")
                            .session(session).with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "projectId", project.getId().toString(),
                                    "targetType", "PROJECT_SOURCE",
                                    "name", "Daily Gate Schedule " + suffix,
                                    "cadence", "DAILY",
                                    "environment", "PRODUCTION"))))
                    .andExpect(status().isOk());
            mockMvc.perform(post("/api/v1/reassessments/run").session(session).with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("COMPLETED"));

            // Verify Webhook YAML & Admission history endpoints
            mockMvc.perform(get("/api/v1/clusters/" + clusterId + "/webhook-manifest").session(session))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.yaml").value(containsString("ValidatingWebhookConfiguration")));
            mockMvc.perform(get("/api/v1/admissions?clusterId=" + clusterId).session(session))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$[0].clusterId").value(clusterId.toString()));
        } finally {
            mockOci.stop(0);
        }
    }

    private MockHttpSession loginSession(String email, String password) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/auth/login")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", email, "password", password))))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) res.getRequest().getSession(false);
    }

    private String admissionReviewJson(
            String uid,
            String kind,
            String namespace,
            String name,
            boolean privileged,
            String image,
            boolean dryRun,
            String hostPath
    ) throws Exception {
        Map<String, Object> container = Map.of(
                "name", "app",
                "image", image,
                "securityContext", Map.of("privileged", privileged)
        );
        Map<String, Object> podSpec = hostPath != null
                ? Map.of("containers", java.util.List.of(container),
                        "volumes", java.util.List.of(Map.of("name", "sock", "hostPath", Map.of("path", hostPath))))
                : Map.of("containers", java.util.List.of(container));
        Map<String, Object> obj = "Pod".equals(kind)
                ? Map.of("metadata", Map.of("name", name), "spec", podSpec)
                : Map.of("metadata", Map.of("name", name), "spec", Map.of("template", Map.of("spec", podSpec)));

        return objectMapper.writeValueAsString(Map.of(
                "apiVersion", "admission.k8s.io/v1",
                "kind", "AdmissionReview",
                "request", Map.of(
                        "uid", uid,
                        "operation", "CREATE",
                        "kind", Map.of("kind", kind),
                        "namespace", namespace,
                        "name", name,
                        "dryRun", dryRun,
                        "object", obj
                )
        ));
    }

    private static byte[] minimalGzipLayer() throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (GZIPOutputStream gzos = new GZIPOutputStream(baos);
             TarArchiveOutputStream tos = new TarArchiveOutputStream(gzos)) {
            byte[] content = "deployshield-fixture\n".getBytes(StandardCharsets.UTF_8);
            TarArchiveEntry entry = new TarArchiveEntry("hello.txt");
            entry.setSize(content.length);
            tos.putArchiveEntry(entry);
            tos.write(content);
            tos.closeArchiveEntry();
            tos.finish();
        }
        return baos.toByteArray();
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
}

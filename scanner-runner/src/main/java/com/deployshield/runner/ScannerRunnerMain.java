package com.deployshield.runner;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;

/**
 * Narrowly scoped HTTP control boundary for ephemeral Trivy execution outside the Spring Boot web application.
 */
public final class ScannerRunnerMain {

    public static final String TOKEN_HEADER = "X-DeployShield-Runner-Token";
    private static final int MAX_BODY_BYTES = 65_536;

    private ScannerRunnerMain() {
    }

    public static void main(String[] args) throws Exception {
        RunnerConfig config = RunnerConfig.fromEnvironment();
        ObjectMapper objectMapper = new ObjectMapper()
                .findAndRegisterModules()
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

        DockerTrivyExecutor executor = new DockerTrivyExecutor(config, objectMapper);
        CosignExecutor cosignExecutor = new CosignExecutor(config, objectMapper);
        HttpServer server = HttpServer.create(
                new InetSocketAddress(InetAddress.getByName(config.host()), config.port()),
                16
        );
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());

        server.createContext("/runner/v1/", exchange -> {
            try {
                handleRequest(exchange, config, executor, cosignExecutor, objectMapper);
            } catch (IllegalArgumentException ex) {
                sendJson(exchange, 400, Map.of("code", "INVALID_RUNNER_REQUEST", "message", ex.getMessage()), objectMapper);
            } catch (DockerTrivyExecutor.ExecutionFailure ex) {
                sendJson(exchange, ex.getHttpStatus(), Map.of("code", ex.getErrorCode(), "message", ex.getMessage()), objectMapper);
            } catch (Exception ex) {
                sendJson(exchange, 500, Map.of("code", "RUNNER_INTERNAL_ERROR", "message", "Internal scanner runner failure."), objectMapper);
            }
        });

        server.start();
        int boundPort = server.getAddress().getPort();
        System.out.println("SCANNER_RUNNER_READY port=" + boundPort);
        System.out.flush();
    }

    private static void handleRequest(
            HttpExchange exchange,
            RunnerConfig config,
            DockerTrivyExecutor executor,
            CosignExecutor cosignExecutor,
            ObjectMapper objectMapper
    ) throws IOException {
        String presented = exchange.getRequestHeaders().getFirst(TOKEN_HEADER);
        if (presented == null || !MessageDigest.isEqual(
                presented.getBytes(StandardCharsets.UTF_8),
                config.authToken().getBytes(StandardCharsets.UTF_8))) {
            sendJson(exchange, 401, Map.of("code", "UNAUTHORIZED_RUNNER_CALL", "message", "Invalid or missing runner token."), objectMapper);
            return;
        }

        String method = exchange.getRequestMethod();
        String path = exchange.getRequestURI().getPath();

        if ("GET".equals(method) && "/runner/v1/health".equals(path)) {
            sendJson(exchange, 200, executor.checkHealth(), objectMapper);
            return;
        }
        if ("POST".equals(method) && "/runner/v1/update-db".equals(path)) {
            drainBody(exchange.getRequestBody());
            sendJson(exchange, 200, executor.updateDbCache(), objectMapper);
            return;
        }
        if ("POST".equals(method) && "/runner/v1/scan".equals(path)) {
            JsonNode req = readJsonBody(exchange, objectMapper);
            UUID scanId = RunnerPathValidator.requireUuid(req.path("scanId").asText(null));
            String sourceRelPath = req.path("sourceRelPath").asText(null);
            String workRelPath = req.path("workRelPath").asText(null);
            List<String> scanners = new ArrayList<>();
            if (req.path("scanners").isArray()) {
                for (JsonNode n : req.path("scanners")) {
                    scanners.add(n.asText(""));
                }
            }
            sendJson(exchange, 200, executor.executeScan(scanId, sourceRelPath, workRelPath, scanners), objectMapper);
            return;
        }
        if ("POST".equals(method) && "/runner/v1/sbom".equals(path)) {
            JsonNode req = readJsonBody(exchange, objectMapper);
            UUID scanId = RunnerPathValidator.requireUuid(req.path("scanId").asText(null));
            String sourceRelPath = req.path("sourceRelPath").asText(null);
            String workRelPath = req.path("workRelPath").asText(null);
            sendJson(exchange, 200, executor.executeSbom(scanId, sourceRelPath, workRelPath), objectMapper);
            return;
        }
        if ("POST".equals(method) && "/runner/v1/image-scan".equals(path)) {
            JsonNode req = readJsonBody(exchange, objectMapper);
            UUID artifactScanId = RunnerPathValidator.requireUuid(req.path("artifactScanId").asText(null));
            String artifactRelPath = req.path("artifactRelPath").asText(null);
            String workRelPath = req.path("workRelPath").asText(null);
            sendJson(exchange, 200, executor.executeImageScan(artifactScanId, artifactRelPath, workRelPath), objectMapper);
            return;
        }
        if ("POST".equals(method) && "/runner/v1/image-sbom".equals(path)) {
            JsonNode req = readJsonBody(exchange, objectMapper);
            UUID artifactScanId = RunnerPathValidator.requireUuid(req.path("artifactScanId").asText(null));
            String artifactRelPath = req.path("artifactRelPath").asText(null);
            String workRelPath = req.path("workRelPath").asText(null);
            sendJson(exchange, 200, executor.executeImageSbom(artifactScanId, artifactRelPath, workRelPath), objectMapper);
            return;
        }
        if ("POST".equals(method) && "/runner/v1/cosign/verify".equals(path)) {
            JsonNode req = readJsonBody(exchange, objectMapper);
            UUID jobId = RunnerPathValidator.requireUuid(req.path("jobId").asText(null));
            sendJson(exchange, 200, cosignExecutor.verifySignature(
                    jobId,
                    req.path("imageRef").asText(null),
                    req.path("signerType").asText("COSIGN_KEY"),
                    req.path("publicKeyPem").asText(null),
                    req.path("oidcIssuer").asText(null),
                    req.path("subjectPattern").asText(null),
                    req.path("requireRekor").asBoolean(false),
                    req.path("allowHttpRegistry").asBoolean(false),
                    req.path("allowInsecureTls").asBoolean(false),
                    req.path("caCertPem").asText(null),
                    req.path("registryUsername").asText(null),
                    req.path("registrySecret").asText(null)
            ), objectMapper);
            return;
        }
        if ("POST".equals(method) && "/runner/v1/cosign/verify-attestation".equals(path)) {
            JsonNode req = readJsonBody(exchange, objectMapper);
            UUID jobId = RunnerPathValidator.requireUuid(req.path("jobId").asText(null));
            sendJson(exchange, 200, cosignExecutor.verifyAttestation(
                    jobId,
                    req.path("imageRef").asText(null),
                    req.path("signerType").asText("COSIGN_KEY"),
                    req.path("publicKeyPem").asText(null),
                    req.path("oidcIssuer").asText(null),
                    req.path("subjectPattern").asText(null),
                    req.path("predicateType").asText("slsaprovenance1"),
                    req.path("requireRekor").asBoolean(false),
                    req.path("allowHttpRegistry").asBoolean(false),
                    req.path("allowInsecureTls").asBoolean(false),
                    req.path("caCertPem").asText(null),
                    req.path("registryUsername").asText(null),
                    req.path("registrySecret").asText(null)
            ), objectMapper);
            return;
        }
        if ("POST".equals(method) && path.startsWith("/runner/v1/cancel/")) {
            drainBody(exchange.getRequestBody());
            UUID scanId = RunnerPathValidator.requireUuid(path.substring("/runner/v1/cancel/".length()));
            boolean cancelled = executor.cancel(scanId);
            sendJson(exchange, 200, Map.of("scanId", scanId.toString(), "cancelled", cancelled), objectMapper);
            return;
        }
        sendJson(exchange, 404, Map.of("code", "NOT_FOUND", "message", "Unsupported runner route."), objectMapper);
    }

    private static JsonNode readJsonBody(HttpExchange exchange, ObjectMapper objectMapper) throws IOException {
        byte[] bytes = readBoundedBytes(exchange.getRequestBody());
        if (bytes.length == 0) {
            throw new IllegalArgumentException("Request body is required.");
        }
        return objectMapper.readTree(bytes);
    }

    private static void drainBody(InputStream is) throws IOException {
        readBoundedBytes(is);
    }

    private static byte[] readBoundedBytes(InputStream is) throws IOException {
        byte[] buf = new byte[MAX_BODY_BYTES + 1];
        int offset = 0;
        int n;
        while (offset < buf.length && (n = is.read(buf, offset, buf.length - offset)) != -1) {
            offset += n;
        }
        if (offset > MAX_BODY_BYTES) {
            throw new IllegalArgumentException("Runner request body exceeded maximum size.");
        }
        byte[] out = new byte[offset];
        System.arraycopy(buf, 0, out, 0, offset);
        return out;
    }

    private static void sendJson(HttpExchange exchange, int status, Object payload, ObjectMapper objectMapper) throws IOException {
        byte[] body = objectMapper.writeValueAsBytes(payload);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(body);
        }
    }
}

package com.deployshield.scanner;

import com.deployshield.config.ScannerProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Authenticated HTTP client communicating exclusively with the out-of-process scanner-runner boundary.
 * The Spring Boot web JVM never invokes the Docker CLI or mounts the Docker socket.
 */
@Service
public class ScannerRunnerClient {

    public static final String TOKEN_HEADER = "X-DeployShield-Runner-Token";
    private static final Logger log = LoggerFactory.getLogger(ScannerRunnerClient.class);

    public record RunnerHealthResponse(
            boolean available,
            String scannerVersion,
            ScannerDbUpdateService.DbMetadata cache,
            String error
    ) {}

    public record RunnerScanResponse(
            String scannerVersion,
            ScannerDbUpdateService.DbMetadata cache,
            String reportRelPath
    ) {}

    public record RunnerSbomResponse(
            String scannerVersion,
            String sbomRelPath
    ) {}

    public record RunnerCosignVerifyResponse(
            boolean verified,
            String statusHint,
            String verifierVersion,
            String signerIdentity,
            boolean rekorVerified,
            String diagnosticMessage,
            String rawEvidenceJson
    ) {}

    public record RunnerCosignAttestationResponse(
            boolean verified,
            String statusHint,
            String verifierVersion,
            String predicateType,
            String subjectDigest,
            String builderId,
            String sourceRepository,
            String sourceCommitSha,
            String diagnosticMessage,
            String rawPredicateJson
    ) {}

    private final ScannerProperties scannerProperties;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    public ScannerRunnerClient(ScannerProperties scannerProperties, ObjectMapper objectMapper) {
        this.scannerProperties = scannerProperties;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(scannerProperties.runner().connectTimeoutSeconds()))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public RunnerHealthResponse checkHealth() {
        ensureTokenConfigured();
        HttpRequest req = authorizedBuilder("/runner/v1/health")
                .timeout(Duration.ofSeconds(20))
                .GET()
                .build();
        try {
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                throw new ScannerExecutionException("SCANNER_RUNNER_ERROR",
                        extractRunnerError(resp.body(), "Scanner boundary health check failed with status " + resp.statusCode()));
            }
            return objectMapper.readValue(resp.body(), RunnerHealthResponse.class);
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new ScannerUnavailableException("SCANNER_UNAVAILABLE", "Scanner boundary service is unreachable.");
        }
    }

    public ScannerDbUpdateService.DbMetadata updateDbCache() {
        ensureTokenConfigured();
        HttpRequest req = authorizedBuilder("/runner/v1/update-db")
                .timeout(Duration.ofSeconds(scannerProperties.trivy().dbUpdateTimeoutSeconds() * 2 + 15L))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                .build();
        try {
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                throw new ScannerExecutionException("DB_UPDATE_FAILED",
                        extractRunnerError(resp.body(), "Scanner DB update failed with status " + resp.statusCode()));
            }
            return objectMapper.readValue(resp.body(), ScannerDbUpdateService.DbMetadata.class);
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new ScannerUnavailableException("SCANNER_UNAVAILABLE", "Scanner boundary service is unreachable for DB update.");
        }
    }

    public RunnerScanResponse executeScan(
            UUID scanId,
            String sourceRelPath,
            String workRelPath,
            List<String> scanners,
            BooleanSupplier cancelRequested
    ) {
        Map<String, Object> payload = Map.of(
                "scanId", scanId.toString(),
                "sourceRelPath", sourceRelPath,
                "workRelPath", workRelPath,
                "scanners", scanners
        );
        String json = executeCancellablePost("/runner/v1/scan", scanId, payload, cancelRequested);
        try {
            return objectMapper.readValue(json, RunnerScanResponse.class);
        } catch (IOException ex) {
            throw new ScannerExecutionException("RUNNER_RESPONSE_INVALID", "Invalid scan response from scanner boundary.", ex);
        }
    }

    public RunnerSbomResponse executeSbom(
            UUID scanId,
            String sourceRelPath,
            String workRelPath,
            BooleanSupplier cancelRequested
    ) {
        Map<String, Object> payload = Map.of(
                "scanId", scanId.toString(),
                "sourceRelPath", sourceRelPath,
                "workRelPath", workRelPath
        );
        String json = executeCancellablePost("/runner/v1/sbom", scanId, payload, cancelRequested);
        try {
            return objectMapper.readValue(json, RunnerSbomResponse.class);
        } catch (IOException ex) {
            throw new ScannerExecutionException("RUNNER_RESPONSE_INVALID", "Invalid SBOM response from scanner boundary.", ex);
        }
    }

    public RunnerScanResponse executeImageScan(
            UUID artifactScanId,
            String artifactRelPath,
            String workRelPath,
            BooleanSupplier cancelRequested
    ) {
        Map<String, Object> payload = Map.of(
                "artifactScanId", artifactScanId.toString(),
                "artifactRelPath", artifactRelPath,
                "workRelPath", workRelPath
        );
        String json = executeCancellablePost("/runner/v1/image-scan", artifactScanId, payload, cancelRequested);
        try {
            return objectMapper.readValue(json, RunnerScanResponse.class);
        } catch (IOException ex) {
            throw new ScannerExecutionException("RUNNER_RESPONSE_INVALID", "Invalid image scan response from scanner boundary.", ex);
        }
    }

    public RunnerSbomResponse executeImageSbom(
            UUID artifactScanId,
            String artifactRelPath,
            String workRelPath,
            BooleanSupplier cancelRequested
    ) {
        Map<String, Object> payload = Map.of(
                "artifactScanId", artifactScanId.toString(),
                "artifactRelPath", artifactRelPath,
                "workRelPath", workRelPath
        );
        String json = executeCancellablePost("/runner/v1/image-sbom", artifactScanId, payload, cancelRequested);
        try {
            return objectMapper.readValue(json, RunnerSbomResponse.class);
        } catch (IOException ex) {
            throw new ScannerExecutionException("RUNNER_RESPONSE_INVALID", "Invalid image SBOM response from scanner boundary.", ex);
        }
    }

    public RunnerCosignVerifyResponse verifyCosignSignature(Map<String, Object> payload) {
        String json = executeCancellablePost("/runner/v1/cosign/verify", null, payload, () -> false);
        try {
            return objectMapper.readValue(json, RunnerCosignVerifyResponse.class);
        } catch (IOException ex) {
            throw new ScannerExecutionException("RUNNER_RESPONSE_INVALID", "Invalid Cosign verify response.", ex);
        }
    }

    public RunnerCosignAttestationResponse verifyCosignAttestation(Map<String, Object> payload) {
        String json = executeCancellablePost("/runner/v1/cosign/verify-attestation", null, payload, () -> false);
        try {
            return objectMapper.readValue(json, RunnerCosignAttestationResponse.class);
        } catch (IOException ex) {
            throw new ScannerExecutionException("RUNNER_RESPONSE_INVALID", "Invalid Cosign attestation response.", ex);
        }
    }

    public void cancelJob(UUID scanId) {
        String token = scannerProperties.runner().token();
        if (token == null || token.isBlank()) {
            return;
        }
        try {
            HttpRequest req = authorizedBuilder("/runner/v1/cancel/" + scanId)
                    .timeout(Duration.ofSeconds(10))
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build();
            httpClient.send(req, HttpResponse.BodyHandlers.discarding());
        } catch (Exception ex) {
            log.debug("Failed to signal runner cancellation for {}: {}", scanId, ex.getMessage());
        }
    }

    private String executeCancellablePost(
            String path,
            UUID scanId,
            Object payload,
            BooleanSupplier cancelRequested
    ) {
        ensureTokenConfigured();
        String body;
        try {
            body = objectMapper.writeValueAsString(payload);
        } catch (IOException ex) {
            throw new ScannerExecutionException("RUNNER_REQUEST_INVALID", "Unable to serialize runner payload.", ex);
        }

        long timeoutSec = Math.max(5L, scannerProperties.timeoutSeconds());
        HttpRequest req = authorizedBuilder(path)
                .timeout(Duration.ofSeconds(timeoutSec + 10L))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();

        CompletableFuture<HttpResponse<String>> future = httpClient.sendAsync(req, HttpResponse.BodyHandlers.ofString());
        long deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSec);
        try {
            while (true) {
                if (cancelRequested != null && cancelRequested.getAsBoolean()) {
                    if (scanId != null) {
                        cancelJob(scanId);
                    }
                    future.cancel(true);
                    throw new ScanCancelledException("Scan cancelled during isolated scanner execution.");
                }
                if (System.nanoTime() > deadlineNanos) {
                    if (scanId != null) {
                        cancelJob(scanId);
                    }
                    future.cancel(true);
                    throw new ScanTimedOutException("Scanner execution exceeded the configured timeout.");
                }
                try {
                    HttpResponse<String> resp = future.get(200, TimeUnit.MILLISECONDS);
                    return unwrapResponse(resp);
                } catch (TimeoutException ignored) {
                }
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            if (scanId != null) {
                cancelJob(scanId);
            }
            future.cancel(true);
            throw new ScanCancelledException("Scanner execution wait was interrupted.");
        } catch (java.util.concurrent.ExecutionException ex) {
            Throwable cause = ex.getCause();
            if (cause instanceof ScannerExecutionException sEx) {
                throw sEx;
            }
            throw new ScannerUnavailableException("SCANNER_UNAVAILABLE",
                    "Scanner boundary call failed: " + (cause != null ? cause.getMessage() : ex.getMessage()));
        }
    }

    private String unwrapResponse(HttpResponse<String> resp) {
        int status = resp.statusCode();
        if (status == 200) {
            return resp.body();
        }
        String code = extractErrorCode(resp.body(), "SCANNER_EXECUTION_FAILED");
        String msg = extractRunnerError(resp.body(), "Scanner boundary returned HTTP " + status);
        if ("SCAN_CANCELLED".equals(code) || status == 409) {
            throw new ScanCancelledException(msg);
        }
        if ("SCAN_TIMED_OUT".equals(code) || status == 504) {
            throw new ScanTimedOutException(msg);
        }
        throw new ScannerExecutionException(code, msg);
    }

    private HttpRequest.Builder authorizedBuilder(String path) {
        return HttpRequest.newBuilder()
                .uri(URI.create(scannerProperties.runner().url() + path))
                .header(TOKEN_HEADER, scannerProperties.runner().token());
    }

    private void ensureTokenConfigured() {
        String token = scannerProperties.runner().token();
        if (token == null || token.isBlank() || token.length() < 16) {
            throw new ScannerUnavailableException("SCANNER_UNAVAILABLE", "Scanner boundary runner token is not configured.");
        }
    }

    private String extractRunnerError(String body, String fallback) {
        if (body == null || body.isBlank()) {
            return fallback;
        }
        try {
            JsonNode node = objectMapper.readTree(body);
            String msg = node.path("message").asText(null);
            return (msg != null && !msg.isBlank()) ? msg : fallback;
        } catch (Exception ex) {
            return fallback;
        }
    }

    private String extractErrorCode(String body, String fallback) {
        if (body == null || body.isBlank()) {
            return fallback;
        }
        try {
            JsonNode node = objectMapper.readTree(body);
            String code = node.path("code").asText(null);
            return (code != null && !code.isBlank()) ? code : fallback;
        } catch (Exception ex) {
            return fallback;
        }
    }
}

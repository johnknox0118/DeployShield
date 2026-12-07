package com.deployshield.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.deployshield.integration.provider.IntegrationStatus;
import com.deployshield.integration.provider.SourceVerificationStatus;
import com.deployshield.integration.security.MachineTokenHasher;
import com.deployshield.integration.security.WebhookSignatureVerifier;
import com.deployshield.policy.GateDecisionType;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Repeatable micro-benchmark for Phase 9 cryptographic primitives and gate truth evaluation
 * (after explicit JIT warmup).
 */
class PipelinePerformanceBenchmarkTest {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    @Test
    void benchmarkCryptoAndGatePrimitivesAndSaveMetrics() throws Exception {
        MachineTokenHasher tokenHasher = new MachineTokenHasher();
        WebhookSignatureVerifier hmacVerifier = new WebhookSignatureVerifier();
        var generated = tokenHasher.generateToken();
        String secret = "benchmark-webhook-secret-key-2026";
        byte[] samplePayload = "{\"ref\":\"refs/heads/main\",\"after\":\"a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\"}"
                .getBytes(StandardCharsets.UTF_8);
        String header = hmacVerifier.computeGitHubSha256Header(secret, samplePayload);

        // Warmup JIT
        for (int i = 0; i < 500; i++) {
            String h = tokenHasher.sha256Hex(generated.plaintextToken());
            tokenHasher.constantTimeHashEquals(h, generated.tokenHashHex());
            hmacVerifier.verifyGitHubSha256(secret, samplePayload, header);
            PipelineGateEnforcementService.computeContinuationAllowed(
                    IntegrationStatus.ACTIVE, SourceVerificationStatus.VERIFIED_COMMIT,
                    GateDecisionType.PASS, true, "VALID", 0, 0);
        }

        int iterations = 10_000;
        long t0 = System.nanoTime();
        for (int i = 0; i < iterations; i++) {
            String h = tokenHasher.sha256Hex(generated.plaintextToken());
            tokenHasher.constantTimeHashEquals(h, generated.tokenHashHex());
        }
        double authAvgUs = (System.nanoTime() - t0) / 1_000.0 / iterations;

        long t1 = System.nanoTime();
        for (int i = 0; i < iterations; i++) {
            hmacVerifier.verifyGitHubSha256(secret, samplePayload, header);
        }
        double hmacAvgUs = (System.nanoTime() - t1) / 1_000.0 / iterations;

        long t2 = System.nanoTime();
        for (int i = 0; i < iterations; i++) {
            PipelineGateEnforcementService.computeContinuationAllowed(
                    IntegrationStatus.ACTIVE, SourceVerificationStatus.VERIFIED_COMMIT,
                    GateDecisionType.PASS, true, "VALID", 0, 0);
        }
        double gateEvalAvgNs = (double) (System.nanoTime() - t2) / iterations;

        assertThat(authAvgUs).isLessThan(1000.0);
        assertThat(hmacAvgUs).isLessThan(1000.0);

        Map<String, Object> metrics = new LinkedHashMap<>();
        metrics.put("iterations", iterations);
        metrics.put("machineTokenHashVerifyAvgMicroseconds", Math.round(authAvgUs * 1000.0) / 1000.0);
        metrics.put("webhookHmacSha256VerifyAvgMicroseconds", Math.round(hmacAvgUs * 1000.0) / 1000.0);
        metrics.put("gateContinuationRuleAvgNanoseconds", Math.round(gateEvalAvgNs * 100.0) / 100.0);

        Path resultsDir = Path.of("..").toAbsolutePath().normalize().resolve("research-dataset/results");
        Files.createDirectories(resultsDir);
        Files.writeString(resultsDir.resolve("phase9_performance_results.json"), mapper.writeValueAsString(metrics));
    }
}

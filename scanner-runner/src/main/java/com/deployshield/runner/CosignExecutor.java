package com.deployshield.runner;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Isolated Cosign signature and in-toto/SLSA attestation verifier running inside scanner-runner.
 */
public class CosignExecutor {

    private static final Pattern VERSION_PATTERN = Pattern.compile("GitVersion:\\s*([^\\r\\n]+)");
    private static final Set<String> ALLOWED_PREDICATE_TYPES = Set.of(
            "slsaprovenance", "slsaprovenance02", "slsaprovenance1", "custom"
    );

    private final RunnerConfig config;
    private final ObjectMapper objectMapper;

    public CosignExecutor(RunnerConfig config, ObjectMapper objectMapper) {
        this.config = config;
        this.objectMapper = objectMapper;
    }

    public record SignatureVerifyResult(
            boolean verified,
            String statusHint,
            String verifierVersion,
            String signerIdentity,
            boolean rekorVerified,
            String diagnosticMessage,
            String rawEvidenceJson
    ) {}

    public record AttestationVerifyResult(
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

    public String probeVersion() {
        ProcessResult res = runCosign(List.of(config.cosignBinary(), "version"), 10L);
        Matcher m = VERSION_PATTERN.matcher(res.output());
        return m.find() ? m.group(1).trim() : (res.exitCode() == 0 ? "cosign-cli" : "unavailable");
    }

    public SignatureVerifyResult verifySignature(
            UUID jobId,
            String imageRef,
            String signerType,
            String publicKeyPem,
            String oidcIssuer,
            String subjectPattern,
            boolean requireRekor,
            boolean allowHttpRegistry,
            boolean allowInsecureTls,
            String caCertPem,
            String registryUsername,
            String registrySecret
    ) {
        String pinnedRef = RunnerPathValidator.requireDigestPinnedRef(imageRef);
        Path workDir = RunnerPathValidator.resolveValidatedArtifactWorkDir(
                config.storageRoot(), "artifact-work/" + jobId);
        try {
            String version = probeVersion();
            List<String> cmd = new ArrayList<>();
            cmd.add(config.cosignBinary());
            cmd.add("verify");
            cmd.add("--output");
            cmd.add("json");
            appendTrustAndRegistryFlags(cmd, workDir, signerType, publicKeyPem, oidcIssuer, subjectPattern,
                    requireRekor, allowHttpRegistry, allowInsecureTls, caCertPem, registryUsername, registrySecret);
            cmd.add(pinnedRef);

            ProcessResult res = runCosign(cmd, 45L);
            if (res.exitCode() == 0) {
                String out = extractJsonLines(res.output());
                String identity = extractIdentityFromVerifyJson(out);
                return new SignatureVerifyResult(
                        true,
                        "VERIFIED",
                        version,
                        identity != null ? identity : subjectPattern,
                        requireRekor,
                        "Cosign signature cryptographically verified against immutable digest.",
                        out
                );
            }
            String statusHint = classifySignatureFailure(res.output());
            return new SignatureVerifyResult(
                    false,
                    statusHint,
                    version,
                    null,
                    false,
                    sanitizeDiagnostic(res.output()),
                    null
            );
        } catch (IOException ex) {
            return new SignatureVerifyResult(false, "ERROR", "unavailable", null, false,
                    "Unable to prepare isolated Cosign key material.", null);
        } finally {
            deleteQuietly(workDir);
        }
    }

    public AttestationVerifyResult verifyAttestation(
            UUID jobId,
            String imageRef,
            String signerType,
            String publicKeyPem,
            String oidcIssuer,
            String subjectPattern,
            String predicateType,
            boolean requireRekor,
            boolean allowHttpRegistry,
            boolean allowInsecureTls,
            String caCertPem,
            String registryUsername,
            String registrySecret
    ) {
        String pinnedRef = RunnerPathValidator.requireDigestPinnedRef(imageRef);
        String safeType = (predicateType == null || predicateType.isBlank())
                ? "slsaprovenance1"
                : predicateType.trim().toLowerCase(Locale.ROOT);
        if (!ALLOWED_PREDICATE_TYPES.contains(safeType)) {
            throw new IllegalArgumentException("Unsupported Cosign attestation type: " + predicateType);
        }
        Path workDir = RunnerPathValidator.resolveValidatedArtifactWorkDir(
                config.storageRoot(), "artifact-work/" + jobId);
        try {
            String version = probeVersion();
            List<String> cmd = new ArrayList<>();
            cmd.add(config.cosignBinary());
            cmd.add("verify-attestation");
            cmd.add("--type");
            cmd.add(safeType);
            appendTrustAndRegistryFlags(cmd, workDir, signerType, publicKeyPem, oidcIssuer, subjectPattern,
                    requireRekor, allowHttpRegistry, allowInsecureTls, caCertPem, registryUsername, registrySecret);
            cmd.add(pinnedRef);

            ProcessResult res = runCosign(cmd, 45L);
            if (res.exitCode() != 0) {
                return new AttestationVerifyResult(
                        false,
                        classifyAttestationFailure(res.output()),
                        version,
                        null, null, null, null, null,
                        sanitizeDiagnostic(res.output()),
                        null
                );
            }
            return parseAttestationStatement(version, res.output());
        } catch (IOException ex) {
            return new AttestationVerifyResult(false, "ERROR", "unavailable",
                    null, null, null, null, null,
                    "Unable to prepare isolated Cosign attestation verification.", null);
        } finally {
            deleteQuietly(workDir);
        }
    }

    private void appendTrustAndRegistryFlags(
            List<String> cmd,
            Path workDir,
            String signerType,
            String publicKeyPem,
            String oidcIssuer,
            String subjectPattern,
            boolean requireRekor,
            boolean allowHttpRegistry,
            boolean allowInsecureTls,
            String caCertPem,
            String registryUsername,
            String registrySecret
    ) throws IOException {
        if ("COSIGN_KEYLESS".equalsIgnoreCase(signerType)) {
            if (oidcIssuer == null || oidcIssuer.isBlank() || subjectPattern == null || subjectPattern.isBlank()) {
                throw new IllegalArgumentException("Keyless Cosign verification requires oidcIssuer and subjectPattern.");
            }
            cmd.add("--certificate-oidc-issuer-regexp");
            cmd.add(oidcIssuer.trim());
            cmd.add("--certificate-identity-regexp");
            cmd.add(subjectPattern.trim());
        } else {
            if (publicKeyPem == null || publicKeyPem.isBlank()) {
                throw new IllegalArgumentException("Key-based Cosign verification requires publicKeyPem.");
            }
            Path keyFile = workDir.resolve("cosign.pub");
            Files.writeString(keyFile, publicKeyPem.trim() + "\n", StandardCharsets.UTF_8);
            cmd.add("--key");
            cmd.add(keyFile.toString());
        }
        cmd.add(requireRekor ? "--insecure-ignore-tlog=false" : "--insecure-ignore-tlog=true");
        if (allowHttpRegistry) {
            cmd.add("--allow-http-registry=true");
        }
        if (allowInsecureTls) {
            cmd.add("--allow-insecure-registry=true");
        }
        if (caCertPem != null && !caCertPem.isBlank()) {
            Path caFile = workDir.resolve("registry-ca.pem");
            Files.writeString(caFile, caCertPem.trim() + "\n", StandardCharsets.UTF_8);
            cmd.add("--registry-cacert");
            cmd.add(caFile.toString());
        }
        if (registryUsername != null && !registryUsername.isBlank()
                && registrySecret != null && !registrySecret.isBlank()) {
            cmd.add("--registry-username");
            cmd.add(registryUsername.trim());
            cmd.add("--registry-password");
            cmd.add(registrySecret.trim());
        } else if (registrySecret != null && !registrySecret.isBlank()) {
            cmd.add("--registry-token");
            cmd.add(registrySecret.trim());
        }
    }

    private AttestationVerifyResult parseAttestationStatement(String version, String rawOutput) {
        String[] lines = rawOutput.split("\\R+");
        for (String line : lines) {
            String trimmed = line.trim();
            if (!trimmed.startsWith("{")) {
                continue;
            }
            try {
                JsonNode dsse = objectMapper.readTree(trimmed);
                String payloadB64 = dsse.path("payload").asText(null);
                if (payloadB64 == null || payloadB64.isBlank()) {
                    continue;
                }
                byte[] decoded = Base64.getDecoder().decode(payloadB64);
                JsonNode stmt = objectMapper.readTree(decoded);
                String predType = stmt.path("predicateType").asText(null);
                String subjectDigest = null;
                if (stmt.path("subject").isArray() && !stmt.path("subject").isEmpty()) {
                    String sha = stmt.path("subject").get(0).path("digest").path("sha256").asText(null);
                    if (sha != null && !sha.isBlank()) {
                        subjectDigest = "sha256:" + sha.toLowerCase(Locale.ROOT);
                    }
                }
                JsonNode pred = stmt.path("predicate");
                String builderId = firstNonBlank(
                        pred.path("runDetails").path("builder").path("id").asText(null),
                        pred.path("builder").path("id").asText(null)
                );
                String sourceRepo = null;
                String sourceCommit = null;
                JsonNode extParams = pred.path("buildDefinition").path("externalParameters");
                sourceRepo = firstNonBlank(
                        extParams.path("source").path("uri").asText(null),
                        extParams.path("workflow").path("repository").asText(null),
                        pred.path("invocation").path("configSource").path("uri").asText(null)
                );
                sourceCommit = firstNonBlank(
                        extParams.path("source").path("digest").path("sha1").asText(null),
                        extParams.path("source").path("digest").path("gitCommit").asText(null),
                        extParams.path("workflow").path("ref").asText(null),
                        pred.path("invocation").path("configSource").path("digest").path("sha1").asText(null)
                );
                JsonNode deps = pred.path("buildDefinition").path("resolvedDependencies");
                if (deps.isArray()) {
                    for (JsonNode dep : deps) {
                        if (sourceRepo == null) {
                            sourceRepo = dep.path("uri").asText(null);
                        }
                        if (sourceCommit == null) {
                            sourceCommit = firstNonBlank(
                                    dep.path("digest").path("gitCommit").asText(null),
                                    dep.path("digest").path("sha1").asText(null)
                            );
                        }
                    }
                }
                return new AttestationVerifyResult(
                        true,
                        "VERIFIED",
                        version,
                        predType,
                        subjectDigest,
                        builderId,
                        sourceRepo,
                        sourceCommit,
                        "Verified Cosign in-toto attestation signature and decoded provenance statement.",
                        objectMapper.writeValueAsString(stmt)
                );
            } catch (Exception ignored) {
            }
        }
        return new AttestationVerifyResult(false, "INVALID_ATTESTATION", version,
                null, null, null, null, null,
                "Cosign returned zero parseable in-toto DSSE payloads.", null);
    }

    private String extractIdentityFromVerifyJson(String json) {
        try {
            JsonNode root = objectMapper.readTree(json);
            JsonNode first = root.isArray() && !root.isEmpty() ? root.get(0) : root;
            JsonNode opt = first.path("optional");
            String sub = opt.path("Subject").asText(null);
            if (sub != null && !sub.isBlank()) {
                return sub;
            }
            return opt.path("Issuer").asText(null);
        } catch (Exception ex) {
            return null;
        }
    }

    private String extractJsonLines(String output) {
        if (output == null) {
            return "[]";
        }
        int bracket = output.indexOf('[');
        int brace = output.indexOf('{');
        int start = (bracket >= 0 && (brace < 0 || bracket < brace)) ? bracket : brace;
        return start >= 0 ? output.substring(start).trim() : output;
    }

    private static String classifySignatureFailure(String raw) {
        String lower = raw == null ? "" : raw.toLowerCase(Locale.ROOT);
        if (lower.contains("no matching signatures") || lower.contains("no signatures found")
                || lower.contains("entity not found in registry")) {
            return "MISSING";
        }
        if (lower.contains("subject") || lower.contains("issuer")) {
            return "UNTRUSTED_SIGNER";
        }
        if (lower.contains("invalid signature") || lower.contains("signature")
                || lower.contains("verification") || lower.contains("ecdsa")) {
            return "INVALID_SIGNATURE";
        }
        return "ERROR";
    }

    private static String classifyAttestationFailure(String raw) {
        String lower = raw == null ? "" : raw.toLowerCase(Locale.ROOT);
        if (lower.contains("no matching attestations") || lower.contains("no attestations")
                || lower.contains("entity not found")) {
            return "MISSING";
        }
        if (lower.contains("invalid") || lower.contains("signature") || lower.contains("verification")) {
            return "INVALID_ATTESTATION";
        }
        return "ERROR";
    }

    private static String sanitizeDiagnostic(String raw) {
        if (raw == null || raw.isBlank()) {
            return "Cosign verification failed without detailed output.";
        }
        String collapsed = raw.replaceAll("\\s+", " ").trim();
        return collapsed.length() > 380 ? collapsed.substring(0, 380) : collapsed;
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v.trim();
            }
        }
        return null;
    }

    private record ProcessResult(int exitCode, String output) {}

    private ProcessResult runCosign(List<String> cmd, long timeoutSeconds) {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process process;
        try {
            process = pb.start();
        } catch (IOException ex) {
            return new ProcessResult(127, "Unable to invoke Cosign binary: " + ex.getMessage());
        }
        StringBuilder sb = new StringBuilder();
        Thread reader = Thread.ofVirtual().start(() -> {
            try (InputStream is = process.getInputStream()) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = is.read(buf)) != -1) {
                    if (sb.length() < 65536) {
                        String s = new String(buf, 0, n, StandardCharsets.UTF_8);
                        sb.append(s, 0, Math.min(s.length(), 65536 - sb.length()));
                    }
                }
            } catch (IOException ignored) {
            }
        });
        try {
            boolean done = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            if (!done) {
                process.destroyForcibly();
                return new ProcessResult(124, "Cosign verification timed out after " + timeoutSeconds + "s.");
            }
            reader.join(2000);
            return new ProcessResult(process.exitValue(), sb.toString().trim());
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
            return new ProcessResult(130, "Cosign verification interrupted.");
        }
    }

    private static void deleteQuietly(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (var walk = Files.walk(dir)) {
            walk.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
        }
    }
}

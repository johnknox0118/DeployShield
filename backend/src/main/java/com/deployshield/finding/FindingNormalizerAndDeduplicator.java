package com.deployshield.finding;

import com.deployshield.common.Environment;
import com.deployshield.project.Project;
import com.deployshield.project.SourceStorageService;
import com.deployshield.scanner.Scan;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Normalizes Trivy and custom rule outputs into a canonical {@link Finding} schema
 * with deterministic SHA-256 fingerprints, conservative cross-scanner equivalence deduplication,
 * and strict secret redaction.
 */
@Service
public class FindingNormalizerAndDeduplicator {

    /**
     * Only explicitly proven 1:1 configuration equivalences between Trivy/AVD checks and DeployShield
     * static rules are collapsed so duplicate counting is avoided without blindly merging distinct issues.
     */
    private static final Map<String, String> EQUIVALENT_CONFIG_CONDITIONS = Map.ofEntries(
            Map.entry("DS002", "EQUIV:DOCKER_USER"),
            Map.entry("AVD-DS-0002", "EQUIV:DOCKER_USER"),
            Map.entry("DS-0002", "EQUIV:DOCKER_USER"),
            Map.entry("DS-DOCKER-001", "EQUIV:DOCKER_USER"),
            Map.entry("DS-DOCKER-002", "EQUIV:DOCKER_USER"),

            Map.entry("DS001", "EQUIV:DOCKER_BASE_TAG"),
            Map.entry("AVD-DS-0001", "EQUIV:DOCKER_BASE_TAG"),
            Map.entry("DS-DOCKER-003", "EQUIV:DOCKER_BASE_TAG"),

            Map.entry("DS005", "EQUIV:DOCKER_ADD"),
            Map.entry("AVD-DS-0005", "EQUIV:DOCKER_ADD"),
            Map.entry("DS-DOCKER-004", "EQUIV:DOCKER_ADD"),

            Map.entry("KSV017", "EQUIV:K8S_PRIVILEGED"),
            Map.entry("AVD-KSV-0017", "EQUIV:K8S_PRIVILEGED"),
            Map.entry("DS-K8S-001", "EQUIV:K8S_PRIVILEGED"),

            Map.entry("KSV012", "EQUIV:K8S_ROOT_USER"),
            Map.entry("AVD-KSV-0012", "EQUIV:K8S_ROOT_USER"),
            Map.entry("DS-K8S-002", "EQUIV:K8S_ROOT_USER"),

            Map.entry("KSV001", "EQUIV:K8S_PRIV_ESC"),
            Map.entry("AVD-KSV-0001", "EQUIV:K8S_PRIV_ESC"),
            Map.entry("DS-K8S-003", "EQUIV:K8S_PRIV_ESC"),

            Map.entry("KSV009", "EQUIV:K8S_HOST_NETWORK"),
            Map.entry("AVD-KSV-0009", "EQUIV:K8S_HOST_NETWORK"),

            Map.entry("KSV010", "EQUIV:K8S_HOST_PID"),
            Map.entry("AVD-KSV-0010", "EQUIV:K8S_HOST_PID"),

            Map.entry("KSV014", "EQUIV:K8S_READONLY_FS"),
            Map.entry("AVD-KSV-0014", "EQUIV:K8S_READONLY_FS"),
            Map.entry("DS-K8S-008", "EQUIV:K8S_READONLY_FS")
    );

    private final ObjectMapper objectMapper;

    public FindingNormalizerAndDeduplicator(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public static Severity normalizeSeverity(String raw) {
        if (raw == null || raw.isBlank()) {
            return Severity.UNKNOWN;
        }
        return switch (raw.trim().toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH" -> Severity.HIGH;
            case "MEDIUM" -> Severity.MEDIUM;
            case "LOW" -> Severity.LOW;
            case "INFO", "INFORMATIONAL", "NEGLIGIBLE" -> Severity.INFO;
            default -> Severity.UNKNOWN;
        };
    }

    public List<Finding> deduplicateAndBuild(
            Project project,
            Scan scan,
            UUID sourceId,
            Environment environment,
            Instant detectedAt,
            List<NormalizedFindingCandidate> candidates,
            Map<String, Instant> earliestSeenByFingerprint
    ) {
        Map<String, CandidateEnvelope> deduped = new LinkedHashMap<>();

        for (NormalizedFindingCandidate raw : candidates) {
            NormalizedFindingCandidate sanitized = sanitize(raw);
            String fingerprint = computeFingerprint(sourceId, sanitized);
            deduped.merge(fingerprint, CandidateEnvelope.of(sanitized, fingerprint), CandidateEnvelope::merge);
        }

        List<Finding> entities = new ArrayList<>(deduped.size());
        for (CandidateEnvelope env : deduped.values()) {
            NormalizedFindingCandidate c = env.primary();
            Instant firstSeen = earliestSeenByFingerprint.getOrDefault(env.fingerprint(), detectedAt);
            Finding entity = new Finding(
                    project.getOrganization(),
                    project,
                    scan,
                    sourceId,
                    truncate(c.title(), 255),
                    c.description(),
                    c.type(),
                    c.severity(),
                    truncate(c.originalSeverity(), 24),
                    truncate(env.sourceAttribution(), 80),
                    truncate(c.scannerName(), 64),
                    truncate(c.scannerVersion(), 64),
                    truncate(c.ruleId(), 120),
                    truncate(c.resource(), 512),
                    truncate(c.filePath(), 512),
                    c.lineStart(),
                    c.lineEnd(),
                    truncate(c.cve(), 64),
                    truncate(c.policyCode(), 64),
                    truncate(c.packageName(), 180),
                    truncate(c.installedVersion(), 160),
                    truncate(c.fixedVersion(), 160),
                    c.fixAvailable(),
                    firstSeen,
                    detectedAt,
                    environment,
                    c.evidence(),
                    c.remediation(),
                    serializeUrls(c.referenceUrls()),
                    truncate(env.confidenceNote(), 300),
                    env.fingerprint()
            );
            entity.setComparisonKey(computeComparisonKey(c));
            if (c.type() == FindingType.VULNERABILITY) {
                entity.setFixState(c.fixAvailable() ? "FIX_AVAILABLE" : "NO_FIX_REPORTED");
            }
            if (c.vulnMetadata() != null) {
                NormalizedFindingCandidate.VulnEnrichmentHint hint = c.vulnMetadata();
                entity.setPurl(truncate(hint.purl(), 512));
                entity.setCvssVersion(truncate(hint.cvssVersion(), 16));
                entity.setCvssBaseScore(hint.cvssBaseScore());
                entity.setCvssVector(truncate(hint.cvssVector(), 160));
                entity.setCvssAuthority(truncate(hint.cvssAuthority(), 80));
                entity.setCweIdsJson(serializeUrlsOrStrings(hint.cweIds()));
            }
            entities.add(entity);
        }
        return entities;
    }

    /**
     * Source-independent identity for historical scan comparison across uploads and revisions.
     */
    public String computeComparisonKey(NormalizedFindingCandidate c) {
        String normPath = normalizePath(c.filePath());
        String key;
        if (c.type() == FindingType.VULNERABILITY) {
            String vulnId = nonBlankOr(c.cve(), nonBlankOr(c.ruleId(), c.title()));
            String pkg = nonBlankOr(c.packageName(), "-");
            String eco = extractEcosystemFromPurl(c.vulnMetadata() != null ? c.vulnMetadata().purl() : null);
            key = "VULN|" + normPath + "|" + vulnId.toUpperCase(Locale.ROOT)
                    + "|" + eco + "|" + pkg.toLowerCase(Locale.ROOT);
        } else if (c.type() == FindingType.SECRET) {
            String rule = nonBlankOr(c.ruleId(), c.title());
            key = "SECRET|" + normPath + "|" + rule.toUpperCase(Locale.ROOT);
        } else {
            String equiv = resolveEquivalenceKey(c);
            String resourceKey = equiv.startsWith("EQUIV:DOCKER_") ? "" : normalizeResourceKey(c.resource(), normPath);
            key = "CONFIG|" + normPath + "|" + equiv + "|" + resourceKey;
        }
        return SourceStorageService.sha256Hex(key.getBytes(StandardCharsets.UTF_8));
    }

    private static String extractEcosystemFromPurl(String purl) {
        if (purl == null || !purl.startsWith("pkg:")) {
            return "-";
        }
        int slash = purl.indexOf('/', 4);
        return slash > 4 ? purl.substring(4, slash).toLowerCase(Locale.ROOT) : "-";
    }

    private String serializeUrlsOrStrings(List<String> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(values);
        } catch (JsonProcessingException ex) {
            return null;
        }
    }

    public String computeFingerprint(UUID sourceId, NormalizedFindingCandidate c) {
        String normPath = normalizePath(c.filePath());
        String key;
        if (c.type() == FindingType.VULNERABILITY) {
            String vulnId = nonBlankOr(c.cve(), nonBlankOr(c.ruleId(), c.title()));
            String pkg = nonBlankOr(c.packageName(), "-");
            String ver = nonBlankOr(c.installedVersion(), "-");
            key = "VULN|" + sourceId + "|" + normPath + "|" + vulnId.toUpperCase(Locale.ROOT)
                    + "|" + pkg.toLowerCase(Locale.ROOT) + "|" + ver.toLowerCase(Locale.ROOT);
        } else if (c.type() == FindingType.SECRET) {
            String rule = nonBlankOr(c.ruleId(), c.title());
            int line = c.lineStart() != null ? c.lineStart() : 0;
            key = "SECRET|" + sourceId + "|" + normPath + "|" + rule.toUpperCase(Locale.ROOT) + "|" + line;
        } else {
            String equiv = resolveEquivalenceKey(c);
            String resourceKey = equiv.startsWith("EQUIV:DOCKER_") ? "" : normalizeResourceKey(c.resource(), normPath);
            key = "CONFIG|" + sourceId + "|" + normPath + "|" + equiv + "|" + resourceKey;
        }
        return SourceStorageService.sha256Hex(key.getBytes(StandardCharsets.UTF_8));
    }

    private static String resolveEquivalenceKey(NormalizedFindingCandidate c) {
        if (c.ruleId() != null) {
            String upperRule = c.ruleId().trim().toUpperCase(Locale.ROOT);
            if ("DS-K8S-004".equals(upperRule)) {
                String haystack = ((c.resource() != null ? c.resource() : "") + " "
                        + (c.title() != null ? c.title() : "")).toLowerCase(Locale.ROOT);
                if (haystack.contains("hostnetwork")) {
                    return "EQUIV:K8S_HOST_NETWORK";
                }
                if (haystack.contains("hostpid")) {
                    return "EQUIV:K8S_HOST_PID";
                }
            }
            String mapped = EQUIVALENT_CONFIG_CONDITIONS.get(upperRule);
            if (mapped != null) {
                return mapped;
            }
            return "RULE:" + upperRule;
        }
        return "TITLE:" + (c.title() != null ? c.title().toLowerCase(Locale.ROOT) : "");
    }

    private static String normalizeResourceKey(String resource, String normPath) {
        if (resource == null || resource.isBlank() || resource.equalsIgnoreCase(normPath)) {
            return "-";
        }
        String r = resource.trim().toLowerCase(Locale.ROOT);
        // Collapse Trivy "path > resource" vs custom "kind/name" cautiously: preserve document/container name if clear
        return r.replace('\\', '/');
    }

    private static NormalizedFindingCandidate sanitize(NormalizedFindingCandidate c) {
        String safeDesc = SecretRedactor.redactText(c.description());
        String safeEvidence = c.type() == FindingType.SECRET
                ? SecretRedactor.formatRedactedSecretEvidence(c.ruleId(), c.title(), c.filePath(), c.lineStart())
                : SecretRedactor.redactText(c.evidence());
        String safeTitle = SecretRedactor.redactText(c.title());
        String safeRemediation = SecretRedactor.redactText(c.remediation());
        return new NormalizedFindingCandidate(
                safeTitle,
                safeDesc,
                c.type(),
                c.severity(),
                c.originalSeverity(),
                c.sourceLabel(),
                c.scannerName(),
                c.scannerVersion(),
                c.ruleId(),
                c.resource(),
                normalizePath(c.filePath()),
                c.lineStart(),
                c.lineEnd(),
                c.cve(),
                c.policyCode(),
                c.packageName(),
                c.installedVersion(),
                c.fixedVersion(),
                c.fixAvailable(),
                safeEvidence,
                safeRemediation,
                c.referenceUrls(),
                c.confidenceNote(),
                c.vulnMetadata()
        );
    }

    private String serializeUrls(List<String> urls) {
        if (urls == null || urls.isEmpty()) {
            return null;
        }
        List<String> clean = urls.stream()
                .filter(u -> u != null && (u.startsWith("https://") || u.startsWith("http://")))
                .distinct()
                .limit(8)
                .toList();
        if (clean.isEmpty()) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(clean);
        } catch (JsonProcessingException ex) {
            return null;
        }
    }

    private static String normalizePath(String path) {
        if (path == null || path.isBlank()) {
            return null;
        }
        String clean = path.trim().replace('\\', '/');
        while (clean.startsWith("./")) {
            clean = clean.substring(2);
        }
        while (clean.startsWith("/")) {
            clean = clean.substring(1);
        }
        return clean;
    }

    private static String nonBlankOr(String v, String fallback) {
        return v != null && !v.isBlank() ? v.trim() : fallback;
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return null;
        }
        return s.length() <= max ? s : s.substring(0, max);
    }

    private record CandidateEnvelope(
            NormalizedFindingCandidate primary,
            String fingerprint,
            String secondaryScanner
    ) {
        static CandidateEnvelope of(NormalizedFindingCandidate c, String fp) {
            return new CandidateEnvelope(c, fp, null);
        }

        CandidateEnvelope merge(CandidateEnvelope other) {
            // Prefer Trivy metadata if both Trivy and custom rule detect an equivalent configuration condition,
            // while recording both scanners in provenance.
            boolean thisIsTrivy = "trivy".equalsIgnoreCase(this.primary.scannerName());
            boolean otherIsTrivy = "trivy".equalsIgnoreCase(other.primary.scannerName());
            if (!thisIsTrivy && otherIsTrivy) {
                return new CandidateEnvelope(other.primary, fingerprint, this.primary.scannerName());
            }
            String sec = this.secondaryScanner != null
                    ? this.secondaryScanner
                    : (!other.primary.scannerName().equalsIgnoreCase(this.primary.scannerName())
                    ? other.primary.scannerName()
                    : null);
            return new CandidateEnvelope(this.primary, fingerprint, sec);
        }

        String sourceAttribution() {
            if (secondaryScanner == null) {
                return primary.sourceLabel();
            }
            return primary.sourceLabel() + " + " + secondaryScanner;
        }

        String confidenceNote() {
            if (secondaryScanner == null) {
                return primary.confidenceNote();
            }
            String base = primary.confidenceNote() != null ? primary.confidenceNote() + " " : "";
            return base + "Verified by both " + primary.scannerName() + " and " + secondaryScanner + " (deduplicated).";
        }
    }
}

package com.deployshield.scanner;

import com.deployshield.finding.FindingNormalizerAndDeduplicator;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.NormalizedFindingCandidate;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.finding.Severity;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;

@Component
public class TrivyReportParser {

    private final ObjectMapper objectMapper;

    public TrivyReportParser(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public List<NormalizedFindingCandidate> parseReportFile(
            Path reportJsonPath,
            long maxOutputBytes,
            String scannerVersion
    ) throws IOException {
        if (!Files.exists(reportJsonPath)) {
            throw new ScannerExecutionException("SCANNER_MISSING_OUTPUT", "Scanner did not produce an output report.");
        }
        long size = Files.size(reportJsonPath);
        if (size <= 0) {
            throw new ScannerExecutionException("SCANNER_EMPTY_OUTPUT", "Scanner output report was empty.");
        }
        if (size > maxOutputBytes) {
            throw new ScannerExecutionException("SCANNER_OUTPUT_TOO_LARGE", "Scanner JSON output exceeded maximum allowed size.");
        }
        byte[] bytes = Files.readAllBytes(reportJsonPath);
        return parseReportBytes(bytes, scannerVersion);
    }

    public List<NormalizedFindingCandidate> parseReportBytes(byte[] bytes, String scannerVersion) {
        JsonNode root;
        try {
            root = objectMapper.readTree(bytes);
        } catch (IOException ex) {
            throw new ScannerExecutionException("SCANNER_MALFORMED_OUTPUT", "Scanner produced malformed JSON output.");
        }
        if (root == null || !root.isObject() || !root.has("SchemaVersion")) {
            throw new ScannerExecutionException("SCANNER_MALFORMED_OUTPUT", "Scanner JSON missing expected SchemaVersion structure.");
        }

        List<NormalizedFindingCandidate> candidates = new ArrayList<>();
        JsonNode results = root.path("Results");
        if (!results.isArray()) {
            return candidates;
        }

        String label = "Trivy" + (scannerVersion != null && !scannerVersion.isBlank() ? " " + scannerVersion : "");
        for (JsonNode result : results) {
            String target = normalizeTargetPath(result.path("Target").asText(null));
            parseVulnerabilities(result.path("Vulnerabilities"), target, label, scannerVersion, candidates);
            parseMisconfigurations(result.path("Misconfigurations"), target, label, scannerVersion, candidates);
            parseSecrets(result.path("Secrets"), target, label, scannerVersion, candidates);
        }
        return candidates;
    }

    private void parseVulnerabilities(
            JsonNode vulns,
            String target,
            String label,
            String scannerVersion,
            List<NormalizedFindingCandidate> out
    ) {
        if (!vulns.isArray()) {
            return;
        }
        for (JsonNode v : vulns) {
            String vulnId = textOrNull(v, "VulnerabilityID");
            String pkgName = textOrNull(v, "PkgName");
            String installed = textOrNull(v, "InstalledVersion");
            String fixed = textOrNull(v, "FixedVersion");
            String rawSev = textOrNull(v, "Severity");
            Severity normSev = FindingNormalizerAndDeduplicator.normalizeSeverity(rawSev);
            String title = textOrNull(v, "Title");
            if (title == null) {
                title = (vulnId != null ? vulnId : "Vulnerability")
                        + (pkgName != null ? " in " + pkgName : "");
            }
            String desc = textOrNull(v, "Description");
            List<String> refs = collectRefs(v.path("PrimaryURL"), v.path("References"));
            boolean fixAvailable = fixed != null && !fixed.isBlank();
            String evidence = (pkgName != null ? pkgName : "package")
                    + (installed != null ? " " + installed : "")
                    + " declared in " + (target != null ? target : "dependency manifest")
                    + (fixAvailable ? " (fixed in " + fixed + ")" : " (no fixed version reported)");
            String remediation = fixAvailable
                    ? "Upgrade " + (pkgName != null ? pkgName : "affected package") + " to " + fixed + "."
                    : "No upstream fixed version reported yet; review exploitability and compensating controls.";

            NormalizedFindingCandidate.VulnEnrichmentHint hint = extractVulnHint(v);

            out.add(new NormalizedFindingCandidate(
                    title,
                    desc,
                    FindingType.VULNERABILITY,
                    normSev,
                    rawSev != null ? rawSev : "UNKNOWN",
                    label,
                    "trivy",
                    scannerVersion,
                    vulnId,
                    target,
                    target,
                    null,
                    null,
                    vulnId,
                    null,
                    pkgName,
                    installed,
                    fixed,
                    fixAvailable,
                    evidence,
                    remediation,
                    refs,
                    null,
                    hint
            ));
        }
    }

    private static NormalizedFindingCandidate.VulnEnrichmentHint extractVulnHint(JsonNode v) {
        String purl = textOrNull(v.path("PkgIdentifier"), "PURL");
        String cvssVer = null;
        BigDecimal cvssScore = null;
        String cvssVec = null;
        String cvssAuth = null;
        JsonNode cvssNode = v.path("CVSS");
        if (cvssNode.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> fields = cvssNode.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> entry = fields.next();
                JsonNode val = entry.getValue();
                if (!val.isObject()) {
                    continue;
                }
                BigDecimal v3 = val.has("V3Score") && val.get("V3Score").isNumber() ? val.get("V3Score").decimalValue() : null;
                BigDecimal v2 = val.has("V2Score") && val.get("V2Score").isNumber() ? val.get("V2Score").decimalValue() : null;
                String vec3 = textOrNull(val, "V3Vector");
                String vec2 = textOrNull(val, "V2Vector");
                if (v3 != null || vec3 != null) {
                    boolean prefer = cvssScore == null || "nvd".equalsIgnoreCase(entry.getKey());
                    if (prefer) {
                        cvssAuth = entry.getKey();
                        cvssScore = v3;
                        cvssVec = vec3;
                        cvssVer = (vec3 != null && vec3.startsWith("CVSS:3.0")) ? "3.0" : "3.1";
                    }
                } else if (cvssScore == null && (v2 != null || vec2 != null)) {
                    cvssAuth = entry.getKey();
                    cvssScore = v2;
                    cvssVec = vec2;
                    cvssVer = "2.0";
                }
            }
        }
        List<String> cwes = new ArrayList<>();
        if (v.path("CweIDs").isArray()) {
            for (JsonNode cwe : v.path("CweIDs")) {
                String txt = cwe.asText(null);
                if (txt != null && !txt.isBlank()) {
                    cwes.add(txt.trim());
                }
            }
        }
        Instant published = parseInstant(textOrNull(v, "PublishedDate"));
        Instant modified = parseInstant(textOrNull(v, "LastModifiedDate"));
        return new NormalizedFindingCandidate.VulnEnrichmentHint(
                purl, cvssVer, cvssScore, cvssVec, cvssAuth,
                cwes.isEmpty() ? List.of() : List.copyOf(cwes),
                published, modified
        );
    }

    private static Instant parseInstant(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(raw);
        } catch (Exception ex) {
            return null;
        }
    }

    private void parseMisconfigurations(
            JsonNode misconfigs,
            String target,
            String label,
            String scannerVersion,
            List<NormalizedFindingCandidate> out
    ) {
        if (!misconfigs.isArray()) {
            return;
        }
        for (JsonNode m : misconfigs) {
            String status = textOrNull(m, "Status");
            if (status != null && !"FAIL".equalsIgnoreCase(status)) {
                continue;
            }
            String id = textOrNull(m, "AVDID");
            if (id == null) {
                id = textOrNull(m, "ID");
            }
            String rawSev = textOrNull(m, "Severity");
            Severity normSev = FindingNormalizerAndDeduplicator.normalizeSeverity(rawSev);
            String title = textOrNull(m, "Title");
            if (title == null) {
                title = textOrNull(m, "Message");
            }
            if (title == null) {
                title = id != null ? id : "Configuration misconfiguration";
            }
            String desc = textOrNull(m, "Description");
            String msg = textOrNull(m, "Message");
            String resolution = textOrNull(m, "Resolution");
            JsonNode cause = m.path("CauseMetadata");
            Integer startLine = cause.has("StartLine") && cause.path("StartLine").asInt(0) > 0
                    ? Integer.valueOf(cause.path("StartLine").asInt()) : null;
            Integer endLine = cause.has("EndLine") && cause.path("EndLine").asInt(0) > 0
                    ? Integer.valueOf(cause.path("EndLine").asInt()) : startLine;
            String resource = textOrNull(cause, "Resource");
            if (resource == null) {
                resource = target;
            }
            List<String> refs = collectRefs(m.path("PrimaryURL"), m.path("References"));
            String evidence = msg != null ? msg : desc;

            out.add(new NormalizedFindingCandidate(
                    title,
                    desc,
                    FindingType.MISCONFIGURATION,
                    normSev,
                    rawSev != null ? rawSev : "UNKNOWN",
                    label,
                    "trivy",
                    scannerVersion,
                    id,
                    resource,
                    target,
                    startLine,
                    endLine,
                    null,
                    id,
                    null,
                    null,
                    null,
                    resolution != null && !resolution.isBlank(),
                    evidence,
                    resolution,
                    refs,
                    null
            ));
        }
    }

    private void parseSecrets(
            JsonNode secrets,
            String target,
            String label,
            String scannerVersion,
            List<NormalizedFindingCandidate> out
    ) {
        if (!secrets.isArray()) {
            return;
        }
        for (JsonNode s : secrets) {
            String ruleId = textOrNull(s, "RuleID");
            String category = textOrNull(s, "Category");
            String title = textOrNull(s, "Title");
            if (title == null) {
                title = category != null ? "Potential secret (" + category + ")" : "Potential hardcoded secret";
            }
            String rawSev = textOrNull(s, "Severity");
            Severity normSev = FindingNormalizerAndDeduplicator.normalizeSeverity(rawSev);
            Integer startLine = s.has("StartLine") && s.path("StartLine").asInt(0) > 0
                    ? Integer.valueOf(s.path("StartLine").asInt()) : null;
            Integer endLine = s.has("EndLine") && s.path("EndLine").asInt(0) > 0
                    ? Integer.valueOf(s.path("EndLine").asInt()) : startLine;

            // Never copy s.path("Match") or s.path("Code") raw secret values!
            String redactedEvidence = SecretRedactor.formatRedactedSecretEvidence(ruleId, title, target, startLine);

            out.add(new NormalizedFindingCandidate(
                    title,
                    "Trivy detected a credential or key pattern in source files. Raw matched content has been redacted.",
                    FindingType.SECRET,
                    normSev,
                    rawSev != null ? rawSev : "UNKNOWN",
                    label,
                    "trivy",
                    scannerVersion,
                    ruleId,
                    target,
                    target,
                    startLine,
                    endLine,
                    null,
                    ruleId,
                    null,
                    null,
                    null,
                    true,
                    redactedEvidence,
                    "Revoke or rotate the exposed credential immediately and move secret values to environment injection or a secrets manager.",
                    List.of(),
                    "Raw secret material removed prior to normalization and database persistence."
            ));
        }
    }

    private static List<String> collectRefs(JsonNode primaryUrl, JsonNode references) {
        List<String> refs = new ArrayList<>();
        if (primaryUrl != null && primaryUrl.isTextual() && !primaryUrl.asText().isBlank()) {
            refs.add(primaryUrl.asText().trim());
        }
        if (references != null && references.isArray()) {
            for (JsonNode r : references) {
                if (r.isTextual() && !r.asText().isBlank()) {
                    refs.add(r.asText().trim());
                }
            }
        }
        return refs;
    }

    private static String normalizeTargetPath(String target) {
        if (target == null || target.isBlank()) {
            return null;
        }
        String clean = target.replace('\\', '/').trim();
        if (clean.startsWith("/scan/input/")) {
            clean = clean.substring("/scan/input/".length());
        } else if ("/scan/input".equals(clean)) {
            clean = "";
        }
        return clean.isBlank() ? null : clean;
    }

    private static String textOrNull(JsonNode node, String field) {
        if (node == null) {
            return null;
        }
        JsonNode val = node.get(field);
        if (val == null || val.isNull() || !val.isTextual()) {
            return null;
        }
        String text = val.asText().trim();
        return text.isEmpty() ? null : text;
    }
}

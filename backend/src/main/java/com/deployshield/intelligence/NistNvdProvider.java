package com.deployshield.intelligence;

import com.deployshield.config.IntelligenceProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class NistNvdProvider implements IntelligenceProvider {

    public static final String KEY = "NVD";
    private static final int MAX_SYNC_PER_RUN = 12;

    private final IntelligenceProperties props;
    private final IntelligenceHttpClient httpClient;
    private final IntelligenceCacheService cacheService;
    private final VulnerabilityMetadataRepository metaRepository;
    private final ObjectMapper objectMapper;

    public NistNvdProvider(
            IntelligenceProperties props,
            IntelligenceHttpClient httpClient,
            IntelligenceCacheService cacheService,
            VulnerabilityMetadataRepository metaRepository,
            ObjectMapper objectMapper
    ) {
        this.props = props;
        this.httpClient = httpClient;
        this.cacheService = cacheService;
        this.metaRepository = metaRepository;
        this.objectMapper = objectMapper;
    }

    @Override
    public String providerKey() {
        return KEY;
    }

    @Override
    public String displayName() {
        return "NIST NVD 2.0";
    }

    @Override
    public String attributionNotice() {
        return "National Vulnerability Database (NVD) REST API v2.0 provided by NIST.";
    }

    @Override
    @Transactional
    public SyncOutcome syncCatalogOrCves(Collection<String> rawCves) {
        List<String> cves = normalizeCveList(rawCves);
        if (cves.isEmpty()) {
            return new SyncOutcome(true, 0, "2.0", null);
        }

        int updated = 0;
        String firstErr = null;
        int limit = Math.min(cves.size(), MAX_SYNC_PER_RUN);
        for (int i = 0; i < limit; i++) {
            String cve = cves.get(i);
            if (i > 0) {
                sleepRateDelay(props.nvdRateDelayMs());
            }
            try {
                Map<String, String> headers = new LinkedHashMap<>();
                if (props.nvdApiKey() != null && !props.nvdApiKey().isBlank()) {
                    headers.put("apiKey", props.nvdApiKey().trim());
                }
                URI uri = URI.create(props.nvdUrl() + "?cveId=" + cve);
                byte[] raw = httpClient.get(uri, headers);
                cacheService.writeAtomic("nvd-" + cve.toLowerCase(Locale.ROOT) + ".json", raw);
                updated += ingestSingleCveResponse(raw);
            } catch (IntelligenceHttpClient.NotFoundProviderException ex) {
                // Record unavailable/absent cleanly without throwing
            } catch (Exception ex) {
                if (firstErr == null) {
                    firstErr = sanitize(ex.getMessage(), "NIST NVD lookup failed.");
                }
            }
        }
        return new SyncOutcome(firstErr == null || updated > 0, updated, "2.0", firstErr);
    }

    @Transactional
    public int ingestSingleCveResponse(byte[] rawJson) throws IOException {
        JsonNode root = objectMapper.readTree(rawJson);
        if (root == null || !root.isObject() || !root.path("vulnerabilities").isArray()) {
            throw new IOException("Malformed NVD 2.0 response: missing vulnerabilities array.");
        }
        Instant now = Instant.now();
        int count = 0;
        for (JsonNode item : root.path("vulnerabilities")) {
            JsonNode cveNode = item.path("cve");
            String cveId = cveNode.path("id").asText("").trim().toUpperCase(Locale.ROOT);
            if (!cveId.startsWith("CVE-")) {
                continue;
            }
            String vulnStatus = cveNode.path("vulnStatus").asText("UNKNOWN").trim().toUpperCase(Locale.ROOT);
            String desc = extractEnglishDescription(cveNode.path("descriptions"));
            Instant published = parseNvdTimestamp(cveNode.path("published").asText(null));
            Instant lastModified = parseNvdTimestamp(cveNode.path("lastModified").asText(null));
            List<String> cwes = extractCwes(cveNode.path("weaknesses"));
            List<String> refs = extractRefs(cveNode.path("references"));
            CvssExtract cvss = extractHighestCvss(cveNode.path("metrics"));

            VulnerabilityMetadataEntity meta = metaRepository.findByCveIdAndProvider(cveId, KEY)
                    .orElseGet(() -> new VulnerabilityMetadataEntity(cveId, KEY, cveId, now, "FRESH"));
            meta.setTitle(cveId + " (" + vulnStatus + ")");
            meta.setDescription(desc);
            meta.setVulnStatus(truncate(vulnStatus, 40));
            meta.setPublishedAt(published);
            meta.setLastModifiedAt(lastModified);
            if (cvss != null) {
                meta.setCvssVersion(cvss.version());
                meta.setCvssBaseScore(cvss.baseScore());
                meta.setCvssVector(truncate(cvss.vector(), 160));
                meta.setCvssAuthority(truncate(cvss.authority(), 80));
                meta.setExternalSeverity(truncate(cvss.baseSeverity(), 24));
            }
            meta.setCweIdsJson(cwes.isEmpty() ? null : objectMapper.writeValueAsString(cwes));
            meta.setReferenceUrlsJson(refs.isEmpty() ? null : objectMapper.writeValueAsString(refs));
            meta.setRetrievedAt(now);
            meta.setFreshnessStatus("FRESH");
            meta.setProviderVersion("2.0");
            meta.setSourceReference("https://nvd.nist.gov/vuln/detail/" + cveId);
            metaRepository.save(meta);
            count++;
        }
        return count;
    }

    private static CvssExtract extractHighestCvss(JsonNode metrics) {
        if (!metrics.isObject()) return null;
        for (String key : List.of("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")) {
            JsonNode arr = metrics.path(key);
            if (!arr.isArray() || arr.isEmpty()) continue;
            JsonNode chosen = arr.get(0);
            for (JsonNode entry : arr) {
                if ("Primary".equalsIgnoreCase(entry.path("type").asText())) {
                    chosen = entry;
                    break;
                }
            }
            JsonNode data = chosen.path("cvssData");
            BigDecimal score = data.has("baseScore") && data.get("baseScore").isNumber()
                    ? data.get("baseScore").decimalValue() : null;
            if (score != null && (score.compareTo(BigDecimal.ZERO) < 0 || score.compareTo(BigDecimal.TEN) > 0)) {
                score = null;
            }
            String ver = data.path("version").asText(key.replace("cvssMetricV", "").replace("40", "4.0").replace("31", "3.1").replace("30", "3.0"));
            String vec = data.path("vectorString").asText(null);
            String sev = chosen.path("baseSeverity").asText(data.path("baseSeverity").asText(null));
            String authority = chosen.path("source").asText("NVD");
            return new CvssExtract(ver, score, vec, authority, sev != null ? sev.toUpperCase(Locale.ROOT) : null);
        }
        return null;
    }

    private static String extractEnglishDescription(JsonNode descriptions) {
        if (!descriptions.isArray()) return null;
        for (JsonNode d : descriptions) {
            if ("en".equalsIgnoreCase(d.path("lang").asText())) {
                return d.path("value").asText(null);
            }
        }
        return descriptions.isEmpty() ? null : descriptions.get(0).path("value").asText(null);
    }

    private static List<String> extractCwes(JsonNode weaknesses) {
        Set<String> out = new LinkedHashSet<>();
        if (weaknesses.isArray()) {
            for (JsonNode w : weaknesses) {
                for (JsonNode d : w.path("description")) {
                    String val = d.path("value").asText("");
                    if (val.startsWith("CWE-")) out.add(val);
                }
            }
        }
        return new ArrayList<>(out);
    }

    private static List<String> extractRefs(JsonNode references) {
        Set<String> out = new LinkedHashSet<>();
        if (references.isArray()) {
            for (JsonNode r : references) {
                String url = r.path("url").asText("");
                if (url.startsWith("https://") || url.startsWith("http://")) {
                    out.add(url);
                    if (out.size() >= 8) break;
                }
            }
        }
        return new ArrayList<>(out);
    }

    private static List<String> normalizeCveList(Collection<String> raw) {
        if (raw == null) return List.of();
        Set<String> out = new LinkedHashSet<>();
        for (String id : raw) {
            if (id != null && id.trim().toUpperCase(Locale.ROOT).matches("^CVE-\\d{4}-\\d{4,}$")) {
                out.add(id.trim().toUpperCase(Locale.ROOT));
            }
        }
        return new ArrayList<>(out);
    }

    private static Instant parseNvdTimestamp(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String norm = raw.endsWith("Z") || raw.contains("+") ? raw : raw + "Z";
        try { return Instant.parse(norm); } catch (Exception ex) { return null; }
    }

    private static void sleepRateDelay(long ms) {
        if (ms <= 0) return;
        try { Thread.sleep(ms); } catch (InterruptedException ex) { Thread.currentThread().interrupt(); }
    }

    private static String truncate(String val, int max) {
        if (val == null) return null;
        return val.length() <= max ? val : val.substring(0, max);
    }

    private static String sanitize(String msg, String fallback) {
        if (msg == null || msg.isBlank()) return fallback;
        String clean = msg.replaceAll("[\\r\\n]+", " ").trim();
        return clean.length() <= 280 ? clean : clean.substring(0, 277) + "...";
    }

    private record CvssExtract(String version, BigDecimal baseScore, String vector, String authority, String baseSeverity) {}
}

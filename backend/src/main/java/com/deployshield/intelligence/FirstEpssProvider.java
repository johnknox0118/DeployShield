package com.deployshield.intelligence;

import com.deployshield.config.IntelligenceProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.URI;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class FirstEpssProvider implements IntelligenceProvider {

    public static final String KEY = "FIRST_EPSS";
    private static final int BATCH_SIZE = 40;

    private final IntelligenceProperties props;
    private final IntelligenceHttpClient httpClient;
    private final IntelligenceCacheService cacheService;
    private final VulnerabilityMetadataRepository metaRepository;
    private final ObjectMapper objectMapper;

    public FirstEpssProvider(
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
        return "FIRST EPSS";
    }

    @Override
    public String attributionNotice() {
        return "Exploit Prediction Scoring System (EPSS) v1 public API provided by FIRST.org.";
    }

    @Override
    @Transactional
    public SyncOutcome syncCatalogOrCves(Collection<String> rawCves) {
        List<String> cves = normalizeCveList(rawCves);
        if (cves.isEmpty()) {
            // Ping EPSS API with baseline probe if no CVE findings exist yet, or skip cleanly
            return new SyncOutcome(true, 0, "1.0", null);
        }

        int totalUpdated = 0;
        String version = "1.0";
        String firstErr = null;
        for (int i = 0; i < cves.size(); i += BATCH_SIZE) {
            List<String> slice = cves.subList(i, Math.min(i + BATCH_SIZE, cves.size()));
            String query = String.join(",", slice);
            try {
                URI uri = URI.create(props.epssUrl() + "?cve=" + query + "&envelope=true");
                byte[] raw = httpClient.get(uri, Map.of());
                if (i == 0) {
                    cacheService.writeAtomic("first-epss-latest.json", raw);
                }
                EpssIngestResult res = ingestRawResponse(raw);
                totalUpdated += res.updated();
                if (res.version() != null) {
                    version = res.version();
                }
            } catch (Exception ex) {
                if (firstErr == null) {
                    firstErr = sanitize(ex.getMessage(), "FIRST EPSS query failed.");
                }
            }
        }
        return new SyncOutcome(firstErr == null || totalUpdated > 0, totalUpdated, version, firstErr);
    }

    @Transactional
    public EpssIngestResult ingestRawResponse(byte[] rawJson) throws IOException {
        JsonNode root = objectMapper.readTree(rawJson);
        if (root == null || !root.isObject() || !root.path("data").isArray()) {
            throw new IOException("Malformed FIRST EPSS JSON response: missing data array.");
        }
        String version = root.path("version").asText("1.0");
        Instant now = Instant.now();
        int updated = 0;

        for (JsonNode item : root.path("data")) {
            String cve = item.path("cve").asText("").trim().toUpperCase(Locale.ROOT);
            if (!cve.startsWith("CVE-")) {
                continue;
            }
            BigDecimal prob = parseBoundedUnitDecimal(item.path("epss").asText(null));
            BigDecimal pct = parseBoundedUnitDecimal(item.path("percentile").asText(null));
            LocalDate scoreDate = parseDateOrNull(item.path("date").asText(null));
            if (prob == null || pct == null) {
                continue;
            }
            VulnerabilityMetadataEntity meta = metaRepository.findByCveIdAndProvider(cve, KEY)
                    .orElseGet(() -> new VulnerabilityMetadataEntity(cve, KEY, cve, now, "FRESH"));
            meta.setEpssScore(prob);
            meta.setEpssPercentile(pct);
            meta.setEpssDate(scoreDate);
            meta.setRetrievedAt(now);
            meta.setFreshnessStatus("FRESH");
            meta.setProviderVersion(version);
            meta.setSourceReference(props.epssUrl() + "?cve=" + cve);
            metaRepository.save(meta);
            updated++;
        }
        return new EpssIngestResult(updated, version);
    }

    static BigDecimal parseBoundedUnitDecimal(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try {
            BigDecimal val = new BigDecimal(raw.trim());
            if (val.compareTo(BigDecimal.ZERO) < 0 || val.compareTo(BigDecimal.ONE) > 0) {
                return null;
            }
            return val;
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static List<String> normalizeCveList(Collection<String> raw) {
        if (raw == null) return List.of();
        Set<String> out = new LinkedHashSet<>();
        for (String id : raw) {
            if (id == null) continue;
            String upper = id.trim().toUpperCase(Locale.ROOT);
            if (upper.matches("^CVE-\\d{4}-\\d{4,}$")) {
                out.add(upper);
            }
        }
        return new ArrayList<>(out);
    }

    private static LocalDate parseDateOrNull(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try { return LocalDate.parse(raw.trim()); } catch (Exception ex) { return null; }
    }

    private static String sanitize(String msg, String fallback) {
        if (msg == null || msg.isBlank()) return fallback;
        String clean = msg.replaceAll("[\\r\\n]+", " ").trim();
        return clean.length() <= 280 ? clean : clean.substring(0, 277) + "...";
    }

    public record EpssIngestResult(int updated, String version) {}
}

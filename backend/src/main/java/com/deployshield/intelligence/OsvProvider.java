package com.deployshield.intelligence;

import com.deployshield.config.IntelligenceProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.time.Instant;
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
public class OsvProvider implements IntelligenceProvider {

    public static final String KEY = "OSV";
    private static final int MAX_SYNC_PER_RUN = 20;

    private final IntelligenceProperties props;
    private final IntelligenceHttpClient httpClient;
    private final IntelligenceCacheService cacheService;
    private final VulnerabilityMetadataRepository metaRepository;
    private final VulnerabilityAliasRepository aliasRepository;
    private final ObjectMapper objectMapper;

    public OsvProvider(
            IntelligenceProperties props,
            IntelligenceHttpClient httpClient,
            IntelligenceCacheService cacheService,
            VulnerabilityMetadataRepository metaRepository,
            VulnerabilityAliasRepository aliasRepository,
            ObjectMapper objectMapper
    ) {
        this.props = props;
        this.httpClient = httpClient;
        this.cacheService = cacheService;
        this.metaRepository = metaRepository;
        this.aliasRepository = aliasRepository;
        this.objectMapper = objectMapper;
    }

    @Override
    public String providerKey() {
        return KEY;
    }

    @Override
    public String displayName() {
        return "OSV.dev";
    }

    @Override
    public String attributionNotice() {
        return "Open Source Vulnerabilities (OSV.dev) public database (CC-BY 4.0).";
    }

    @Override
    @Transactional
    public SyncOutcome syncCatalogOrCves(Collection<String> rawIds) {
        List<String> ids = normalizeIds(rawIds);
        if (ids.isEmpty()) {
            return new SyncOutcome(true, 0, "1.0", null);
        }
        int updated = 0;
        String firstErr = null;
        int limit = Math.min(ids.size(), MAX_SYNC_PER_RUN);
        for (int i = 0; i < limit; i++) {
            String id = ids.get(i);
            try {
                URI uri = URI.create(props.osvUrl().replaceAll("/+$", "") + "/" + id);
                byte[] raw = httpClient.get(uri, Map.of());
                cacheService.writeAtomic("osv-" + id.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._-]", "_") + ".json", raw);
                updated += ingestRawOsvVuln(id, raw);
            } catch (IntelligenceHttpClient.NotFoundProviderException ex) {
                // Not in OSV cleanly ignored
            } catch (Exception ex) {
                if (firstErr == null) {
                    firstErr = sanitize(ex.getMessage(), "OSV lookup failed.");
                }
            }
        }
        return new SyncOutcome(firstErr == null || updated > 0, updated, "1.0", firstErr);
    }

    @Transactional
    public int ingestRawOsvVuln(String requestedId, byte[] rawJson) throws IOException {
        JsonNode root = objectMapper.readTree(rawJson);
        if (root == null || !root.isObject() || !root.has("id")) {
            throw new IOException("Malformed OSV JSON response: missing id.");
        }
        String externalId = root.path("id").asText("").trim();
        if (externalId.isBlank()) {
            return 0;
        }
        Instant now = Instant.now();
        String canonicalCve = requestedId.toUpperCase(Locale.ROOT);
        Set<String> aliases = new LinkedHashSet<>();
        aliases.add(externalId);
        if (root.path("aliases").isArray()) {
            for (JsonNode a : root.path("aliases")) {
                String alias = a.asText("").trim();
                if (!alias.isBlank()) {
                    aliases.add(alias);
                    if (canonicalCve.startsWith("GHSA-") && alias.startsWith("CVE-")) {
                        canonicalCve = alias;
                    }
                }
            }
        }

        for (String alias : aliases) {
            if (!alias.equalsIgnoreCase(canonicalCve)
                    && aliasRepository.findByCanonicalIdAndAliasIdAndProvider(canonicalCve, alias, KEY).isEmpty()) {
                aliasRepository.save(new VulnerabilityAliasEntity(canonicalCve, truncate(alias, 64), KEY, now));
            }
        }

        boolean withdrawn = root.has("withdrawn") && !root.path("withdrawn").isNull()
                && !root.path("withdrawn").asText("").isBlank();
        String status = withdrawn ? "WITHDRAWN" : "PUBLISHED";

        Set<String> fixedVersions = new LinkedHashSet<>();
        if (root.path("affected").isArray()) {
            for (JsonNode aff : root.path("affected")) {
                for (JsonNode range : aff.path("ranges")) {
                    for (JsonNode ev : range.path("events")) {
                        String fixed = ev.path("fixed").asText("");
                        if (!fixed.isBlank()) {
                            fixedVersions.add(fixed.trim());
                        }
                    }
                }
            }
        }

        List<String> refs = new ArrayList<>();
        if (root.path("references").isArray()) {
            for (JsonNode r : root.path("references")) {
                String url = r.path("url").asText("");
                if (url.startsWith("https://") || url.startsWith("http://")) {
                    refs.add(url);
                    if (refs.size() >= 8) break;
                }
            }
        }

        String cvssVector = null;
        String cvssVersion = null;
        if (root.path("severity").isArray()) {
            for (JsonNode sev : root.path("severity")) {
                String type = sev.path("type").asText("");
                String score = sev.path("score").asText("");
                if (!score.isBlank()) {
                    cvssVector = score;
                    cvssVersion = type.contains("V4") ? "4.0" : (type.contains("V3") ? "3.1" : type);
                    break;
                }
            }
        }

        final String resolvedCve = canonicalCve;
        VulnerabilityMetadataEntity meta = metaRepository.findByCveIdAndProvider(resolvedCve, KEY)
                .orElseGet(() -> new VulnerabilityMetadataEntity(resolvedCve, KEY, externalId, now, "FRESH"));
        meta.setExternalId(truncate(externalId, 120));
        meta.setTitle(truncate(root.path("summary").asText(externalId), 300));
        meta.setDescription(root.path("details").asText(null));
        meta.setVulnStatus(status);
        meta.setCvssVersion(truncate(cvssVersion, 16));
        meta.setCvssVector(truncate(cvssVector, 160));
        meta.setCvssAuthority("OSV");
        meta.setFixedVersionsJson(fixedVersions.isEmpty() ? null : objectMapper.writeValueAsString(fixedVersions));
        meta.setReferenceUrlsJson(refs.isEmpty() ? null : objectMapper.writeValueAsString(refs));
        meta.setPublishedAt(parseInstantOrNull(root.path("published").asText(null)));
        meta.setLastModifiedAt(parseInstantOrNull(root.path("modified").asText(null)));
        meta.setRetrievedAt(now);
        meta.setFreshnessStatus("FRESH");
        meta.setProviderVersion("1.0");
        meta.setSourceReference("https://osv.dev/vulnerability/" + externalId);
        metaRepository.save(meta);
        return 1;
    }

    private static List<String> normalizeIds(Collection<String> raw) {
        if (raw == null) return List.of();
        Set<String> out = new LinkedHashSet<>();
        for (String id : raw) {
            if (id != null && id.trim().matches("^(CVE|GHSA|PYSEC|GO|RUSTSEC)-[A-Za-z0-9-]+$")) {
                out.add(id.trim());
            }
        }
        return new ArrayList<>(out);
    }

    private static Instant parseInstantOrNull(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try { return Instant.parse(raw.trim()); } catch (Exception ex) { return null; }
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
}

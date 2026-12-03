package com.deployshield.intelligence;

import com.deployshield.config.IntelligenceProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CisaKevProvider implements IntelligenceProvider {

    public static final String KEY = "CISA_KEV";
    private static final String CACHE_FILE = "cisa-kev.json";

    private final IntelligenceProperties props;
    private final IntelligenceHttpClient httpClient;
    private final IntelligenceCacheService cacheService;
    private final KevCatalogEntryRepository kevRepository;
    private final VulnerabilityMetadataRepository metaRepository;
    private final ObjectMapper objectMapper;

    public CisaKevProvider(
            IntelligenceProperties props,
            IntelligenceHttpClient httpClient,
            IntelligenceCacheService cacheService,
            KevCatalogEntryRepository kevRepository,
            VulnerabilityMetadataRepository metaRepository,
            ObjectMapper objectMapper
    ) {
        this.props = props;
        this.httpClient = httpClient;
        this.cacheService = cacheService;
        this.kevRepository = kevRepository;
        this.metaRepository = metaRepository;
        this.objectMapper = objectMapper;
    }

    @Override
    public String providerKey() {
        return KEY;
    }

    @Override
    public String displayName() {
        return "CISA Known Exploited Vulnerabilities";
    }

    @Override
    public String attributionNotice() {
        return "Public catalog maintained by Cybersecurity and Infrastructure Security Agency (CISA KEV).";
    }

    @Override
    @Transactional
    public SyncOutcome syncCatalogOrCves(Collection<String> cveIds) {
        try {
            byte[] raw = httpClient.get(URI.create(props.kevUrl()), Map.of());
            SyncOutcome parsed = ingestRawCatalog(raw, true);
            return parsed;
        } catch (Exception ex) {
            Optional<byte[]> cached = cacheService.readIfPresent(CACHE_FILE);
            if (cached.isPresent() && kevRepository.count() == 0) {
                try {
                    ingestRawCatalog(cached.get(), false);
                } catch (Exception ignored) {
                }
            }
            return new SyncOutcome(false, 0, null, sanitize(ex.getMessage(), "Failed to synchronize CISA KEV catalog."));
        }
    }

    @Transactional
    public SyncOutcome ingestRawCatalog(byte[] rawJson, boolean persistCache) throws IOException {
        JsonNode root = objectMapper.readTree(rawJson);
        if (root == null || !root.isObject() || !root.path("vulnerabilities").isArray()) {
            throw new IOException("Malformed CISA KEV catalog payload: missing vulnerabilities array.");
        }
        if (persistCache) {
            cacheService.writeAtomic(CACHE_FILE, rawJson);
        }

        String catalogVersion = textOrNull(root, "catalogVersion");
        Instant dateReleased = parseInstantOrNull(textOrNull(root, "dateReleased"));
        Instant now = Instant.now();

        List<KevCatalogEntryEntity> batch = new ArrayList<>();
        for (JsonNode v : root.path("vulnerabilities")) {
            String cveId = textOrNull(v, "cveID");
            if (cveId == null || !cveId.startsWith("CVE-")) {
                continue;
            }
            LocalDate dateAdded = parseDateOrNull(textOrNull(v, "dateAdded"));
            if (dateAdded == null) {
                continue;
            }
            batch.add(new KevCatalogEntryEntity(
                    cveId.trim().toUpperCase(),
                    nonBlank(textOrNull(v, "vendorProject"), "Unknown", 160),
                    nonBlank(textOrNull(v, "product"), "Unknown", 160),
                    nonBlank(textOrNull(v, "vulnerabilityName"), cveId, 255),
                    dateAdded,
                    textOrNull(v, "shortDescription"),
                    textOrNull(v, "requiredAction"),
                    parseDateOrNull(textOrNull(v, "dueDate")),
                    truncate(textOrNull(v, "knownRansomwareCampaignUse"), 40),
                    textOrNull(v, "notes"),
                    truncate(catalogVersion, 64),
                    dateReleased,
                    now
            ));
        }

        kevRepository.saveAll(batch);
        kevRepository.flush();

        for (KevCatalogEntryEntity kev : batch) {
            VulnerabilityMetadataEntity meta = metaRepository.findByCveIdAndProvider(kev.getCveId(), KEY)
                    .orElseGet(() -> new VulnerabilityMetadataEntity(kev.getCveId(), KEY, kev.getCveId(), now, "FRESH"));
            meta.setTitle(truncate(kev.getVulnerabilityName(), 300));
            meta.setDescription(kev.getShortDescription());
            meta.setKevListed(true);
            meta.setKevVendor(kev.getVendorProject());
            meta.setKevProduct(kev.getProduct());
            meta.setKevVulnerabilityName(kev.getVulnerabilityName());
            meta.setKevDateAdded(kev.getDateAdded());
            meta.setKevRequiredAction(kev.getRequiredAction());
            meta.setKevDueDate(kev.getDueDate());
            meta.setKevRansomwareUse(kev.getKnownRansomwareCampaignUse());
            meta.setKevNotes(kev.getNotes());
            meta.setRetrievedAt(now);
            meta.setFreshnessStatus("FRESH");
            meta.setProviderVersion(truncate(catalogVersion, 64));
            meta.setSourceReference(props.kevUrl());
            metaRepository.save(meta);
        }

        return new SyncOutcome(true, batch.size(), catalogVersion, null);
    }

    public boolean loadOfflineCacheIfDatabaseEmpty() {
        if (kevRepository.count() > 0) {
            return true;
        }
        Optional<byte[]> cached = cacheService.readIfPresent(CACHE_FILE);
        if (cached.isEmpty()) {
            return false;
        }
        try {
            ingestRawCatalog(cached.get(), false);
            return true;
        } catch (Exception ex) {
            return false;
        }
    }

    private static String textOrNull(JsonNode node, String field) {
        String s = node.path(field).asText(null);
        return (s != null && !s.isBlank()) ? s.trim() : null;
    }

    private static String nonBlank(String val, String fallback, int max) {
        String s = (val == null || val.isBlank()) ? fallback : val;
        return truncate(s, max);
    }

    private static String truncate(String val, int max) {
        if (val == null) return null;
        return val.length() <= max ? val : val.substring(0, max);
    }

    private static LocalDate parseDateOrNull(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try { return LocalDate.parse(raw); } catch (Exception ex) { return null; }
    }

    private static Instant parseInstantOrNull(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try { return Instant.parse(raw); } catch (Exception ex) { return null; }
    }

    private static String sanitize(String msg, String fallback) {
        if (msg == null || msg.isBlank()) return fallback;
        String clean = msg.replaceAll("[\\r\\n]+", " ").trim();
        return clean.length() <= 280 ? clean : clean.substring(0, 277) + "...";
    }
}

package com.deployshield.scanner;

import com.deployshield.config.ScannerProperties;
import com.deployshield.project.SourceStorageService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Inspects local Trivy cache metadata and triggers explicit DB updates strictly through {@link ScannerRunnerClient}.
 */
@Service
public class ScannerDbUpdateService {

    private static final Logger log = LoggerFactory.getLogger(ScannerDbUpdateService.class);

    public record DbMetadata(
            boolean dbPresent,
            boolean checksPresent,
            String dbVersion,
            Instant updatedAt,
            Instant nextUpdate,
            Instant downloadedAt
    ) {
    }

    private final ScannerProperties scannerProperties;
    private final SourceStorageService storageService;
    private final ObjectMapper objectMapper;
    private final ScannerRunnerClient runnerClient;

    public ScannerDbUpdateService(
            ScannerProperties scannerProperties,
            SourceStorageService storageService,
            ObjectMapper objectMapper,
            ScannerRunnerClient runnerClient
    ) {
        this.scannerProperties = scannerProperties;
        this.storageService = storageService;
        this.objectMapper = objectMapper;
        this.runnerClient = runnerClient;
    }

    public Path resolveCacheDir() {
        String configured = scannerProperties.trivy().cacheDir();
        Path dir = (configured != null && !configured.isBlank())
                ? Path.of(configured).toAbsolutePath().normalize()
                : storageService.resolveDefaultTrivyCacheDir();
        try {
            Files.createDirectories(dir);
        } catch (IOException ex) {
            log.warn("Unable to initialize Trivy cache directory: {}", ex.getMessage());
        }
        return dir;
    }

    public DbMetadata inspectCacheMetadata() {
        Path cacheDir = resolveCacheDir();
        Path dbFile = cacheDir.resolve("db").resolve("trivy.db");
        Path metaFile = cacheDir.resolve("db").resolve("metadata.json");
        Path policyDir = cacheDir.resolve("policy").resolve("content");

        boolean dbPresent = Files.isRegularFile(dbFile) && Files.isRegularFile(metaFile);
        boolean checksPresent = Files.isDirectory(policyDir);
        if (!dbPresent) {
            return new DbMetadata(false, checksPresent, null, null, null, null);
        }

        try {
            JsonNode meta = objectMapper.readTree(metaFile.toFile());
            String version = meta.has("Version") ? "schema-v" + meta.path("Version").asInt() : null;
            Instant updatedAt = parseInstant(meta.path("UpdatedAt").asText(null));
            Instant nextUpdate = parseInstant(meta.path("NextUpdate").asText(null));
            Instant downloadedAt = parseInstant(meta.path("DownloadedAt").asText(null));
            String fullVersion = updatedAt != null
                    ? (version != null ? version + "@" + updatedAt : updatedAt.toString())
                    : version;
            return new DbMetadata(true, checksPresent, fullVersion, updatedAt, nextUpdate, downloadedAt);
        } catch (IOException ex) {
            return new DbMetadata(false, checksPresent, null, null, null, null);
        }
    }

    public DbMetadata updateDatabaseCache() {
        if (!scannerProperties.trivy().enabled()) {
            throw new ScannerExecutionException("SCANNER_DISABLED", "Trivy scanner is disabled in configuration.");
        }
        return runnerClient.updateDbCache();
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
}

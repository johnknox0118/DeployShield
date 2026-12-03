package com.deployshield.project;

import com.deployshield.common.BadRequestException;
import com.deployshield.common.ServiceBusyException;
import com.deployshield.config.StorageProperties;
import jakarta.annotation.PostConstruct;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/**
 * Manages isolated source storage outside web-accessible directories:
 * <pre>
 * {root}/
 *   temporary/{sourceId}/
 *   sources/{organizationId}/{projectId}/{sourceId}/
 * </pre>
 * Internal paths are never exposed in API responses.
 */
@Service
public class SourceStorageService {

    private static final Logger log = LoggerFactory.getLogger(SourceStorageService.class);

    private final StorageProperties storageProperties;
    private final Path rootDir;
    private final Path temporaryDir;
    private final Path sourcesDir;
    private final Path scanWorkDir;
    private final Path sbomsDir;
    private final Path defaultTrivyCacheDir;
    private final Semaphore importSemaphore;

    public SourceStorageService(StorageProperties storageProperties) {
        this.storageProperties = storageProperties;
        this.rootDir = Path.of(storageProperties.root()).toAbsolutePath().normalize();
        this.temporaryDir = this.rootDir.resolve("temporary").normalize();
        this.sourcesDir = this.rootDir.resolve("sources").normalize();
        this.scanWorkDir = this.rootDir.resolve("scan-work").normalize();
        this.sbomsDir = this.rootDir.resolve("sboms").normalize();
        this.defaultTrivyCacheDir = this.rootDir.resolve("scanner-cache").resolve("trivy").normalize();
        this.importSemaphore = new Semaphore(storageProperties.maxConcurrentImports(), true);
    }

    @PostConstruct
    void initDirectories() throws IOException {
        Files.createDirectories(temporaryDir);
        Files.createDirectories(sourcesDir);
        Files.createDirectories(scanWorkDir);
        Files.createDirectories(sbomsDir);
        Files.createDirectories(defaultTrivyCacheDir);
    }

    public void acquireImportSlot() {
        if (!importSemaphore.tryAcquire()) {
            throw new ServiceBusyException(
                    "TOO_MANY_CONCURRENT_IMPORTS",
                    "Too many concurrent source imports are in progress. Please retry shortly."
            );
        }
    }

    public void releaseImportSlot() {
        importSemaphore.release();
    }

    public Path allocateTempDir(UUID sourceId) throws IOException {
        Path dir = temporaryDir.resolve(sourceId.toString()).normalize();
        if (!dir.startsWith(temporaryDir) || dir.equals(temporaryDir)) {
            throw new BadRequestException("INVALID_STORAGE_PATH", "Invalid temporary storage identifier.");
        }
        Files.createDirectories(dir);
        return dir;
    }

    public Path allocateScanWorkDir(UUID scanId) throws IOException {
        Path dir = scanWorkDir.resolve(scanId.toString()).normalize();
        if (!dir.startsWith(scanWorkDir) || dir.equals(scanWorkDir)) {
            throw new BadRequestException("INVALID_STORAGE_PATH", "Invalid scan workspace identifier.");
        }
        Files.createDirectories(dir);
        return dir;
    }

    public Path resolveDefaultTrivyCacheDir() {
        return defaultTrivyCacheDir;
    }

    public String toRunnerRelativeSourcePath(Path sourceDir) {
        Path norm = sourceDir.toAbsolutePath().normalize();
        if (!norm.startsWith(sourcesDir)) {
            throw new BadRequestException("INVALID_STORAGE_PATH", "Source directory must reside within managed sources root.");
        }
        return rootDir.relativize(norm).toString().replace('\\', '/');
    }

    public String toRunnerRelativeWorkPath(Path workDir) {
        Path norm = workDir.toAbsolutePath().normalize();
        if (!norm.startsWith(scanWorkDir)) {
            throw new BadRequestException("INVALID_STORAGE_PATH", "Work directory must reside within managed scan-work root.");
        }
        return rootDir.relativize(norm).toString().replace('\\', '/');
    }

    public Path resolveSbomFile(UUID organizationId, UUID projectId, UUID scanId) {
        Path dir = sbomsDir
                .resolve(organizationId.toString())
                .resolve(projectId.toString())
                .resolve(scanId.toString())
                .normalize();
        if (!dir.startsWith(sbomsDir)) {
            throw new BadRequestException("INVALID_STORAGE_PATH", "Invalid SBOM storage identifier.");
        }
        return dir.resolve("sbom.cdx.json").normalize();
    }

    public String buildSbomStorageKey(UUID organizationId, UUID projectId, UUID scanId) {
        return organizationId + "/" + projectId + "/" + scanId + "/sbom.cdx.json";
    }

    public Path allocateSourceDir(UUID organizationId, UUID projectId, UUID sourceId) throws IOException {
        Path dir = resolveSourceDir(organizationId, projectId, sourceId);
        Files.createDirectories(dir);
        return dir;
    }

    public Path resolveSourceDir(UUID organizationId, UUID projectId, UUID sourceId) {
        Path dir = sourcesDir
                .resolve(organizationId.toString())
                .resolve(projectId.toString())
                .resolve(sourceId.toString())
                .normalize();
        if (!dir.startsWith(sourcesDir)) {
            throw new BadRequestException("INVALID_STORAGE_PATH", "Invalid source storage identifier.");
        }
        return dir;
    }

    public String buildStorageKey(UUID organizationId, UUID projectId, UUID sourceId) {
        return organizationId + "/" + projectId + "/" + sourceId;
    }

    public Path resolveSafeTarget(Path baseDir, String normalizedRelativePath) {
        Path normalizedBase = baseDir.toAbsolutePath().normalize();
        Path resolved = normalizedBase.resolve(normalizedRelativePath).normalize();
        if (!resolved.startsWith(normalizedBase) || resolved.equals(normalizedBase)) {
            throw new BadRequestException("INVALID_ARCHIVE_PATH", "Path traversal attempt rejected.");
        }
        return resolved;
    }

    public void ensureStorageQuotaAvailable(long additionalBytes) {
        long used = calculateDirectorySize(sourcesDir);
        if (used + additionalBytes > storageProperties.maxTotalBytes()) {
            throw new BadRequestException(
                    "STORAGE_QUOTA_EXCEEDED",
                    "Configured workspace source storage limit would be exceeded."
            );
        }
    }

    public void deleteSourceStorage(UUID organizationId, UUID projectId, UUID sourceId) {
        deleteDirectoryQuietly(resolveSourceDir(organizationId, projectId, sourceId));
    }

    public void deleteProjectStorage(UUID organizationId, UUID projectId) {
        Path projectDir = sourcesDir
                .resolve(organizationId.toString())
                .resolve(projectId.toString())
                .normalize();
        if (projectDir.startsWith(sourcesDir)) {
            deleteDirectoryQuietly(projectDir);
        }
        Path sbomProjectDir = sbomsDir
                .resolve(organizationId.toString())
                .resolve(projectId.toString())
                .normalize();
        if (sbomProjectDir.startsWith(sbomsDir)) {
            deleteDirectoryQuietly(sbomProjectDir);
        }
    }

    public void deleteDirectoryQuietly(Path dir) {
        if (dir == null || !Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ex) {
                    log.warn("Failed to remove temporary/source path {}: {}", path.getFileName(), ex.getMessage());
                }
            });
        } catch (IOException ex) {
            log.warn("Failed to traverse directory for cleanup: {}", ex.getMessage());
        }
    }

    @Scheduled(fixedDelay = 600_000)
    public void cleanupExpiredTemporaryDirectories() {
        if (!Files.exists(temporaryDir)) {
            return;
        }
        Instant cutoff = Instant.now().minus(storageProperties.tempRetentionMinutes(), ChronoUnit.MINUTES);
        try (Stream<Path> children = Files.list(temporaryDir)) {
            children.forEach(child -> {
                try {
                    Instant modified = Files.getLastModifiedTime(child, LinkOption.NOFOLLOW_LINKS).toInstant();
                    if (modified.isBefore(cutoff)) {
                        deleteDirectoryQuietly(child);
                    }
                } catch (IOException ex) {
                    log.warn("Unable to inspect temp directory age: {}", ex.getMessage());
                }
            });
        } catch (IOException ex) {
            log.warn("Unable to scan temporary directory: {}", ex.getMessage());
        }
    }

    public static String sha256Hex(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            return sha256Hex(in);
        }
    }

    public static String sha256Hex(InputStream in) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            int read;
            while ((read = in.read(buf)) != -1) {
                digest.update(buf, 0, read);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public static String sha256Hex(byte[] bytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(bytes));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private long calculateDirectorySize(Path dir) {
        if (!Files.exists(dir)) {
            return 0L;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            return walk.filter(p -> Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS))
                    .mapToLong(p -> {
                        try {
                            return Files.size(p);
                        } catch (IOException e) {
                            return 0L;
                        }
                    })
                    .sum();
        } catch (IOException ex) {
            return 0L;
        }
    }
}

package com.deployshield.intelligence;

import com.deployshield.config.StorageProperties;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Optional;
import org.springframework.stereotype.Service;

/**
 * Atomic file-based offline fallback cache under {@code {storageRoot}/intel-cache/}.
 */
@Service
public class IntelligenceCacheService {

    private final Path cacheRoot;

    public IntelligenceCacheService(StorageProperties storageProperties) {
        this.cacheRoot = Path.of(storageProperties.root()).toAbsolutePath().normalize().resolve("intel-cache");
    }

    public void writeAtomic(String cacheKey, byte[] content) throws IOException {
        Path target = resolveSafeCachePath(cacheKey);
        Files.createDirectories(target.getParent());
        Path tmp = target.getParent().resolve(target.getFileName() + ".tmp." + Thread.currentThread().threadId());
        try {
            Files.write(tmp, content);
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    public Optional<byte[]> readIfPresent(String cacheKey) {
        Path target = resolveSafeCachePath(cacheKey);
        if (!Files.isRegularFile(target)) {
            return Optional.empty();
        }
        try {
            return Optional.of(Files.readAllBytes(target));
        } catch (IOException ex) {
            return Optional.empty();
        }
    }

    public Path resolveSafeCachePath(String cacheKey) {
        if (cacheKey == null || !cacheKey.matches("^[a-z0-9][a-z0-9._-]{1,80}\\.json$")) {
            throw new IllegalArgumentException("Invalid intelligence cache key: " + cacheKey);
        }
        Path resolved = cacheRoot.resolve(cacheKey).normalize();
        if (!resolved.startsWith(cacheRoot)) {
            throw new IllegalArgumentException("Cache path traversal rejected.");
        }
        return resolved;
    }
}

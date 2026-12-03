package com.deployshield.project;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.deployshield.common.BadRequestException;
import com.deployshield.common.ServiceBusyException;
import com.deployshield.config.StorageProperties;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SourceStorageServiceTest {

    @TempDir
    Path tempRoot;

    @Test
    void allocatesIsolatedPathsChecksTraversalAndCleansUp() throws Exception {
        SourceStorageService storage = new SourceStorageService(
                new StorageProperties(tempRoot.toString(), 10_485_760L, 1, 10)
        );
        storage.initDirectories();

        UUID orgId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();
        UUID srcId = UUID.randomUUID();

        Path sourceDir = storage.allocateSourceDir(orgId, projId, srcId);
        assertThat(sourceDir).exists();
        assertThat(storage.buildStorageKey(orgId, projId, srcId))
                .isEqualTo(orgId + "/" + projId + "/" + srcId);

        Path okFile = storage.resolveSafeTarget(sourceDir, "src/App.java");
        Files.createDirectories(okFile.getParent());
        Files.writeString(okFile, "class App {}", StandardCharsets.UTF_8);

        assertThat(SourceStorageService.sha256Hex(okFile))
                .isEqualTo(SourceStorageService.sha256Hex("class App {}".getBytes(StandardCharsets.UTF_8)));

        assertThatThrownBy(() -> storage.resolveSafeTarget(sourceDir, "../../etc/passwd"))
                .isInstanceOf(BadRequestException.class);

        // Concurrency slot enforcement
        storage.acquireImportSlot();
        try {
            assertThatThrownBy(storage::acquireImportSlot).isInstanceOf(ServiceBusyException.class);
        } finally {
            storage.releaseImportSlot();
        }

        storage.deleteSourceStorage(orgId, projId, srcId);
        assertThat(sourceDir).doesNotExist();

        // Expired temp cleanup
        Path staleTemp = storage.allocateTempDir(UUID.randomUUID());
        Files.setLastModifiedTime(staleTemp, FileTime.from(Instant.now().minus(30, ChronoUnit.MINUTES)));
        storage.cleanupExpiredTemporaryDirectories();
        assertThat(staleTemp).doesNotExist();
    }
}

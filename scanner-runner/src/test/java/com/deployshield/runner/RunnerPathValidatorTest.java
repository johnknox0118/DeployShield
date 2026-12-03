package com.deployshield.runner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RunnerPathValidatorTest {

    @TempDir
    Path tempDir;

    @Test
    void acceptsValidSourceAndWorkPathsAndAllowlistedScanners() throws Exception {
        String orgId = UUID.randomUUID().toString();
        String projId = UUID.randomUUID().toString();
        String srcId = UUID.randomUUID().toString();
        String scanId = UUID.randomUUID().toString();

        Path sourceDir = tempDir.resolve("sources").resolve(orgId).resolve(projId).resolve(srcId);
        Files.createDirectories(sourceDir);

        Path resolvedSrc = RunnerPathValidator.resolveValidatedSourceDir(
                tempDir, "sources/" + orgId + "/" + projId + "/" + srcId);
        assertEquals(sourceDir.toRealPath(), resolvedSrc);

        Path resolvedWork = RunnerPathValidator.resolveValidatedWorkDir(tempDir, "scan-work/" + scanId);
        assertTrue(Files.isDirectory(resolvedWork));

        assertEquals(List.of("vuln", "secret"), RunnerPathValidator.validateScanners(List.of("VULN", "secret")));
    }

    @Test
    void rejectsTraversalArbitraryPathsAndInjectedScannerFlags() {
        assertThrows(IllegalArgumentException.class,
                () -> RunnerPathValidator.resolveValidatedSourceDir(tempDir, "../../etc/passwd"));
        assertThrows(IllegalArgumentException.class,
                () -> RunnerPathValidator.resolveValidatedWorkDir(tempDir, "scan-work/../sources"));
        assertThrows(IllegalArgumentException.class,
                () -> RunnerPathValidator.validateScanners(List.of("vuln --exec echo")));
        assertThrows(IllegalArgumentException.class,
                () -> RunnerPathValidator.requireUuid("not-a-uuid"));
    }
}

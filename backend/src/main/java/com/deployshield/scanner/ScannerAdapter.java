package com.deployshield.scanner;

import com.deployshield.finding.NormalizedFindingCandidate;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;

public interface ScannerAdapter {

    record TrivyScanResult(
            String scannerVersion,
            String dbVersion,
            java.time.Instant dbUpdatedAt,
            List<NormalizedFindingCandidate> candidates,
            boolean truncatedWarning
    ) {
    }

    TrivyScanResult scanFilesystem(
            UUID scanId,
            Path sourceDir,
            Path workDir,
            Set<String> trivyScanners,
            BooleanSupplier cancelRequested
    );

    byte[] generateCycloneDxSbom(
            UUID scanId,
            Path sourceDir,
            Path workDir,
            BooleanSupplier cancelRequested
    );

    String probeVersion();
}

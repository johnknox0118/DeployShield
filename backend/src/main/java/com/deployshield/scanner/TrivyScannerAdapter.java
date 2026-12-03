package com.deployshield.scanner;

import com.deployshield.config.ScannerProperties;
import com.deployshield.finding.NormalizedFindingCandidate;
import com.deployshield.project.SourceStorageService;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.springframework.stereotype.Service;

/**
 * Delegates Trivy filesystem and CycloneDX SBOM operations exclusively over the
 * authenticated out-of-process {@link ScannerRunnerClient} boundary.
 */
@Service
public class TrivyScannerAdapter implements ScannerAdapter {

    private static final Set<String> ALLOWED_SCANNERS = Set.of("vuln", "misconfig", "secret");

    private final ScannerProperties scannerProperties;
    private final ScannerDbUpdateService dbUpdateService;
    private final TrivyReportParser reportParser;
    private final SourceStorageService storageService;
    private final ScannerRunnerClient runnerClient;

    public TrivyScannerAdapter(
            ScannerProperties scannerProperties,
            ScannerDbUpdateService dbUpdateService,
            TrivyReportParser reportParser,
            SourceStorageService storageService,
            ScannerRunnerClient runnerClient
    ) {
        this.scannerProperties = scannerProperties;
        this.dbUpdateService = dbUpdateService;
        this.reportParser = reportParser;
        this.storageService = storageService;
        this.runnerClient = runnerClient;
    }

    @Override
    public TrivyScanResult scanFilesystem(
            UUID scanId,
            Path sourceDir,
            Path workDir,
            Set<String> requestedScanners,
            BooleanSupplier cancelRequested
    ) {
        ensureScannerEnabled();
        List<String> sanitizedScanners = requestedScanners.stream()
                .map(s -> s.trim().toLowerCase(Locale.ROOT))
                .filter(ALLOWED_SCANNERS::contains)
                .distinct()
                .sorted()
                .toList();
        if (sanitizedScanners.isEmpty()) {
            return new TrivyScanResult(probeVersion(), null, null, List.of(), false);
        }

        ScannerDbUpdateService.DbMetadata meta = dbUpdateService.inspectCacheMetadata();
        if (sanitizedScanners.contains("vuln") && !meta.dbPresent()) {
            throw new ScannerExecutionException(
                    "TRIVY_DB_UNAVAILABLE",
                    "Trivy vulnerability database is not initialized in scanner cache."
            );
        }
        if (sanitizedScanners.contains("misconfig") && !meta.checksPresent()) {
            throw new ScannerExecutionException(
                    "TRIVY_CHECKS_UNAVAILABLE",
                    "Trivy misconfiguration checks bundle is not initialized in scanner cache."
            );
        }

        String sourceRelPath = storageService.toRunnerRelativeSourcePath(sourceDir);
        String workRelPath = storageService.toRunnerRelativeWorkPath(workDir);
        Path outputFile = workDir.resolve("trivy-report.json").normalize();
        if (!outputFile.startsWith(workDir)) {
            throw new ScannerExecutionException("INVALID_WORK_DIR", "Invalid scan output path.");
        }

        ScannerRunnerClient.RunnerScanResponse execResult = runnerClient.executeScan(
                scanId, sourceRelPath, workRelPath, sanitizedScanners, cancelRequested);

        try {
            List<NormalizedFindingCandidate> parsed = reportParser.parseReportFile(
                    outputFile,
                    scannerProperties.maxOutputBytes(),
                    execResult.scannerVersion()
            );
            ScannerDbUpdateService.DbMetadata updatedMeta = execResult.cache() != null ? execResult.cache() : meta;
            return new TrivyScanResult(
                    execResult.scannerVersion(),
                    updatedMeta.dbVersion(),
                    updatedMeta.updatedAt(),
                    parsed,
                    false
            );
        } catch (IOException ex) {
            throw new ScannerExecutionException("SCANNER_OUTPUT_READ_FAILED", "Failed to read scanner report output.", ex);
        }
    }

    @Override
    public byte[] generateCycloneDxSbom(
            UUID scanId,
            Path sourceDir,
            Path workDir,
            BooleanSupplier cancelRequested
    ) {
        ensureScannerEnabled();
        String sourceRelPath = storageService.toRunnerRelativeSourcePath(sourceDir);
        String workRelPath = storageService.toRunnerRelativeWorkPath(workDir);
        Path sbomFile = workDir.resolve("sbom.cdx.json").normalize();
        if (!sbomFile.startsWith(workDir)) {
            throw new ScannerExecutionException("INVALID_WORK_DIR", "Invalid SBOM output path.");
        }

        runnerClient.executeSbom(scanId, sourceRelPath, workRelPath, cancelRequested);

        try {
            if (!Files.isRegularFile(sbomFile)) {
                throw new ScannerExecutionException("SBOM_MISSING", "CycloneDX SBOM output file was not produced.");
            }
            long size = Files.size(sbomFile);
            if (size <= 0 || size > scannerProperties.maxOutputBytes()) {
                throw new ScannerExecutionException("SBOM_SIZE_INVALID", "CycloneDX SBOM output size out of allowed bounds.");
            }
            return Files.readAllBytes(sbomFile);
        } catch (IOException ex) {
            throw new ScannerExecutionException("SBOM_READ_FAILED", "Failed to read generated CycloneDX SBOM.", ex);
        }
    }

    @Override
    public String probeVersion() {
        ensureScannerEnabled();
        ScannerRunnerClient.RunnerHealthResponse health = runnerClient.checkHealth();
        if (!health.available()) {
            throw new ScannerUnavailableException(
                    "SCANNER_UNAVAILABLE",
                    health.error() != null ? health.error() : "Scanner runtime unavailable in runner boundary."
            );
        }
        return health.scannerVersion() != null ? health.scannerVersion() : "unknown";
    }

    private void ensureScannerEnabled() {
        if (!scannerProperties.trivy().enabled()) {
            throw new ScannerExecutionException("SCANNER_DISABLED", "Trivy scanner integration is disabled.");
        }
        if (!"runner".equalsIgnoreCase(scannerProperties.trivy().mode())) {
            throw new ScannerExecutionException("SCANNER_MODE_UNSUPPORTED", "Only isolated runner boundary mode is permitted.");
        }
    }
}

package com.deployshield.scanner;

import com.deployshield.admin.ScannerHealthDto;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.config.ScannerProperties;
import com.deployshield.scanner.rules.StaticRuleCatalog;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class ScannerHealthService {

    public static final String TRIVY_KEY = "trivy";
    public static final String RULES_KEY = "custom-rules";

    private final ScannerProperties scannerProperties;
    private final ScannerAdapter scannerAdapter;
    private final ScannerDbUpdateService dbUpdateService;
    private final ScanRepository scanRepository;
    private final ScannerStatusRepository scannerStatusRepository;
    private final AuditService auditService;
    private final TransactionTemplate transactionTemplate;

    public ScannerHealthService(
            ScannerProperties scannerProperties,
            ScannerAdapter scannerAdapter,
            ScannerDbUpdateService dbUpdateService,
            ScanRepository scanRepository,
            ScannerStatusRepository scannerStatusRepository,
            AuditService auditService,
            PlatformTransactionManager transactionManager
    ) {
        this.scannerProperties = scannerProperties;
        this.scannerAdapter = scannerAdapter;
        this.dbUpdateService = dbUpdateService;
        this.scanRepository = scanRepository;
        this.scannerStatusRepository = scannerStatusRepository;
        this.auditService = auditService;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    public List<ScannerHealthDto> evaluateAndPersistHealth() {
        Instant now = Instant.now();
        long queueSize = scanRepository.countByLifecycleState(ScanLifecycleState.QUEUED);
        long runningCount = scanRepository.countByLifecycleState(ScanLifecycleState.RUNNING);
        Optional<Scan> lastCompleted = scanRepository.findFirstByLifecycleStateOrderByCompletedAtDesc(
                ScanLifecycleState.COMPLETED
        );
        Instant lastSuccess = lastCompleted.map(Scan::getCompletedAt).orElse(null);

        // Probe Trivy container runtime + DB cache metadata
        ScannerDbUpdateService.DbMetadata meta = dbUpdateService.inspectCacheMetadata();
        boolean runtimeOk = false;
        String trivyVersion = null;
        String error = null;

        if (!scannerProperties.trivy().enabled()) {
            error = "Trivy scanner integration is disabled by configuration.";
        } else {
            try {
                trivyVersion = scannerAdapter.probeVersion();
                runtimeOk = trivyVersion != null && !trivyVersion.isBlank();
            } catch (Exception ex) {
                error = sanitizeError(ex.getMessage(), "Trivy worker runtime is unavailable.");
            }
        }

        boolean cacheReady = meta.dbPresent() && meta.checksPresent();
        if (runtimeOk && !meta.dbPresent()) {
            error = "Vulnerability DB is missing from scanner cache. Run database initialization/update.";
        } else if (runtimeOk && !meta.checksPresent()) {
            error = "Misconfiguration checks bundle is missing from scanner cache.";
        } else if (runtimeOk && meta.updatedAt() != null
                && meta.updatedAt().plus(scannerProperties.dbMaxAgeHours(), ChronoUnit.HOURS).isBefore(now)) {
            error = "Vulnerability DB cache is older than configured threshold (" + scannerProperties.dbMaxAgeHours() + "h).";
        }

        boolean trivyHealthy = runtimeOk && cacheReady;
        String workerStatus = trivyHealthy
                ? (runningCount > 0 ? "BUSY (" + runningCount + " running)" : "READY")
                : "UNAVAILABLE";

        final boolean finalTrivyHealthy = trivyHealthy;
        final String finalVersion = trivyVersion;
        final String finalError = error;

        transactionTemplate.executeWithoutResult(status -> {
            ScannerStatusEntity trivyRow = scannerStatusRepository.findByScannerKey(TRIVY_KEY)
                    .orElseGet(() -> new ScannerStatusEntity(TRIVY_KEY, "Trivy Filesystem Scanner"));
            trivyRow.setAvailable(finalTrivyHealthy);
            trivyRow.setScannerVersion(finalVersion);
            trivyRow.setDbVersion(meta.dbVersion());
            trivyRow.setDbUpdatedAt(meta.updatedAt());
            trivyRow.setLastCheckedAt(now);
            trivyRow.setLastSuccessfulScanAt(lastSuccess);
            trivyRow.setLastError(finalError);
            scannerStatusRepository.save(trivyRow);

            ScannerStatusEntity rulesRow = scannerStatusRepository.findByScannerKey(RULES_KEY)
                    .orElseGet(() -> new ScannerStatusEntity(RULES_KEY, "DeployShield Static Rule Engine"));
            rulesRow.setAvailable(true);
            rulesRow.setScannerVersion(StaticRuleCatalog.ENGINE_VERSION);
            rulesRow.setDbVersion("rules-" + StaticRuleCatalog.all().size());
            rulesRow.setDbUpdatedAt(now);
            rulesRow.setLastCheckedAt(now);
            rulesRow.setLastSuccessfulScanAt(lastSuccess);
            rulesRow.setLastError(null);
            scannerStatusRepository.save(rulesRow);
        });

        ScannerHealthDto trivyDto = new ScannerHealthDto(
                "Trivy Filesystem Scanner",
                trivyHealthy ? "Connected" : "Not connected",
                trivyVersion,
                meta.updatedAt() != null ? meta.updatedAt().toString() : null,
                runtimeOk,
                meta.dbPresent(),
                meta.dbVersion(),
                meta.updatedAt() != null ? meta.updatedAt().toString() : null,
                cacheReady,
                workerStatus,
                queueSize,
                runningCount,
                lastSuccess != null ? lastSuccess.toString() : null,
                error
        );

        ScannerHealthDto rulesDto = new ScannerHealthDto(
                "DeployShield Static Rule Engine",
                "Connected",
                StaticRuleCatalog.ENGINE_VERSION,
                now.toString(),
                true,
                true,
                "rules-" + StaticRuleCatalog.all().size(),
                now.toString(),
                true,
                runningCount > 0 ? "ACTIVE" : "READY",
                queueSize,
                runningCount,
                lastSuccess != null ? lastSuccess.toString() : null,
                null
        );

        return List.of(trivyDto, rulesDto);
    }

    public List<ScannerHealthDto> triggerDatabaseUpdate(DeployShieldPrincipal principal, String clientIp) {
        ScannerDbUpdateService.DbMetadata meta = dbUpdateService.updateDatabaseCache();
        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                null,
                "SCANNER_DATABASE_UPDATED",
                "/api/v1/admin/scanner-health/update-db",
                "-",
                AuditResult.SUCCESS,
                clientIp,
                Map.of(
                        "dbVersion", meta.dbVersion() != null ? meta.dbVersion() : "unknown",
                        "checksReady", meta.checksPresent()
                )
        );
        return evaluateAndPersistHealth();
    }

    public boolean isTrivyReadyForScan() {
        if (!scannerProperties.trivy().enabled()) {
            return false;
        }
        ScannerDbUpdateService.DbMetadata meta = dbUpdateService.inspectCacheMetadata();
        if (!meta.dbPresent() || !meta.checksPresent()) {
            return false;
        }
        try {
            String ver = scannerAdapter.probeVersion();
            return ver != null && !ver.isBlank();
        } catch (Exception ex) {
            return false;
        }
    }

    private static String sanitizeError(String msg, String fallback) {
        if (msg == null || msg.isBlank()) {
            return fallback;
        }
        String singleLine = msg.replaceAll("[\\r\\n]+", " ").trim();
        return singleLine.length() <= 280 ? singleLine : singleLine.substring(0, 277) + "...";
    }
}

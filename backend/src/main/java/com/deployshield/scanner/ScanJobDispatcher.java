package com.deployshield.scanner;

import com.deployshield.config.ScannerProperties;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Component
public class ScanJobDispatcher {

    private final ScanRepository scanRepository;
    private final ScanWorker scanWorker;
    private final ScannerProperties scannerProperties;
    private final TransactionTemplate txTemplate;
    private final Semaphore workerPermits;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private final Set<UUID> inFlight = ConcurrentHashMap.newKeySet();

    public ScanJobDispatcher(
            ScanRepository scanRepository,
            ScanWorker scanWorker,
            ScannerProperties scannerProperties,
            PlatformTransactionManager transactionManager
    ) {
        this.scanRepository = scanRepository;
        this.scanWorker = scanWorker;
        this.scannerProperties = scannerProperties;
        this.txTemplate = new TransactionTemplate(transactionManager);
        this.workerPermits = new Semaphore(scannerProperties.maxConcurrentScans(), true);
    }

    @EventListener(ApplicationReadyEvent.class)
    public void recoverAbandonedJobsOnStartup() {
        Instant now = Instant.now();
        txTemplate.executeWithoutResult(status -> scanRepository.recoverStaleActiveScans(now.plusSeconds(1), now));
    }

    public void enqueue(UUID scanId) {
        if (!inFlight.add(scanId)) {
            return;
        }
        executor.submit(() -> {
            boolean acquired = false;
            try {
                workerPermits.acquire();
                acquired = true;
                scanWorker.executeScanJob(scanId);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            } finally {
                if (acquired) {
                    workerPermits.release();
                }
                inFlight.remove(scanId);
                dispatchQueued();
            }
        });
    }

    @Scheduled(fixedDelay = 5_000)
    public void dispatchQueued() {
        int available = workerPermits.availablePermits();
        if (available <= 0) {
            return;
        }
        List<UUID> queued = scanRepository.findQueuedScanIds(PageRequest.of(0, available));
        for (UUID scanId : queued) {
            enqueue(scanId);
        }
    }

    @Scheduled(fixedDelay = 60_000)
    public void recoverTimedOutStaleJobs() {
        Instant now = Instant.now();
        long staleSeconds = Math.max(120L, scannerProperties.timeoutSeconds() * 2);
        Instant staleBefore = now.minus(staleSeconds, ChronoUnit.SECONDS);
        txTemplate.executeWithoutResult(status -> scanRepository.recoverStaleActiveScans(staleBefore, now));
    }
}

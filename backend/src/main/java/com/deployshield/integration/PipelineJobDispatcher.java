package com.deployshield.integration;

import com.deployshield.integration.security.IntegrationProperties;
import jakarta.annotation.PreDestroy;
import java.time.Clock;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Bounded asynchronous CI/CD pipeline dispatcher with startup recovery and stale watchdog.
 */
@Component
public class PipelineJobDispatcher {

    private static final Logger log = LoggerFactory.getLogger(PipelineJobDispatcher.class);

    private final PipelineExecutionRunner runner;
    private final CiPipelineExecutionRepository executionRepository;
    private final IntegrationProperties properties;
    private final TransactionTemplate txTemplate;
    private final Clock clock;
    private final ExecutorService executor;
    private final Set<UUID> inFlight = ConcurrentHashMap.newKeySet();

    public PipelineJobDispatcher(
            PipelineExecutionRunner runner,
            CiPipelineExecutionRepository executionRepository,
            IntegrationProperties properties,
            PlatformTransactionManager txManager,
            Clock clock
    ) {
        this.runner = runner;
        this.executionRepository = executionRepository;
        this.properties = properties;
        this.txTemplate = new TransactionTemplate(txManager);
        this.clock = clock;
        int workers = Math.max(1, properties.maxConcurrentPipelines());
        this.executor = Executors.newFixedThreadPool(workers, runnable -> {
            Thread t = new Thread(runnable, "ds-ci-pipeline-worker");
            t.setDaemon(true);
            return t;
        });
    }

    @EventListener(ApplicationReadyEvent.class)
    public void recoverAndDrainOnStartup() {
        recoverStaleRuns();
        drainQueued();
    }

    public void enqueue(UUID executionId) {
        if (executionId == null || !inFlight.add(executionId)) {
            return;
        }
        executor.submit(() -> {
            try {
                runner.runExecution(executionId);
            } catch (Exception ex) {
                log.error("Unhandled exception in CI pipeline worker for {}: {}", executionId, ex.getMessage());
            } finally {
                inFlight.remove(executionId);
            }
        });
    }

    @Scheduled(fixedDelay = 15_000L)
    public void scheduledSweep() {
        recoverStaleRuns();
        drainQueued();
    }

    private void recoverStaleRuns() {
        try {
            Instant now = clock.instant();
            Instant staleBefore = now.minusSeconds(Math.max(properties.executionTimeoutSeconds() + 60L, 120L));
            int recovered = txTemplate.execute(status ->
                    executionRepository.recoverStaleExecutions(staleBefore, now));
            if (recovered > 0) {
                log.warn("Recovered {} stale in-flight CI pipeline execution(s) as TIMED_OUT.", recovered);
            }
        } catch (Exception ex) {
            log.debug("CI pipeline stale sweep deferred: {}", ex.getMessage());
        }
    }

    private void drainQueued() {
        try {
            for (UUID queuedId : executionRepository.findQueuedExecutionIds(PageRequest.of(0, 10))) {
                enqueue(queuedId);
            }
        } catch (Exception ex) {
            log.debug("CI pipeline queue drain deferred: {}", ex.getMessage());
        }
    }

    @PreDestroy
    public void shutdown() {
        executor.shutdownNow();
    }
}

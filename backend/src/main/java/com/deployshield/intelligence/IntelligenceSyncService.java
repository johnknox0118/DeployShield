package com.deployshield.intelligence;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.config.IntelligenceProperties;
import com.deployshield.finding.FindingRepository;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.risk.RiskAssessmentService;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import jakarta.annotation.PostConstruct;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class IntelligenceSyncService {

    private final IntelligenceProperties props;
    private final List<IntelligenceProvider> providers;
    private final CisaKevProvider cisaKevProvider;
    private final FindingRepository findingRepository;
    private final IntelligenceProviderStatusRepository statusRepository;
    private final IntelligenceSyncHistoryRepository historyRepository;
    private final IntelligenceHealthService healthService;
    private final VulnerabilityEnrichmentService enrichmentService;
    private final AuditService auditService;
    private final ProjectRepository projectRepository;
    private final ScanRepository scanRepository;
    private final RiskAssessmentService riskAssessmentService;
    private final TransactionTemplate txTemplate;
    private final ReentrantLock syncLock = new ReentrantLock();

    public IntelligenceSyncService(
            IntelligenceProperties props,
            List<IntelligenceProvider> providers,
            CisaKevProvider cisaKevProvider,
            FindingRepository findingRepository,
            IntelligenceProviderStatusRepository statusRepository,
            IntelligenceSyncHistoryRepository historyRepository,
            IntelligenceHealthService healthService,
            VulnerabilityEnrichmentService enrichmentService,
            AuditService auditService,
            ProjectRepository projectRepository,
            ScanRepository scanRepository,
            RiskAssessmentService riskAssessmentService,
            PlatformTransactionManager transactionManager
    ) {
        this.props = props;
        this.providers = providers;
        this.cisaKevProvider = cisaKevProvider;
        this.findingRepository = findingRepository;
        this.statusRepository = statusRepository;
        this.historyRepository = historyRepository;
        this.healthService = healthService;
        this.enrichmentService = enrichmentService;
        this.auditService = auditService;
        this.projectRepository = projectRepository;
        this.scanRepository = scanRepository;
        this.riskAssessmentService = riskAssessmentService;
        this.txTemplate = new TransactionTemplate(transactionManager);
    }

    @PostConstruct
    void hydrateOfflineCaches() {
        healthService.getProviderHealthList();
        cisaKevProvider.loadOfflineCacheIfDatabaseEmpty();
    }

    @Scheduled(fixedDelayString = "#{${deployshield.intelligence.scheduled-interval-minutes:360} * 60000}")
    public void scheduledBackgroundSync() {
        if (!props.syncEnabled()) {
            return;
        }
        if (!syncLock.tryLock()) {
            return;
        }
        try {
            runSyncInternal(null, "SCHEDULED", null);
        } finally {
            syncLock.unlock();
        }
    }

    public List<IntelligenceHealthDto> triggerManualSync(
            DeployShieldPrincipal principal,
            String providerFilter,
            String clientIp
    ) {
        String normalizedFilter = null;
        if (providerFilter != null && !providerFilter.isBlank() && !"ALL".equalsIgnoreCase(providerFilter.trim())) {
            normalizedFilter = providerFilter.trim().toUpperCase(Locale.ROOT);
            final String f = normalizedFilter;
            boolean matched = providers.stream().anyMatch(p -> p.providerKey().equalsIgnoreCase(f));
            if (!matched) {
                throw new BadRequestException("UNKNOWN_INTEL_PROVIDER", "Unsupported intelligence provider: " + providerFilter);
            }
        }

        boolean acquired;
        try {
            acquired = syncLock.tryLock(50, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new ConflictException("SYNC_INTERRUPTED", "Intelligence sync was interrupted.");
        }
        if (!acquired) {
            throw new ConflictException("SYNC_IN_PROGRESS", "An intelligence synchronization job is already running.");
        }

        try {
            runSyncInternal(normalizedFilter, "MANUAL_ADMIN", principal.getUserId());
        } finally {
            syncLock.unlock();
        }

        enrichmentService.refreshCachedMetadataOnOpenFindings();

        reassessOrganizationProjectsSafely(principal.getOrganizationId(), principal.getEmail());

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                null,
                "INTELLIGENCE_SYNC_TRIGGERED",
                "/api/v1/admin/intelligence/sync",
                normalizedFilter != null ? normalizedFilter : "ALL",
                AuditResult.SUCCESS,
                clientIp,
                Map.of("provider", normalizedFilter != null ? normalizedFilter : "ALL")
        );
        return healthService.getProviderHealthList();
    }

    private void runSyncInternal(String providerKeyFilter, String triggerType, UUID triggeredByUserId) {
        healthService.getProviderHealthList();
        List<String> distinctCves = findingRepository.findAllDistinctCveIds();

        for (IntelligenceProvider provider : providers) {
            if (providerKeyFilter != null && !provider.providerKey().equalsIgnoreCase(providerKeyFilter)) {
                continue;
            }
            Instant start = Instant.now();
            txTemplate.executeWithoutResult(tx -> {
                IntelligenceProviderStatusEntity st = statusRepository.findByProviderKey(provider.providerKey())
                        .orElseGet(() -> new IntelligenceProviderStatusEntity(
                                provider.providerKey(), provider.displayName(), provider.attributionNotice()));
                st.setLastSyncStartedAt(start);
                statusRepository.save(st);
            });

            IntelligenceProvider.SyncOutcome outcome;
            try {
                outcome = provider.syncCatalogOrCves(distinctCves);
            } catch (Exception ex) {
                outcome = new IntelligenceProvider.SyncOutcome(false, 0, null, "Provider execution error");
            }
            Instant finish = Instant.now();
            long durationMs = Math.max(0L, finish.toEpochMilli() - start.toEpochMilli());
            final IntelligenceProvider.SyncOutcome finalOutcome = outcome;

            txTemplate.executeWithoutResult(tx -> {
                IntelligenceProviderStatusEntity st = statusRepository.findByProviderKey(provider.providerKey())
                        .orElseThrow();
                if (finalOutcome.success()) {
                    st.setAvailable(true);
                    st.setFreshnessStatus("FRESH");
                    st.setLastSyncSucceededAt(finish);
                    st.setLastError(null);
                    if (finalOutcome.providerVersion() != null) {
                        st.setProviderVersion(finalOutcome.providerVersion());
                    }
                } else {
                    st.setLastError(finalOutcome.errorMessage());
                    if (st.getLastSyncSucceededAt() != null) {
                        st.setFreshnessStatus("STALE");
                    }
                }
                statusRepository.save(st);

                historyRepository.save(new IntelligenceSyncHistoryEntity(
                        provider.providerKey(),
                        triggerType,
                        finalOutcome.success() ? "SUCCESS" : "FAILED",
                        finalOutcome.recordsUpdated(),
                        durationMs,
                        finalOutcome.errorMessage(),
                        triggeredByUserId,
                        start,
                        finish
                ));
            });
        }
    }

    private void reassessOrganizationProjectsSafely(UUID organizationId, String triggeredByEmail) {
        try {
            List<Project> projects = projectRepository.findAllByOrganizationIdOrderByUpdatedAtDesc(organizationId);
            int limit = Math.min(projects.size(), 20);
            for (int i = 0; i < limit; i++) {
                Project project = projects.get(i);
                Scan latestCompleted = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(
                                project.getId(), organizationId).stream()
                        .filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED)
                        .findFirst()
                        .orElse(null);
                if (latestCompleted != null) {
                    try {
                        riskAssessmentService.evaluateScanRisk(
                                organizationId,
                                project.getId(),
                                latestCompleted.getId(),
                                latestCompleted.getSource() != null ? latestCompleted.getSource().getId() : null,
                                "INTELLIGENCE_UPDATE",
                                triggeredByEmail,
                                null
                        );
                    } catch (Exception ignored) {
                        // Never abort manual sync because of a single project's risk reassessment
                    }
                }
            }
        } catch (Exception ignored) {
            // Non-fatal reassessment hook
        }
    }
}

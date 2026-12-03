package com.deployshield.intelligence;

import com.deployshield.config.IntelligenceProperties;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class IntelligenceHealthService {

    public static final String TRIVY_KEY = "TRIVY";

    private final IntelligenceProperties props;
    private final List<IntelligenceProvider> providers;
    private final IntelligenceProviderStatusRepository statusRepository;
    private final IntelligenceSyncHistoryRepository historyRepository;
    private final VulnerabilityMetadataRepository metaRepository;
    private final KevCatalogEntryRepository kevRepository;

    public IntelligenceHealthService(
            IntelligenceProperties props,
            List<IntelligenceProvider> providers,
            IntelligenceProviderStatusRepository statusRepository,
            IntelligenceSyncHistoryRepository historyRepository,
            VulnerabilityMetadataRepository metaRepository,
            KevCatalogEntryRepository kevRepository
    ) {
        this.props = props;
        this.providers = providers;
        this.statusRepository = statusRepository;
        this.historyRepository = historyRepository;
        this.metaRepository = metaRepository;
        this.kevRepository = kevRepository;
    }

    @Transactional
    public List<IntelligenceHealthDto> getProviderHealthList() {
        ensureSeededProviders();
        Instant now = Instant.now();
        Instant staleCutoff = now.minus(props.staleThresholdHours(), ChronoUnit.HOURS);

        List<IntelligenceProviderStatusEntity> rows = statusRepository.findAllByOrderByProviderKeyAsc();
        for (IntelligenceProviderStatusEntity row : rows) {
            if (TRIVY_KEY.equals(row.getProviderKey())) {
                long count = metaRepository.countByProvider(TRIVY_KEY);
                row.setRecordCount(count);
                row.setAvailable(count > 0);
                row.setFreshnessStatus(count > 0 ? "FRESH" : "UNAVAILABLE");
            } else if (CisaKevProvider.KEY.equals(row.getProviderKey())) {
                long kevCount = kevRepository.count();
                row.setRecordCount(kevCount);
                if (kevCount > 0 && row.getLastSyncSucceededAt() != null) {
                    row.setAvailable(true);
                    row.setFreshnessStatus(row.getLastSyncSucceededAt().isBefore(staleCutoff) ? "STALE" : "FRESH");
                } else {
                    row.setAvailable(false);
                    row.setFreshnessStatus("UNAVAILABLE");
                }
            } else {
                long count = metaRepository.countByProvider(row.getProviderKey());
                row.setRecordCount(count);
                if (row.getLastSyncSucceededAt() != null) {
                    row.setAvailable(true);
                    row.setFreshnessStatus(row.getLastSyncSucceededAt().isBefore(staleCutoff) ? "STALE" : "FRESH");
                } else {
                    row.setAvailable(false);
                    row.setFreshnessStatus("UNAVAILABLE");
                }
            }
        }
        statusRepository.saveAll(rows);
        return rows.stream().map(IntelligenceHealthService::toDto).toList();
    }

    @Transactional(readOnly = true)
    public List<IntelligenceSyncHistoryEntity> recentSyncHistory() {
        return historyRepository.findTop20ByOrderByStartedAtDesc();
    }

    public String kevCatalogFreshnessStatus() {
        long count = kevRepository.count();
        if (count == 0) {
            return "UNAVAILABLE";
        }
        IntelligenceProviderStatusEntity kev = statusRepository.findByProviderKey(CisaKevProvider.KEY).orElse(null);
        if (kev == null || kev.getLastSyncSucceededAt() == null) {
            return "STALE";
        }
        Instant staleCutoff = Instant.now().minus(props.staleThresholdHours(), ChronoUnit.HOURS);
        return kev.getLastSyncSucceededAt().isBefore(staleCutoff) ? "STALE" : "FRESH";
    }

    private void ensureSeededProviders() {
        Map<String, IntelligenceProviderStatusEntity> existing = statusRepository.findAllByOrderByProviderKeyAsc()
                .stream()
                .collect(Collectors.toMap(IntelligenceProviderStatusEntity::getProviderKey, Function.identity()));

        if (!existing.containsKey(TRIVY_KEY)) {
            statusRepository.save(new IntelligenceProviderStatusEntity(
                    TRIVY_KEY,
                    "Trivy Vulnerability Metadata",
                    "Extracted offline from Trivy filesystem vulnerability database outputs."
            ));
        }
        for (IntelligenceProvider p : providers) {
            if (!existing.containsKey(p.providerKey())) {
                statusRepository.save(new IntelligenceProviderStatusEntity(
                        p.providerKey(), p.displayName(), p.attributionNotice()
                ));
            }
        }
    }

    private static IntelligenceHealthDto toDto(IntelligenceProviderStatusEntity row) {
        return new IntelligenceHealthDto(
                row.getProviderKey(),
                row.getDisplayName(),
                row.isAvailable(),
                row.getFreshnessStatus(),
                row.getProviderVersion(),
                row.getLastSyncStartedAt() != null ? row.getLastSyncStartedAt().toString() : null,
                row.getLastSyncSucceededAt() != null ? row.getLastSyncSucceededAt().toString() : null,
                row.getLastError(),
                row.getRecordCount(),
                row.getAttributionNotice()
        );
    }
}

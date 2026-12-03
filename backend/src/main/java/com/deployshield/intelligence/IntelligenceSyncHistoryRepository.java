package com.deployshield.intelligence;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IntelligenceSyncHistoryRepository extends JpaRepository<IntelligenceSyncHistoryEntity, UUID> {
    List<IntelligenceSyncHistoryEntity> findTop20ByOrderByStartedAtDesc();
    List<IntelligenceSyncHistoryEntity> findTop10ByProviderKeyOrderByStartedAtDesc(String providerKey);
}

package com.deployshield.intelligence;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IntelligenceProviderStatusRepository extends JpaRepository<IntelligenceProviderStatusEntity, UUID> {
    Optional<IntelligenceProviderStatusEntity> findByProviderKey(String providerKey);
    List<IntelligenceProviderStatusEntity> findAllByOrderByProviderKeyAsc();
}

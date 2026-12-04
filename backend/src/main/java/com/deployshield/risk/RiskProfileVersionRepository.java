package com.deployshield.risk;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RiskProfileVersionRepository extends JpaRepository<RiskProfileVersionEntity, UUID> {
    List<RiskProfileVersionEntity> findAllByProfileIdOrderByVersionNumberDesc(UUID profileId);

    Optional<RiskProfileVersionEntity> findFirstByProfileIdAndActiveTrueOrderByVersionNumberDesc(UUID profileId);
}

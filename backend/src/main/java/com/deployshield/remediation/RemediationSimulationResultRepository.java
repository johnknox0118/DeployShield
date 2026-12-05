package com.deployshield.remediation;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationSimulationResultRepository extends JpaRepository<RemediationSimulationResultEntity, UUID> {
    List<RemediationSimulationResultEntity> findAllBySimulationId(UUID simulationId);
}

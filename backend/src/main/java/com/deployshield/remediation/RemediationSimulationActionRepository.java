package com.deployshield.remediation;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationSimulationActionRepository extends JpaRepository<RemediationSimulationActionEntity, UUID> {
    List<RemediationSimulationActionEntity> findAllBySimulationIdOrderByExecutionOrderAsc(UUID simulationId);
}

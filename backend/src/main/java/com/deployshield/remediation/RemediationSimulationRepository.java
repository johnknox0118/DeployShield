package com.deployshield.remediation;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationSimulationRepository extends JpaRepository<RemediationSimulationEntity, UUID> {
    List<RemediationSimulationEntity> findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(UUID projectId, UUID organizationId);
    List<RemediationSimulationEntity> findAllByOrganizationId(UUID organizationId);
    Optional<RemediationSimulationEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
}

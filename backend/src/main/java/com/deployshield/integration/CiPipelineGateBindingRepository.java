package com.deployshield.integration;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CiPipelineGateBindingRepository extends JpaRepository<CiPipelineGateBindingEntity, UUID> {
    Optional<CiPipelineGateBindingEntity> findByPipelineExecutionIdAndOrganizationId(UUID pipelineExecutionId, UUID organizationId);
    Optional<CiPipelineGateBindingEntity> findByPipelineExecutionId(UUID pipelineExecutionId);
}

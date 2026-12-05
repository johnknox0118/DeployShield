package com.deployshield.remediation;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationPlanRepository extends JpaRepository<RemediationPlanEntity, UUID> {
    List<RemediationPlanEntity> findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(UUID projectId, UUID organizationId);
    List<RemediationPlanEntity> findAllByOrganizationId(UUID organizationId);
    Optional<RemediationPlanEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
}

package com.deployshield.remediation;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationPlanItemRepository extends JpaRepository<RemediationPlanItemEntity, UUID> {
    List<RemediationPlanItemEntity> findAllByPlanIdOrderByDisplayOrderAsc(UUID planId);
    Optional<RemediationPlanItemEntity> findByIdAndPlanIdAndOrganizationId(UUID id, UUID planId, UUID organizationId);
}

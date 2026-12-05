package com.deployshield.remediation;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationStatusHistoryRepository extends JpaRepository<RemediationStatusHistoryEntity, UUID> {
    List<RemediationStatusHistoryEntity> findAllByProjectIdAndOrganizationIdOrderByChangedAtDesc(UUID projectId, UUID organizationId);
    List<RemediationStatusHistoryEntity> findAllByPlanIdOrderByChangedAtDesc(UUID planId);
}

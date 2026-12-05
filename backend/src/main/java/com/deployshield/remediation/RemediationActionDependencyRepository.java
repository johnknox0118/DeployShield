package com.deployshield.remediation;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationActionDependencyRepository extends JpaRepository<RemediationActionDependencyEntity, UUID> {
    List<RemediationActionDependencyEntity> findAllByProjectIdAndOrganizationIdAndScanId(
            UUID projectId, UUID organizationId, UUID scanId);
}

package com.deployshield.remediation;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationVerificationRunRepository extends JpaRepository<RemediationVerificationRunEntity, UUID> {
    List<RemediationVerificationRunEntity> findAllByPlanIdOrderByVerifiedAtDesc(UUID planId);
    List<RemediationVerificationRunEntity> findAllByProjectIdAndOrganizationIdOrderByVerifiedAtDesc(UUID projectId, UUID organizationId);
    List<RemediationVerificationRunEntity> findAllByOrganizationId(UUID organizationId);
}

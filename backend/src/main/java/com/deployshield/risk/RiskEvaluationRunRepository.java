package com.deployshield.risk;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RiskEvaluationRunRepository extends JpaRepository<RiskEvaluationRunEntity, UUID> {
    Optional<RiskEvaluationRunEntity> findFirstByProjectIdAndOrganizationIdOrderByCreatedAtDesc(UUID projectId, UUID organizationId);

    Optional<RiskEvaluationRunEntity> findFirstByScanIdAndOrganizationIdOrderByCreatedAtDesc(UUID scanId, UUID organizationId);

    List<RiskEvaluationRunEntity> findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(UUID projectId, UUID organizationId);
}

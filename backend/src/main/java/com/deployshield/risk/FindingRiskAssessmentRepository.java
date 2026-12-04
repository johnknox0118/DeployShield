package com.deployshield.risk;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface FindingRiskAssessmentRepository extends JpaRepository<FindingRiskAssessmentEntity, UUID> {
    List<FindingRiskAssessmentEntity> findAllByRunIdOrderByContextualRiskScoreDesc(UUID runId);

    List<FindingRiskAssessmentEntity> findAllByFindingIdAndOrganizationIdOrderByAssessedAtDesc(UUID findingId, UUID organizationId);

    Optional<FindingRiskAssessmentEntity> findFirstByFindingIdAndOrganizationIdOrderByAssessedAtDesc(UUID findingId, UUID organizationId);
}

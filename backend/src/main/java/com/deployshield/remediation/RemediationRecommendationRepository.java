package com.deployshield.remediation;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationRecommendationRepository extends JpaRepository<RemediationRecommendationEntity, UUID> {
    List<RemediationRecommendationEntity> findAllByProjectIdAndOrganizationIdAndScanIdOrderByPriorityRankAsc(
            UUID projectId, UUID organizationId, UUID scanId);
    List<RemediationRecommendationEntity> findAllByProjectIdAndOrganizationIdOrderByCreatedAtDescPriorityRankAsc(
            UUID projectId, UUID organizationId);
    List<RemediationRecommendationEntity> findAllByFindingIdAndOrganizationIdOrderByCreatedAtDesc(
            UUID findingId, UUID organizationId);
    List<RemediationRecommendationEntity> findAllByOrganizationId(UUID organizationId);
    Optional<RemediationRecommendationEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    Optional<RemediationRecommendationEntity> findTopByProjectIdAndOrganizationIdOrderByCreatedAtDesc(
            UUID projectId, UUID organizationId);
}

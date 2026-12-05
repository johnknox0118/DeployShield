package com.deployshield.remediation;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationRecommendationEvidenceRepository extends JpaRepository<RemediationRecommendationEvidenceEntity, UUID> {
    List<RemediationRecommendationEvidenceEntity> findAllByRecommendationIdOrderByCreatedAtAsc(UUID recommendationId);
}

package com.deployshield.remediation;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationActionItemRepository extends JpaRepository<RemediationActionItemEntity, UUID> {
    List<RemediationActionItemEntity> findAllByRecommendationId(UUID recommendationId);
}

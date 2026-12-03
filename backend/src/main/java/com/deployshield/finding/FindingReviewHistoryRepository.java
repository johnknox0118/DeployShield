package com.deployshield.finding;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface FindingReviewHistoryRepository extends JpaRepository<FindingReviewHistoryEntity, UUID> {
    List<FindingReviewHistoryEntity> findAllByFindingIdAndOrganizationIdOrderByReviewedAtDesc(UUID findingId, UUID organizationId);
}

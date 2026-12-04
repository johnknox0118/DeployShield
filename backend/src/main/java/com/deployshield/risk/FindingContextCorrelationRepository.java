package com.deployshield.risk;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface FindingContextCorrelationRepository extends JpaRepository<FindingContextCorrelationEntity, UUID> {
    List<FindingContextCorrelationEntity> findAllByScanId(UUID scanId);

    List<FindingContextCorrelationEntity> findAllByFindingIdOrderByCreatedAtDesc(UUID findingId);

    @Modifying
    @Query("DELETE FROM FindingContextCorrelationEntity c WHERE c.scanId = :scanId")
    void deleteByScanId(@Param("scanId") UUID scanId);
}

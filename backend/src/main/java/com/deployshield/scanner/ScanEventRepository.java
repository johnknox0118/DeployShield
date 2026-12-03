package com.deployshield.scanner;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface ScanEventRepository extends JpaRepository<ScanEventEntity, UUID> {

    List<ScanEventEntity> findAllByScanIdAndSequenceNumGreaterThanOrderBySequenceNumAsc(UUID scanId, long sequenceNum);

    List<ScanEventEntity> findAllByScanIdOrderBySequenceNumAsc(UUID scanId);

    @Query("SELECT COALESCE(MAX(e.sequenceNum), 0) FROM ScanEventEntity e WHERE e.scanId = :scanId")
    long findMaxSequenceNum(@Param("scanId") UUID scanId);

    long countByScanId(UUID scanId);
}

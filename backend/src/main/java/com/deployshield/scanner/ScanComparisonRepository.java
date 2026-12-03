package com.deployshield.scanner;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ScanComparisonRepository extends JpaRepository<ScanComparisonEntity, UUID> {
    Optional<ScanComparisonEntity> findByProjectIdAndBaselineScanIdAndTargetScanId(
            UUID projectId, UUID baselineScanId, UUID targetScanId);
}

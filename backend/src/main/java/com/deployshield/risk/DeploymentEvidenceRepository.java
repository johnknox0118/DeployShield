package com.deployshield.risk;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface DeploymentEvidenceRepository extends JpaRepository<DeploymentEvidenceEntity, UUID> {
    List<DeploymentEvidenceEntity> findAllByScanIdOrderByFilePathAscLineStartAsc(UUID scanId);

    @Modifying
    @Query("DELETE FROM DeploymentEvidenceEntity e WHERE e.scanId = :scanId")
    void deleteByScanId(@Param("scanId") UUID scanId);
}

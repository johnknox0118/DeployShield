package com.deployshield.sbom;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface SbomComponentRepository extends JpaRepository<SbomComponent, UUID> {

    @Query("SELECT c FROM SbomComponent c WHERE c.scan.id = :scanId ORDER BY c.name ASC")
    List<SbomComponent> findAllByScanIdOrderByNameAsc(@Param("scanId") UUID scanId);

    @Query("SELECT c FROM SbomComponent c WHERE c.id = :id AND c.project.id = :projectId AND c.organizationId = :orgId")
    Optional<SbomComponent> findByIdAndProjectIdAndOrganizationId(
            @Param("id") UUID id,
            @Param("projectId") UUID projectId,
            @Param("orgId") UUID organizationId
    );

    @Modifying
    @Query("DELETE FROM SbomComponent c WHERE c.scan.id = :scanId")
    void deleteByScanId(@Param("scanId") UUID scanId);
}

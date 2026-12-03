package com.deployshield.finding;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface FindingRepository extends JpaRepository<Finding, UUID>, JpaSpecificationExecutor<Finding> {

    @Query("SELECT f FROM Finding f WHERE f.organization.id = :orgId ORDER BY f.lastSeenAt DESC")
    List<Finding> findAllByOrganizationIdOrderByLastSeenAtDesc(@Param("orgId") UUID organizationId);

    @Query("SELECT f FROM Finding f WHERE f.scan.id = :scanId ORDER BY f.createdAt ASC")
    List<Finding> findAllByScanIdOrderByCreatedAtAsc(@Param("scanId") UUID scanId);

    @Query("SELECT f FROM Finding f JOIN FETCH f.project WHERE f.id = :id AND f.organization.id = :orgId")
    Optional<Finding> findByIdAndOrganizationId(@Param("id") UUID id, @Param("orgId") UUID organizationId);

    @Query("""
            SELECT f.fingerprint, MIN(f.firstSeenAt)
            FROM Finding f
            WHERE f.project.id = :projectId AND f.fingerprint IN :fingerprints
            GROUP BY f.fingerprint
            """)
    List<Object[]> findEarliestFirstSeenByProjectAndFingerprints(
            @Param("projectId") UUID projectId,
            @Param("fingerprints") Collection<String> fingerprints
    );

    @Query("SELECT DISTINCT UPPER(f.cve) FROM Finding f WHERE f.cve IS NOT NULL AND f.cve <> ''")
    List<String> findAllDistinctCveIds();

    @Query("SELECT f FROM Finding f WHERE f.project.id = :projectId AND f.scan.id = :scanId ORDER BY f.createdAt ASC")
    List<Finding> findAllByProjectIdAndScanIdOrderByCreatedAtAsc(@Param("projectId") UUID projectId, @Param("scanId") UUID scanId);

    @Query("SELECT f FROM Finding f WHERE f.project.id = :projectId AND f.organization.id = :orgId ORDER BY f.lastSeenAt DESC")
    List<Finding> findAllByProjectIdAndOrganizationIdOrderByLastSeenAtDesc(@Param("projectId") UUID projectId, @Param("orgId") UUID organizationId);
}

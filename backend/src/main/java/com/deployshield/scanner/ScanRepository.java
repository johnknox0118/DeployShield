package com.deployshield.scanner;

import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface ScanRepository extends JpaRepository<Scan, UUID> {

    @Query("SELECT s FROM Scan s JOIN FETCH s.project LEFT JOIN FETCH s.source WHERE s.organization.id = :orgId ORDER BY s.startedAt DESC")
    List<Scan> findAllByOrganizationIdOrderByStartedAtDesc(@Param("orgId") UUID organizationId);

    @Query("SELECT s FROM Scan s JOIN FETCH s.project LEFT JOIN FETCH s.source WHERE s.project.id = :projectId AND s.organization.id = :orgId ORDER BY s.startedAt DESC")
    List<Scan> findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(@Param("projectId") UUID projectId, @Param("orgId") UUID organizationId);

    @Query("SELECT s FROM Scan s JOIN FETCH s.project LEFT JOIN FETCH s.source WHERE s.id = :id AND s.organization.id = :orgId")
    Optional<Scan> findByIdAndOrganizationId(@Param("id") UUID id, @Param("orgId") UUID organizationId);

    @Query("SELECT CASE WHEN COUNT(s) > 0 THEN true ELSE false END FROM Scan s WHERE s.source.id = :sourceId AND s.lifecycleState IN :states")
    boolean existsBySourceIdAndLifecycleStateIn(@Param("sourceId") UUID sourceId, @Param("states") Collection<ScanLifecycleState> states);

    @Query("SELECT CASE WHEN COUNT(s) > 0 THEN true ELSE false END FROM Scan s WHERE s.project.id = :projectId AND s.lifecycleState IN :states")
    boolean existsByProjectIdAndLifecycleStateIn(@Param("projectId") UUID projectId, @Param("states") Collection<ScanLifecycleState> states);

    @Query("""
            SELECT CASE WHEN COUNT(s) > 0 THEN true ELSE false END
            FROM Scan s
            WHERE s.project.id = :projectId
              AND s.source.id = :sourceId
              AND s.scannersCsv = :scannersCsv
              AND s.lifecycleState IN :states
            """)
    boolean existsByProjectIdAndSourceIdAndScannersCsvAndLifecycleStateIn(
            @Param("projectId") UUID projectId,
            @Param("sourceId") UUID sourceId,
            @Param("scannersCsv") String scannersCsv,
            @Param("states") Collection<ScanLifecycleState> states
    );

    long countByLifecycleStateIn(Collection<ScanLifecycleState> states);

    long countByLifecycleState(ScanLifecycleState state);

    Optional<Scan> findFirstByLifecycleStateOrderByCompletedAtDesc(ScanLifecycleState state);

    @Query("""
            SELECT s.id
            FROM Scan s
            WHERE s.lifecycleState = 'QUEUED'
            ORDER BY s.queuedAt ASC
            """)
    List<UUID> findQueuedScanIds(Pageable pageable);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT s FROM Scan s JOIN FETCH s.project LEFT JOIN FETCH s.source JOIN FETCH s.triggeredBy WHERE s.id = :id")
    Optional<Scan> findByIdForUpdate(@Param("id") UUID id);

    @Modifying
    @Query("""
            UPDATE Scan s
            SET s.lifecycleState = 'FAILED',
                s.status = 'FAILED',
                s.currentStage = 'Interrupted',
                s.completedAt = :now,
                s.errorCode = 'WORKER_INTERRUPTED',
                s.errorMessage = 'Scan execution was interrupted by application restart or worker timeout.'
            WHERE s.lifecycleState IN ('QUEUED', 'RUNNING')
              AND (s.heartbeatAt IS NULL OR s.heartbeatAt < :staleBefore)
            """)
    int recoverStaleActiveScans(@Param("staleBefore") Instant staleBefore, @Param("now") Instant now);
}

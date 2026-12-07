package com.deployshield.integration;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface CiPipelineExecutionRepository extends JpaRepository<CiPipelineExecutionEntity, UUID> {
    List<CiPipelineExecutionEntity> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
    List<CiPipelineExecutionEntity> findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(UUID projectId, UUID organizationId);
    Optional<CiPipelineExecutionEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    Optional<CiPipelineExecutionEntity> findByIntegrationIdAndProviderRunIdAndProviderRunAttempt(UUID integrationId, String providerRunId, int providerRunAttempt);
    Optional<CiPipelineExecutionEntity> findByIntegrationIdAndIdempotencyKey(UUID integrationId, String idempotencyKey);

    @Query("SELECT e.id FROM CiPipelineExecutionEntity e WHERE e.status = 'RECEIVED' ORDER BY e.createdAt ASC")
    List<UUID> findQueuedExecutionIds(Pageable pageable);

    @Modifying
    @Query("UPDATE CiPipelineExecutionEntity e SET e.status = 'TIMED_OUT', e.continuationAllowed = false, e.sanitizedFailureReason = 'Recovered stale/abandoned pipeline execution on worker check', e.completedAt = :now, e.updatedAt = :now WHERE e.status IN ('VALIDATING','SOURCE_INGESTION','SCAN_QUEUED','SCANNING','SECURITY_ANALYSIS','POLICY_EVALUATION') AND e.updatedAt < :staleBefore")
    int recoverStaleExecutions(@Param("staleBefore") Instant staleBefore, @Param("now") Instant now);
}

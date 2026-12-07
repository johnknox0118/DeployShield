package com.deployshield.integration;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface CiPipelineExecutionEventRepository extends JpaRepository<CiPipelineExecutionEventEntity, UUID> {
    List<CiPipelineExecutionEventEntity> findAllByPipelineExecutionIdOrderByEventSequenceAsc(UUID pipelineExecutionId);

    @Query("SELECT COALESCE(MAX(e.eventSequence), 0) FROM CiPipelineExecutionEventEntity e WHERE e.pipelineExecutionId = :execId")
    long findMaxSequence(@Param("execId") UUID execId);
}

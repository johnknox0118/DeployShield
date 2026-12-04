package com.deployshield.graph;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface PathRiskAssessmentRepository extends JpaRepository<PathRiskAssessmentEntity, UUID> {
    List<PathRiskAssessmentEntity> findAllBySnapshotIdOrderByPriorityScoreDesc(UUID snapshotId);
    Optional<PathRiskAssessmentEntity> findByPathId(UUID pathId);
}

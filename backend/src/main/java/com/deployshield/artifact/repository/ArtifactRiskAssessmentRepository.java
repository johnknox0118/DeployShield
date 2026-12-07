package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ArtifactRiskAssessmentEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ArtifactRiskAssessmentRepository extends JpaRepository<ArtifactRiskAssessmentEntity, UUID> {
    Optional<ArtifactRiskAssessmentEntity> findFirstByArtifactIdOrderByAssessedAtDesc(UUID artifactId);
    List<ArtifactRiskAssessmentEntity> findAllByArtifactIdOrderByAssessedAtDesc(UUID artifactId);
}

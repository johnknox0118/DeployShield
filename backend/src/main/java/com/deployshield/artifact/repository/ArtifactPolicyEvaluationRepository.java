package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ArtifactPolicyEvaluationEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ArtifactPolicyEvaluationRepository extends JpaRepository<ArtifactPolicyEvaluationEntity, UUID> {
    Optional<ArtifactPolicyEvaluationEntity> findFirstByArtifactIdOrderByEvaluatedAtDesc(UUID artifactId);
    List<ArtifactPolicyEvaluationEntity> findAllByArtifactIdOrderByEvaluatedAtDesc(UUID artifactId);
}

package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ArtifactProvenanceVerificationEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ArtifactProvenanceVerificationRepository extends JpaRepository<ArtifactProvenanceVerificationEntity, UUID> {
    Optional<ArtifactProvenanceVerificationEntity> findFirstByArtifactIdOrderByVerifiedAtDesc(UUID artifactId);
    List<ArtifactProvenanceVerificationEntity> findAllByArtifactIdOrderByVerifiedAtDesc(UUID artifactId);
}

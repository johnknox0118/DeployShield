package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ArtifactSignatureVerificationEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ArtifactSignatureVerificationRepository extends JpaRepository<ArtifactSignatureVerificationEntity, UUID> {
    Optional<ArtifactSignatureVerificationEntity> findFirstByArtifactIdOrderByVerifiedAtDesc(UUID artifactId);
    List<ArtifactSignatureVerificationEntity> findAllByArtifactIdOrderByVerifiedAtDesc(UUID artifactId);
}

package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ArtifactScanJobEntity;
import com.deployshield.artifact.model.ArtifactScanStatus;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ArtifactScanJobRepository extends JpaRepository<ArtifactScanJobEntity, UUID> {
    List<ArtifactScanJobEntity> findAllByArtifactIdOrderByQueuedAtDesc(UUID artifactId);
    Optional<ArtifactScanJobEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    Optional<ArtifactScanJobEntity> findFirstByArtifactIdAndStatusOrderByCompletedAtDesc(UUID artifactId, ArtifactScanStatus status);
    long countByStatusIn(Collection<ArtifactScanStatus> statuses);
}

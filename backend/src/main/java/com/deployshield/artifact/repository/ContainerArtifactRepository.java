package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ContainerArtifactEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ContainerArtifactRepository extends JpaRepository<ContainerArtifactEntity, UUID> {
    List<ContainerArtifactEntity> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
    List<ContainerArtifactEntity> findAllByOrganizationIdAndProjectIdOrderByCreatedAtDesc(UUID organizationId, UUID projectId);
    Optional<ContainerArtifactEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    Optional<ContainerArtifactEntity> findFirstByOrganizationIdAndManifestDigestOrderByCreatedAtDesc(UUID organizationId, String manifestDigest);
}

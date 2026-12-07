package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ArtifactDeploymentAuthorizationEntity;
import com.deployshield.policy.DecisionValidityStatus;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ArtifactDeploymentAuthorizationRepository extends JpaRepository<ArtifactDeploymentAuthorizationEntity, UUID> {
    Optional<ArtifactDeploymentAuthorizationEntity> findFirstByArtifactIdOrderByDecidedAtDesc(UUID artifactId);
    List<ArtifactDeploymentAuthorizationEntity> findAllByArtifactIdOrderByDecidedAtDesc(UUID artifactId);
    List<ArtifactDeploymentAuthorizationEntity> findAllByOrganizationIdAndValidityStatus(UUID organizationId, DecisionValidityStatus validityStatus);
    List<ArtifactDeploymentAuthorizationEntity> findAllByOrganizationIdAndManifestDigestAndEnvironmentOrderByDecidedAtDesc(
            UUID organizationId, String manifestDigest, String environment);
    Optional<ArtifactDeploymentAuthorizationEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
}

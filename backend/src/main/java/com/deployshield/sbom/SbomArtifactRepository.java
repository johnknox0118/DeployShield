package com.deployshield.sbom;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SbomArtifactRepository extends JpaRepository<SbomArtifact, UUID> {

    Optional<SbomArtifact> findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(UUID projectId, UUID organizationId);

    Optional<SbomArtifact> findByScanIdAndOrganizationId(UUID scanId, UUID organizationId);
}

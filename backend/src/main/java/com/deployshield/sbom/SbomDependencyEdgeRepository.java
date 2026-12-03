package com.deployshield.sbom;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SbomDependencyEdgeRepository extends JpaRepository<SbomDependencyEdgeEntity, UUID> {
    List<SbomDependencyEdgeEntity> findAllByScanId(UUID scanId);
    long deleteByScanId(UUID scanId);
}

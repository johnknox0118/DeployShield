package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ArtifactFindingEntity;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ArtifactFindingRepository extends JpaRepository<ArtifactFindingEntity, UUID> {
    List<ArtifactFindingEntity> findAllByArtifactScanIdOrderBySeverityAsc(UUID artifactScanId);
    List<ArtifactFindingEntity> findAllByArtifactIdOrderByCreatedAtDesc(UUID artifactId);
}

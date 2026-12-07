package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ArtifactSbomRecordEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ArtifactSbomRecordRepository extends JpaRepository<ArtifactSbomRecordEntity, UUID> {
    Optional<ArtifactSbomRecordEntity> findFirstByArtifactIdOrderByGeneratedAtDesc(UUID artifactId);
    Optional<ArtifactSbomRecordEntity> findByArtifactScanId(UUID artifactScanId);
    List<ArtifactSbomRecordEntity> findAllByArtifactIdOrderByGeneratedAtDesc(UUID artifactId);
}

package com.deployshield.graph;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface GraphGenerationRunRepository extends JpaRepository<GraphGenerationRunEntity, UUID> {
    List<GraphGenerationRunEntity> findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(UUID projectId, UUID organizationId);
    Optional<GraphGenerationRunEntity> findFirstByProjectIdAndOrganizationIdOrderByCreatedAtDesc(UUID projectId, UUID organizationId);
    boolean existsByProjectIdAndStatus(UUID projectId, String status);
}

package com.deployshield.graph;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SecurityGraphSnapshotRepository extends JpaRepository<SecurityGraphSnapshotEntity, UUID> {
    Optional<SecurityGraphSnapshotEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    Optional<SecurityGraphSnapshotEntity> findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(UUID projectId, UUID organizationId);
    Optional<SecurityGraphSnapshotEntity> findFirstByScanIdAndOrganizationIdOrderByGeneratedAtDesc(UUID scanId, UUID organizationId);
    List<SecurityGraphSnapshotEntity> findAllByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(UUID projectId, UUID organizationId);
    List<SecurityGraphSnapshotEntity> findAllByOrganizationIdOrderByGeneratedAtDesc(UUID organizationId);
}

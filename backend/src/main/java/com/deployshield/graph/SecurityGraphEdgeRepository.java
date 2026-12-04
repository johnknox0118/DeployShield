package com.deployshield.graph;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SecurityGraphEdgeRepository extends JpaRepository<SecurityGraphEdgeEntity, UUID> {
    List<SecurityGraphEdgeEntity> findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(UUID snapshotId);
    Optional<SecurityGraphEdgeEntity> findByIdAndSnapshotIdAndOrganizationId(UUID id, UUID snapshotId, UUID organizationId);
}

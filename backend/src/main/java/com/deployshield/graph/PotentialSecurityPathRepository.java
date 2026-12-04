package com.deployshield.graph;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface PotentialSecurityPathRepository extends JpaRepository<PotentialSecurityPathEntity, UUID> {
    List<PotentialSecurityPathEntity> findAllBySnapshotId(UUID snapshotId);
    Optional<PotentialSecurityPathEntity> findByIdAndSnapshotIdAndOrganizationId(UUID id, UUID snapshotId, UUID organizationId);
}

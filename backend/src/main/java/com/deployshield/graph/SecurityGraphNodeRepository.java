package com.deployshield.graph;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SecurityGraphNodeRepository extends JpaRepository<SecurityGraphNodeEntity, UUID> {
    List<SecurityGraphNodeEntity> findAllBySnapshotIdOrderByNodeTypeAscDisplayLabelAsc(UUID snapshotId);
    Optional<SecurityGraphNodeEntity> findByIdAndSnapshotIdAndOrganizationId(UUID id, UUID snapshotId, UUID organizationId);
}

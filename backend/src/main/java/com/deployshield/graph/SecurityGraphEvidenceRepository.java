package com.deployshield.graph;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SecurityGraphEvidenceRepository extends JpaRepository<SecurityGraphEvidenceEntity, UUID> {
    List<SecurityGraphEvidenceEntity> findAllBySnapshotIdAndNodeId(UUID snapshotId, UUID nodeId);
    List<SecurityGraphEvidenceEntity> findAllBySnapshotIdAndEdgeId(UUID snapshotId, UUID edgeId);
    List<SecurityGraphEvidenceEntity> findAllBySnapshotId(UUID snapshotId);
}

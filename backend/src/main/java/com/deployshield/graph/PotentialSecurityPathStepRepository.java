package com.deployshield.graph;

import java.util.Collection;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface PotentialSecurityPathStepRepository extends JpaRepository<PotentialSecurityPathStepEntity, UUID> {
    List<PotentialSecurityPathStepEntity> findAllByPathIdOrderByStepOrderAsc(UUID pathId);
    List<PotentialSecurityPathStepEntity> findAllByPathIdInOrderByPathIdAscStepOrderAsc(Collection<UUID> pathIds);
}

package com.deployshield.risk;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AssetContextRepository extends JpaRepository<AssetContextEntity, UUID> {
    Optional<AssetContextEntity> findByProjectIdAndOrganizationId(UUID projectId, UUID organizationId);
}

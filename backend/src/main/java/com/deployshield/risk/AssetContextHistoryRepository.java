package com.deployshield.risk;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AssetContextHistoryRepository extends JpaRepository<AssetContextHistoryEntity, UUID> {
    List<AssetContextHistoryEntity> findAllByProjectIdAndOrganizationIdOrderByChangedAtDesc(UUID projectId, UUID organizationId);
}

package com.deployshield.integration;

import com.deployshield.integration.provider.ConnectivityStatus;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface CiIntegrationRepository extends JpaRepository<CiIntegrationEntity, UUID> {
    List<CiIntegrationEntity> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
    List<CiIntegrationEntity> findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(UUID projectId, UUID organizationId);
    Optional<CiIntegrationEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    boolean existsByOrganizationIdAndIntegrationNameIgnoreCase(UUID organizationId, String integrationName);

    @Modifying
    @Query("UPDATE CiIntegrationEntity i SET i.connectivityStatus = :status, i.connectivityNote = :note, i.lastInteractionAt = :now, i.updatedAt = :now WHERE i.id = :id")
    int updateConnectivityState(@Param("id") UUID id, @Param("status") ConnectivityStatus status, @Param("note") String note, @Param("now") Instant now);
}

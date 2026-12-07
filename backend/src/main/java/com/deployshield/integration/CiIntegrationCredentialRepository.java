package com.deployshield.integration;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface CiIntegrationCredentialRepository extends JpaRepository<CiIntegrationCredentialEntity, UUID> {
    List<CiIntegrationCredentialEntity> findAllByIntegrationIdAndOrganizationIdOrderByCreatedAtDesc(UUID integrationId, UUID organizationId);
    Optional<CiIntegrationCredentialEntity> findByIdAndIntegrationIdAndOrganizationId(UUID id, UUID integrationId, UUID organizationId);
    Optional<CiIntegrationCredentialEntity> findByTokenHash(String tokenHash);
    Optional<CiIntegrationCredentialEntity> findByPublicCredentialIdAndOrganizationId(String publicCredentialId, UUID organizationId);

    @Modifying
    @Query("UPDATE CiIntegrationCredentialEntity c SET c.lastUsedAt = :now, c.updatedAt = :now WHERE c.id = :id")
    int touchLastUsedAt(@Param("id") UUID id, @Param("now") Instant now);
}

package com.deployshield.integration;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CiWebhookConfigRepository extends JpaRepository<CiWebhookConfigEntity, UUID> {
    Optional<CiWebhookConfigEntity> findByIntegrationIdAndOrganizationId(UUID integrationId, UUID organizationId);
    Optional<CiWebhookConfigEntity> findByIntegrationId(UUID integrationId);
}

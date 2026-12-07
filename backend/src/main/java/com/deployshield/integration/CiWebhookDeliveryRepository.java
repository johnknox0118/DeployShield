package com.deployshield.integration;

import com.deployshield.integration.provider.WebhookDeliveryStatus;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CiWebhookDeliveryRepository extends JpaRepository<CiWebhookDeliveryEntity, UUID> {
    List<CiWebhookDeliveryEntity> findAllByIntegrationIdAndOrganizationIdOrderByReceivedAtDesc(UUID integrationId, UUID organizationId);
    Optional<CiWebhookDeliveryEntity> findByIntegrationIdAndProviderDeliveryId(UUID integrationId, String providerDeliveryId);
    long countByIntegrationIdAndProcessingStatusInAndReceivedAtAfter(UUID integrationId, List<WebhookDeliveryStatus> statuses, Instant since);
}

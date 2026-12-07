package com.deployshield.integration;

import com.deployshield.integration.provider.WebhookDeliveryStatus;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import java.time.Instant;
import java.util.UUID;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "ci_webhook_deliveries")
public class CiWebhookDeliveryEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "integration_id", nullable = false)
    private UUID integrationId;

    @Column(name = "provider_delivery_id", nullable = false, length = 128)
    private String providerDeliveryId;

    @Column(name = "event_type", nullable = false, length = 64)
    private String eventType;

    @Column(name = "payload_sha256", nullable = false, length = 64)
    private String payloadSha256;

    @Column(name = "repository_identity", length = 255)
    private String repositoryIdentity;

    @Column(name = "git_ref", length = 255)
    private String gitRef;

    @Column(name = "commit_sha", length = 64)
    private String commitSha;

    @Enumerated(EnumType.STRING)
    @Column(name = "processing_status", nullable = false, length = 24)
    private WebhookDeliveryStatus processingStatus;

    @Column(name = "sanitized_reason", length = 400)
    private String sanitizedReason;

    @Column(name = "pipeline_execution_id")
    private UUID pipelineExecutionId;

    @Column(name = "received_at", nullable = false)
    private Instant receivedAt;

    @Transient
    private boolean isNewEntity = true;

    protected CiWebhookDeliveryEntity() { this.isNewEntity = false; }

    public CiWebhookDeliveryEntity(
            UUID organizationId, UUID integrationId, String providerDeliveryId, String eventType,
            String payloadSha256, String repositoryIdentity, String gitRef, String commitSha,
            WebhookDeliveryStatus processingStatus, String sanitizedReason, UUID pipelineExecutionId, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.integrationId = integrationId;
        this.providerDeliveryId = providerDeliveryId;
        this.eventType = eventType;
        this.payloadSha256 = payloadSha256;
        this.repositoryIdentity = repositoryIdentity;
        this.gitRef = gitRef;
        this.commitSha = commitSha;
        this.processingStatus = processingStatus;
        this.sanitizedReason = sanitizedReason;
        this.pipelineExecutionId = pipelineExecutionId;
        this.receivedAt = now != null ? now : Instant.now();
        this.isNewEntity = true;
    }

    @Override
    public UUID getId() { return id; }
    @Override
    public boolean isNew() { return isNewEntity; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getIntegrationId() { return integrationId; }
    public String getProviderDeliveryId() { return providerDeliveryId; }
    public String getEventType() { return eventType; }
    public String getPayloadSha256() { return payloadSha256; }
    public String getRepositoryIdentity() { return repositoryIdentity; }
    public String getGitRef() { return gitRef; }
    public String getCommitSha() { return commitSha; }
    public WebhookDeliveryStatus getProcessingStatus() { return processingStatus; }
    public void setProcessingStatus(WebhookDeliveryStatus processingStatus) { this.processingStatus = processingStatus; this.isNewEntity = false; }
    public String getSanitizedReason() { return sanitizedReason; }
    public void setSanitizedReason(String sanitizedReason) { this.sanitizedReason = sanitizedReason; this.isNewEntity = false; }
    public UUID getPipelineExecutionId() { return pipelineExecutionId; }
    public void setPipelineExecutionId(UUID pipelineExecutionId) { this.pipelineExecutionId = pipelineExecutionId; this.isNewEntity = false; }
    public Instant getReceivedAt() { return receivedAt; }
}

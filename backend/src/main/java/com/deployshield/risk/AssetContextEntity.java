package com.deployshield.risk;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "asset_contexts")
public class AssetContextEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false, unique = true)
    private UUID projectId;

    @Column(name = "environment_tier", length = 24)
    private String environmentTier;

    @Column(name = "business_criticality", length = 24)
    private String businessCriticality;

    @Column(name = "data_sensitivity", length = 24)
    private String dataSensitivity;

    @Column(name = "service_importance", length = 24)
    private String serviceImportance;

    @Column(name = "configured_by_user_id")
    private UUID configuredByUserId;

    @Column(name = "configured_by_email", length = 254)
    private String configuredByEmail;

    @Column(name = "justification", length = 500)
    private String justification;

    @Column(name = "configured_at")
    private Instant configuredAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected AssetContextEntity() {
    }

    public AssetContextEntity(UUID organizationId, UUID projectId) {
        this.organizationId = organizationId;
        this.projectId = projectId;
    }

    @PrePersist
    void prePersist() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = now;
        if (updatedAt == null) updatedAt = now;
    }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public String getEnvironmentTier() { return environmentTier; }
    public void setEnvironmentTier(String environmentTier) { this.environmentTier = environmentTier; }
    public String getBusinessCriticality() { return businessCriticality; }
    public void setBusinessCriticality(String businessCriticality) { this.businessCriticality = businessCriticality; }
    public String getDataSensitivity() { return dataSensitivity; }
    public void setDataSensitivity(String dataSensitivity) { this.dataSensitivity = dataSensitivity; }
    public String getServiceImportance() { return serviceImportance; }
    public void setServiceImportance(String serviceImportance) { this.serviceImportance = serviceImportance; }
    public UUID getConfiguredByUserId() { return configuredByUserId; }
    public void setConfiguredByUserId(UUID configuredByUserId) { this.configuredByUserId = configuredByUserId; }
    public String getConfiguredByEmail() { return configuredByEmail; }
    public void setConfiguredByEmail(String configuredByEmail) { this.configuredByEmail = configuredByEmail; }
    public String getJustification() { return justification; }
    public void setJustification(String justification) { this.justification = justification; }
    public Instant getConfiguredAt() { return configuredAt; }
    public void setConfiguredAt(Instant configuredAt) { this.configuredAt = configuredAt; }
    public void touch() { this.updatedAt = Instant.now(); }
}

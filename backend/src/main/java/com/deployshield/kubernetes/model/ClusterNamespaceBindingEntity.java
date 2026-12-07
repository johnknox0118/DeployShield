package com.deployshield.kubernetes.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "cluster_namespace_bindings")
public class ClusterNamespaceBindingEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "cluster_id", nullable = false)
    private UUID clusterId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "namespace_name", nullable = false, length = 128)
    private String namespaceName;

    @Column(name = "environment", nullable = false, length = 24)
    private String environment;

    @Enumerated(EnumType.STRING)
    @Column(name = "enforcement_override", nullable = false, length = 16)
    private NamespaceEnforcementOverride enforcementOverride = NamespaceEnforcementOverride.INHERIT;

    @Column(name = "created_by_email", nullable = false, length = 254)
    private String createdByEmail;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = now;
        updatedAt = now;
    }

    @PreUpdate
    void onUpdate() { updatedAt = Instant.now(); }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getOrganizationId() { return organizationId; }
    public void setOrganizationId(UUID organizationId) { this.organizationId = organizationId; }
    public UUID getClusterId() { return clusterId; }
    public void setClusterId(UUID clusterId) { this.clusterId = clusterId; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public String getNamespaceName() { return namespaceName; }
    public void setNamespaceName(String namespaceName) { this.namespaceName = namespaceName; }
    public String getEnvironment() { return environment; }
    public void setEnvironment(String environment) { this.environment = environment; }
    public NamespaceEnforcementOverride getEnforcementOverride() { return enforcementOverride; }
    public void setEnforcementOverride(NamespaceEnforcementOverride enforcementOverride) { this.enforcementOverride = enforcementOverride; }
    public String getCreatedByEmail() { return createdByEmail; }
    public void setCreatedByEmail(String createdByEmail) { this.createdByEmail = createdByEmail; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}

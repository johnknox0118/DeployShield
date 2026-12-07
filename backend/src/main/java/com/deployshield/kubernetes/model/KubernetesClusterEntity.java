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
@Table(name = "kubernetes_clusters")
public class KubernetesClusterEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "name", nullable = false, length = 120)
    private String name;

    @Column(name = "cluster_identifier", nullable = false, length = 120)
    private String clusterIdentifier;

    @Column(name = "environment", nullable = false, length = 24)
    private String environment;

    @Enumerated(EnumType.STRING)
    @Column(name = "enforcement_mode", nullable = false, length = 16)
    private ClusterEnforcementMode enforcementMode = ClusterEnforcementMode.ENFORCE;

    @Column(name = "protect_unregistered_namespaces", nullable = false)
    private boolean protectUnregisteredNamespaces = true;

    @Column(name = "excluded_namespaces_json", nullable = false, columnDefinition = "TEXT")
    private String excludedNamespacesJson = "[\"kube-system\",\"kube-public\",\"kube-node-lease\",\"local-path-storage\"]";

    @Column(name = "webhook_token_hash", nullable = false, unique = true, length = 128)
    private String webhookTokenHash;

    @Column(name = "webhook_token_prefix", nullable = false, length = 32)
    private String webhookTokenPrefix;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private ClusterStatus status = ClusterStatus.ACTIVE;

    @Column(name = "fail_policy", nullable = false, length = 16)
    private String failPolicy = "Fail";

    @Column(name = "last_admission_at")
    private Instant lastAdmissionAt;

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
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getClusterIdentifier() { return clusterIdentifier; }
    public void setClusterIdentifier(String clusterIdentifier) { this.clusterIdentifier = clusterIdentifier; }
    public String getEnvironment() { return environment; }
    public void setEnvironment(String environment) { this.environment = environment; }
    public ClusterEnforcementMode getEnforcementMode() { return enforcementMode; }
    public void setEnforcementMode(ClusterEnforcementMode enforcementMode) { this.enforcementMode = enforcementMode; }
    public boolean isProtectUnregisteredNamespaces() { return protectUnregisteredNamespaces; }
    public void setProtectUnregisteredNamespaces(boolean protectUnregisteredNamespaces) { this.protectUnregisteredNamespaces = protectUnregisteredNamespaces; }
    public String getExcludedNamespacesJson() { return excludedNamespacesJson; }
    public void setExcludedNamespacesJson(String excludedNamespacesJson) { this.excludedNamespacesJson = excludedNamespacesJson; }
    public String getWebhookTokenHash() { return webhookTokenHash; }
    public void setWebhookTokenHash(String webhookTokenHash) { this.webhookTokenHash = webhookTokenHash; }
    public String getWebhookTokenPrefix() { return webhookTokenPrefix; }
    public void setWebhookTokenPrefix(String webhookTokenPrefix) { this.webhookTokenPrefix = webhookTokenPrefix; }
    public ClusterStatus getStatus() { return status; }
    public void setStatus(ClusterStatus status) { this.status = status; }
    public String getFailPolicy() { return failPolicy; }
    public void setFailPolicy(String failPolicy) { this.failPolicy = failPolicy; }
    public Instant getLastAdmissionAt() { return lastAdmissionAt; }
    public void setLastAdmissionAt(Instant lastAdmissionAt) { this.lastAdmissionAt = lastAdmissionAt; }
    public String getCreatedByEmail() { return createdByEmail; }
    public void setCreatedByEmail(String createdByEmail) { this.createdByEmail = createdByEmail; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}

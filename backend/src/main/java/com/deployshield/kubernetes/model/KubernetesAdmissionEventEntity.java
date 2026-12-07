package com.deployshield.kubernetes.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "kubernetes_admission_events")
public class KubernetesAdmissionEventEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "cluster_id", nullable = false)
    private UUID clusterId;

    @Column(name = "project_id")
    private UUID projectId;

    @Column(name = "artifact_id")
    private UUID artifactId;

    @Column(name = "authorization_id")
    private UUID authorizationId;

    @Column(name = "admission_uid", nullable = false, length = 128)
    private String admissionUid;

    @Column(name = "operation", nullable = false, length = 32)
    private String operation;

    @Column(name = "resource_kind", nullable = false, length = 64)
    private String resourceKind;

    @Column(name = "namespace_name", nullable = false, length = 128)
    private String namespaceName;

    @Column(name = "resource_name", nullable = false, length = 255)
    private String resourceName;

    @Column(name = "dry_run", nullable = false)
    private boolean dryRun = false;

    @Column(name = "allowed", nullable = false)
    private boolean allowed;

    @Column(name = "enforcement_mode", nullable = false, length = 16)
    private String enforcementMode;

    @Column(name = "decision_outcome", nullable = false, length = 48)
    private String decisionOutcome;

    @Column(name = "latency_ms", nullable = false)
    private long latencyMs;

    @Column(name = "images_inspected_json", nullable = false, columnDefinition = "TEXT")
    private String imagesInspectedJson;

    @Column(name = "denial_reasons_json", nullable = false, columnDefinition = "TEXT")
    private String denialReasonsJson;

    @Column(name = "authorization_status", length = 64)
    private String authorizationStatus;

    @Column(name = "evaluated_at", nullable = false)
    private Instant evaluatedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (evaluatedAt == null) evaluatedAt = now;
        if (createdAt == null) createdAt = now;
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getOrganizationId() { return organizationId; }
    public void setOrganizationId(UUID organizationId) { this.organizationId = organizationId; }
    public UUID getClusterId() { return clusterId; }
    public void setClusterId(UUID clusterId) { this.clusterId = clusterId; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public UUID getArtifactId() { return artifactId; }
    public void setArtifactId(UUID artifactId) { this.artifactId = artifactId; }
    public UUID getAuthorizationId() { return authorizationId; }
    public void setAuthorizationId(UUID authorizationId) { this.authorizationId = authorizationId; }
    public String getAdmissionUid() { return admissionUid; }
    public void setAdmissionUid(String admissionUid) { this.admissionUid = admissionUid; }
    public String getOperation() { return operation; }
    public void setOperation(String operation) { this.operation = operation; }
    public String getResourceKind() { return resourceKind; }
    public void setResourceKind(String resourceKind) { this.resourceKind = resourceKind; }
    public String getNamespaceName() { return namespaceName; }
    public void setNamespaceName(String namespaceName) { this.namespaceName = namespaceName; }
    public String getResourceName() { return resourceName; }
    public void setResourceName(String resourceName) { this.resourceName = resourceName; }
    public boolean isDryRun() { return dryRun; }
    public void setDryRun(boolean dryRun) { this.dryRun = dryRun; }
    public boolean isAllowed() { return allowed; }
    public void setAllowed(boolean allowed) { this.allowed = allowed; }
    public String getEnforcementMode() { return enforcementMode; }
    public void setEnforcementMode(String enforcementMode) { this.enforcementMode = enforcementMode; }
    public String getDecisionOutcome() { return decisionOutcome; }
    public void setDecisionOutcome(String decisionOutcome) { this.decisionOutcome = decisionOutcome; }
    public long getLatencyMs() { return latencyMs; }
    public void setLatencyMs(long latencyMs) { this.latencyMs = latencyMs; }
    public String getImagesInspectedJson() { return imagesInspectedJson; }
    public void setImagesInspectedJson(String imagesInspectedJson) { this.imagesInspectedJson = imagesInspectedJson; }
    public String getDenialReasonsJson() { return denialReasonsJson; }
    public void setDenialReasonsJson(String denialReasonsJson) { this.denialReasonsJson = denialReasonsJson; }
    public String getAuthorizationStatus() { return authorizationStatus; }
    public void setAuthorizationStatus(String authorizationStatus) { this.authorizationStatus = authorizationStatus; }
    public Instant getEvaluatedAt() { return evaluatedAt; }
    public void setEvaluatedAt(Instant evaluatedAt) { this.evaluatedAt = evaluatedAt; }
    public Instant getCreatedAt() { return createdAt; }
}

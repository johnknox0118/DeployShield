package com.deployshield.schedule.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "reassessment_jobs")
public class ReassessmentJobEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id")
    private UUID projectId;

    @Column(name = "trigger_reason", nullable = false, length = 64)
    private String triggerReason;

    @Column(name = "trigger_ref", length = 160)
    private String triggerRef;

    @Column(name = "artifacts_evaluated", nullable = false)
    private int artifactsEvaluated;

    @Column(name = "authorizations_invalidated", nullable = false)
    private int authorizationsInvalidated;

    @Column(name = "notifications_emitted", nullable = false)
    private int notificationsEmitted;

    @Column(name = "status", nullable = false, length = 24)
    private String status = "COMPLETED";

    @Column(name = "summary", nullable = false, columnDefinition = "TEXT")
    private String summary;

    @Column(name = "executed_at", nullable = false)
    private Instant executedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (executedAt == null) executedAt = now;
        if (createdAt == null) createdAt = now;
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getOrganizationId() { return organizationId; }
    public void setOrganizationId(UUID organizationId) { this.organizationId = organizationId; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public String getTriggerReason() { return triggerReason; }
    public void setTriggerReason(String triggerReason) { this.triggerReason = triggerReason; }
    public String getTriggerRef() { return triggerRef; }
    public void setTriggerRef(String triggerRef) { this.triggerRef = triggerRef; }
    public int getArtifactsEvaluated() { return artifactsEvaluated; }
    public void setArtifactsEvaluated(int artifactsEvaluated) { this.artifactsEvaluated = artifactsEvaluated; }
    public int getAuthorizationsInvalidated() { return authorizationsInvalidated; }
    public void setAuthorizationsInvalidated(int authorizationsInvalidated) { this.authorizationsInvalidated = authorizationsInvalidated; }
    public int getNotificationsEmitted() { return notificationsEmitted; }
    public void setNotificationsEmitted(int notificationsEmitted) { this.notificationsEmitted = notificationsEmitted; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getSummary() { return summary; }
    public void setSummary(String summary) { this.summary = summary; }
    public Instant getExecutedAt() { return executedAt; }
    public void setExecutedAt(Instant executedAt) { this.executedAt = executedAt; }
    public Instant getCreatedAt() { return createdAt; }
}

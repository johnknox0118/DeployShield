package com.deployshield.audit;

import com.deployshield.common.BaseEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "audit_events")
public class AuditEvent extends BaseEntity {

    @Column(name = "occurred_at", nullable = false)
    private Instant occurredAt;

    @Column(name = "organization_id")
    private UUID organizationId;

    @Column(name = "actor_user_id")
    private UUID actorUserId;

    @Column(name = "target_resource_id")
    private UUID targetResourceId;

    @Column(name = "actor_email", nullable = false, length = 254)
    private String actorEmail;

    @Column(name = "action", nullable = false, length = 120)
    private String action;

    @Column(name = "resource", nullable = false, length = 180)
    private String resource;

    @Column(name = "project_name", nullable = false, length = 120)
    private String projectName;

    @Enumerated(EnumType.STRING)
    @Column(name = "result", nullable = false, length = 16)
    private AuditResult result;

    @Column(name = "source_ip", length = 64)
    private String sourceIp;

    @Column(name = "correlation_id", length = 64)
    private String correlationId;

    @Column(name = "metadata_json", columnDefinition = "TEXT")
    private String metadataJson;

    protected AuditEvent() {
    }

    public AuditEvent(
            Instant occurredAt,
            UUID organizationId,
            UUID actorUserId,
            UUID targetResourceId,
            String actorEmail,
            String action,
            String resource,
            String projectName,
            AuditResult result,
            String sourceIp,
            String correlationId,
            String metadataJson
    ) {
        this.occurredAt = occurredAt;
        this.organizationId = organizationId;
        this.actorUserId = actorUserId;
        this.targetResourceId = targetResourceId;
        this.actorEmail = actorEmail;
        this.action = action;
        this.resource = resource;
        this.projectName = projectName;
        this.result = result;
        this.sourceIp = sourceIp;
        this.correlationId = correlationId;
        this.metadataJson = metadataJson;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }

    public UUID getOrganizationId() {
        return organizationId;
    }

    public UUID getActorUserId() {
        return actorUserId;
    }

    public UUID getTargetResourceId() {
        return targetResourceId;
    }

    public String getActorEmail() {
        return actorEmail;
    }

    public String getAction() {
        return action;
    }

    public String getResource() {
        return resource;
    }

    public String getProjectName() {
        return projectName;
    }

    public AuditResult getResult() {
        return result;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public String getCorrelationId() {
        return correlationId;
    }

    public String getMetadataJson() {
        return metadataJson;
    }
}

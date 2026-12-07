package com.deployshield.integration;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import java.time.Instant;
import java.util.UUID;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "ci_pipeline_execution_events")
public class CiPipelineExecutionEventEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Column(name = "pipeline_execution_id", nullable = false)
    private UUID pipelineExecutionId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "event_sequence", nullable = false)
    private long eventSequence;

    @Column(name = "event_type", nullable = false, length = 48)
    private String eventType;

    @Column(name = "previous_status", length = 32)
    private String previousStatus;

    @Column(name = "new_status", nullable = false, length = 32)
    private String newStatus;

    @Column(name = "details", length = 400)
    private String details;

    @Column(name = "occurred_at", nullable = false)
    private Instant occurredAt;

    @Transient
    private boolean isNewEntity = true;

    protected CiPipelineExecutionEventEntity() { this.isNewEntity = false; }

    public CiPipelineExecutionEventEntity(
            UUID pipelineExecutionId, UUID organizationId, long eventSequence,
            String eventType, String previousStatus, String newStatus, String details, Instant occurredAt
    ) {
        this.id = UUID.randomUUID();
        this.pipelineExecutionId = pipelineExecutionId;
        this.organizationId = organizationId;
        this.eventSequence = eventSequence;
        this.eventType = eventType;
        this.previousStatus = previousStatus;
        this.newStatus = newStatus;
        this.details = details;
        this.occurredAt = occurredAt != null ? occurredAt : Instant.now();
        this.isNewEntity = true;
    }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNewEntity; }
    public UUID getPipelineExecutionId() { return pipelineExecutionId; }
    public UUID getOrganizationId() { return organizationId; }
    public long getEventSequence() { return eventSequence; }
    public String getEventType() { return eventType; }
    public String getPreviousStatus() { return previousStatus; }
    public String getNewStatus() { return newStatus; }
    public String getDetails() { return details; }
    public Instant getOccurredAt() { return occurredAt; }
}

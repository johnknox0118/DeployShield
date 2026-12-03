package com.deployshield.scanner;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "scan_events")
public class ScanEventEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "scan_id", nullable = false, updatable = false)
    private UUID scanId;

    @Column(name = "organization_id", nullable = false, updatable = false)
    private UUID organizationId;

    @Column(name = "sequence_num", nullable = false, updatable = false)
    private long sequenceNum;

    @Enumerated(EnumType.STRING)
    @Column(name = "event_type", nullable = false, length = 32, updatable = false)
    private ScanEventType eventType;

    @Column(name = "stage", length = 64, updatable = false)
    private String stage;

    @Column(name = "progress", updatable = false)
    private Integer progress;

    @Column(name = "message", length = 400, updatable = false)
    private String message;

    @Column(name = "finding_id", updatable = false)
    private UUID findingId;

    @Column(name = "occurred_at", nullable = false, updatable = false)
    private Instant occurredAt;

    protected ScanEventEntity() {
    }

    public ScanEventEntity(
            UUID scanId,
            UUID organizationId,
            long sequenceNum,
            ScanEventType eventType,
            String stage,
            Integer progress,
            String message,
            UUID findingId,
            Instant occurredAt
    ) {
        this.scanId = scanId;
        this.organizationId = organizationId;
        this.sequenceNum = sequenceNum;
        this.eventType = eventType;
        this.stage = stage;
        this.progress = progress;
        this.message = message;
        this.findingId = findingId;
        this.occurredAt = occurredAt;
    }

    public UUID getId() {
        return id;
    }

    public UUID getScanId() {
        return scanId;
    }

    public UUID getOrganizationId() {
        return organizationId;
    }

    public long getSequenceNum() {
        return sequenceNum;
    }

    public ScanEventType getEventType() {
        return eventType;
    }

    public String getStage() {
        return stage;
    }

    public Integer getProgress() {
        return progress;
    }

    public String getMessage() {
        return message;
    }

    public UUID getFindingId() {
        return findingId;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }
}

package com.deployshield.intelligence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "intelligence_sync_history")
public class IntelligenceSyncHistoryEntity {

    @Id
    private UUID id;

    @Column(name = "provider_key", nullable = false, length = 32)
    private String providerKey;

    @Column(name = "trigger_type", nullable = false, length = 24)
    private String triggerType;

    @Column(name = "status", nullable = false, length = 24)
    private String status;

    @Column(name = "records_updated", nullable = false)
    private int recordsUpdated;

    @Column(name = "duration_ms")
    private Long durationMs;

    @Column(name = "error_message", length = 300)
    private String errorMessage;

    @Column(name = "triggered_by_user_id")
    private UUID triggeredByUserId;

    @Column(name = "started_at", nullable = false)
    private Instant startedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    protected IntelligenceSyncHistoryEntity() {
    }

    public IntelligenceSyncHistoryEntity(
            String providerKey, String triggerType, String status, int recordsUpdated,
            Long durationMs, String errorMessage, UUID triggeredByUserId, Instant startedAt, Instant completedAt
    ) {
        this.providerKey = providerKey;
        this.triggerType = triggerType;
        this.status = status;
        this.recordsUpdated = recordsUpdated;
        this.durationMs = durationMs;
        this.errorMessage = errorMessage;
        this.triggeredByUserId = triggeredByUserId;
        this.startedAt = startedAt;
        this.completedAt = completedAt;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
    }

    public UUID getId() { return id; }
    public String getProviderKey() { return providerKey; }
    public String getTriggerType() { return triggerType; }
    public String getStatus() { return status; }
    public int getRecordsUpdated() { return recordsUpdated; }
    public Long getDurationMs() { return durationMs; }
    public String getErrorMessage() { return errorMessage; }
    public UUID getTriggeredByUserId() { return triggeredByUserId; }
    public Instant getStartedAt() { return startedAt; }
    public Instant getCompletedAt() { return completedAt; }
}

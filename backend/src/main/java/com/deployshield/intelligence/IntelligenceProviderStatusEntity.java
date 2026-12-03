package com.deployshield.intelligence;

import com.deployshield.common.BaseEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "intelligence_provider_status")
public class IntelligenceProviderStatusEntity extends BaseEntity {

    @Column(name = "provider_key", nullable = false, unique = true, length = 32)
    private String providerKey;

    @Column(name = "display_name", nullable = false, length = 80)
    private String displayName;

    @Column(name = "available", nullable = false)
    private boolean available;

    @Column(name = "freshness_status", nullable = false, length = 24)
    private String freshnessStatus;

    @Column(name = "provider_version", length = 64)
    private String providerVersion;

    @Column(name = "last_sync_started_at")
    private Instant lastSyncStartedAt;

    @Column(name = "last_sync_succeeded_at")
    private Instant lastSyncSucceededAt;

    @Column(name = "last_error", length = 300)
    private String lastError;

    @Column(name = "record_count", nullable = false)
    private long recordCount;

    @Column(name = "attribution_notice", length = 300)
    private String attributionNotice;

    protected IntelligenceProviderStatusEntity() {
    }

    public IntelligenceProviderStatusEntity(String providerKey, String displayName, String attributionNotice) {
        this.providerKey = providerKey;
        this.displayName = displayName;
        this.attributionNotice = attributionNotice;
        this.available = false;
        this.freshnessStatus = "UNAVAILABLE";
        this.recordCount = 0L;
    }

    public String getProviderKey() { return providerKey; }
    public String getDisplayName() { return displayName; }
    public boolean isAvailable() { return available; }
    public void setAvailable(boolean available) { this.available = available; }
    public String getFreshnessStatus() { return freshnessStatus; }
    public void setFreshnessStatus(String freshnessStatus) { this.freshnessStatus = freshnessStatus; }
    public String getProviderVersion() { return providerVersion; }
    public void setProviderVersion(String providerVersion) { this.providerVersion = providerVersion; }
    public Instant getLastSyncStartedAt() { return lastSyncStartedAt; }
    public void setLastSyncStartedAt(Instant lastSyncStartedAt) { this.lastSyncStartedAt = lastSyncStartedAt; }
    public Instant getLastSyncSucceededAt() { return lastSyncSucceededAt; }
    public void setLastSyncSucceededAt(Instant lastSyncSucceededAt) { this.lastSyncSucceededAt = lastSyncSucceededAt; }
    public String getLastError() { return lastError; }
    public void setLastError(String lastError) { this.lastError = lastError; }
    public long getRecordCount() { return recordCount; }
    public void setRecordCount(long recordCount) { this.recordCount = recordCount; }
    public String getAttributionNotice() { return attributionNotice; }
}

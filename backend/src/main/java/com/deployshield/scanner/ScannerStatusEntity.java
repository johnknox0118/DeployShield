package com.deployshield.scanner;

import com.deployshield.common.BaseEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "scanner_status")
public class ScannerStatusEntity extends BaseEntity {

    @Column(name = "scanner_key", nullable = false, length = 48, unique = true)
    private String scannerKey;

    @Column(name = "display_name", nullable = false, length = 80)
    private String displayName;

    @Column(name = "available", nullable = false)
    private boolean available;

    @Column(name = "scanner_version", length = 80)
    private String scannerVersion;

    @Column(name = "db_version", length = 120)
    private String dbVersion;

    @Column(name = "db_updated_at")
    private Instant dbUpdatedAt;

    @Column(name = "last_checked_at")
    private Instant lastCheckedAt;

    @Column(name = "last_successful_scan_at")
    private Instant lastSuccessfulScanAt;

    @Column(name = "last_error", length = 300)
    private String lastError;

    protected ScannerStatusEntity() {
    }

    public ScannerStatusEntity(String scannerKey, String displayName) {
        this.scannerKey = scannerKey;
        this.displayName = displayName;
    }

    public String getScannerKey() {
        return scannerKey;
    }

    public String getDisplayName() {
        return displayName;
    }

    public boolean isAvailable() {
        return available;
    }

    public void setAvailable(boolean available) {
        this.available = available;
    }

    public String getScannerVersion() {
        return scannerVersion;
    }

    public void setScannerVersion(String scannerVersion) {
        this.scannerVersion = scannerVersion;
    }

    public String getDbVersion() {
        return dbVersion;
    }

    public void setDbVersion(String dbVersion) {
        this.dbVersion = dbVersion;
    }

    public Instant getDbUpdatedAt() {
        return dbUpdatedAt;
    }

    public void setDbUpdatedAt(Instant dbUpdatedAt) {
        this.dbUpdatedAt = dbUpdatedAt;
    }

    public Instant getLastCheckedAt() {
        return lastCheckedAt;
    }

    public void setLastCheckedAt(Instant lastCheckedAt) {
        this.lastCheckedAt = lastCheckedAt;
    }

    public Instant getLastSuccessfulScanAt() {
        return lastSuccessfulScanAt;
    }

    public void setLastSuccessfulScanAt(Instant lastSuccessfulScanAt) {
        this.lastSuccessfulScanAt = lastSuccessfulScanAt;
    }

    public String getLastError() {
        return lastError;
    }

    public void setLastError(String lastError) {
        this.lastError = lastError;
    }
}

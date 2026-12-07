package com.deployshield.artifact.model;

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
@Table(name = "artifact_scan_jobs")
public class ArtifactScanJobEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "artifact_id", nullable = false)
    private UUID artifactId;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private ArtifactScanStatus status = ArtifactScanStatus.QUEUED;

    @Column(name = "scanner_version", length = 80)
    private String scannerVersion;

    @Column(name = "trivy_db_version", length = 120)
    private String trivyDbVersion;

    @Column(name = "archive_sha256", length = 64)
    private String archiveSha256;

    @Column(name = "finding_count", nullable = false)
    private int findingCount = 0;

    @Column(name = "critical_count", nullable = false)
    private int criticalCount = 0;

    @Column(name = "high_count", nullable = false)
    private int highCount = 0;

    @Column(name = "medium_count", nullable = false)
    private int mediumCount = 0;

    @Column(name = "low_count", nullable = false)
    private int lowCount = 0;

    @Column(name = "secret_count", nullable = false)
    private int secretCount = 0;

    @Column(name = "misconfig_count", nullable = false)
    private int misconfigCount = 0;

    @Column(name = "storage_rel_path", length = 260)
    private String storageRelPath;

    @Column(name = "cancel_requested", nullable = false)
    private boolean cancelRequested = false;

    @Column(name = "error_code", length = 64)
    private String errorCode;

    @Column(name = "error_message", length = 400)
    private String errorMessage;

    @Column(name = "triggered_by_email", nullable = false, length = 254)
    private String triggeredByEmail;

    @Column(name = "queued_at", nullable = false)
    private Instant queuedAt;

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (queuedAt == null) queuedAt = now;
        if (createdAt == null) createdAt = now;
        updatedAt = now;
    }

    @PreUpdate
    void onUpdate() { updatedAt = Instant.now(); }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getOrganizationId() { return organizationId; }
    public void setOrganizationId(UUID organizationId) { this.organizationId = organizationId; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public UUID getArtifactId() { return artifactId; }
    public void setArtifactId(UUID artifactId) { this.artifactId = artifactId; }
    public ArtifactScanStatus getStatus() { return status; }
    public void setStatus(ArtifactScanStatus status) { this.status = status; }
    public String getScannerVersion() { return scannerVersion; }
    public void setScannerVersion(String scannerVersion) { this.scannerVersion = scannerVersion; }
    public String getTrivyDbVersion() { return trivyDbVersion; }
    public void setTrivyDbVersion(String trivyDbVersion) { this.trivyDbVersion = trivyDbVersion; }
    public String getArchiveSha256() { return archiveSha256; }
    public void setArchiveSha256(String archiveSha256) { this.archiveSha256 = archiveSha256; }
    public int getFindingCount() { return findingCount; }
    public void setFindingCount(int findingCount) { this.findingCount = findingCount; }
    public int getCriticalCount() { return criticalCount; }
    public void setCriticalCount(int criticalCount) { this.criticalCount = criticalCount; }
    public int getHighCount() { return highCount; }
    public void setHighCount(int highCount) { this.highCount = highCount; }
    public int getMediumCount() { return mediumCount; }
    public void setMediumCount(int mediumCount) { this.mediumCount = mediumCount; }
    public int getLowCount() { return lowCount; }
    public void setLowCount(int lowCount) { this.lowCount = lowCount; }
    public int getSecretCount() { return secretCount; }
    public void setSecretCount(int secretCount) { this.secretCount = secretCount; }
    public int getMisconfigCount() { return misconfigCount; }
    public void setMisconfigCount(int misconfigCount) { this.misconfigCount = misconfigCount; }
    public String getStorageRelPath() { return storageRelPath; }
    public void setStorageRelPath(String storageRelPath) { this.storageRelPath = storageRelPath; }
    public boolean isCancelRequested() { return cancelRequested; }
    public void setCancelRequested(boolean cancelRequested) { this.cancelRequested = cancelRequested; }
    public String getErrorCode() { return errorCode; }
    public void setErrorCode(String errorCode) { this.errorCode = errorCode; }
    public String getErrorMessage() { return errorMessage; }
    public void setErrorMessage(String errorMessage) { this.errorMessage = errorMessage; }
    public String getTriggeredByEmail() { return triggeredByEmail; }
    public void setTriggeredByEmail(String triggeredByEmail) { this.triggeredByEmail = triggeredByEmail; }
    public Instant getQueuedAt() { return queuedAt; }
    public void setQueuedAt(Instant queuedAt) { this.queuedAt = queuedAt; }
    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant startedAt) { this.startedAt = startedAt; }
    public Instant getCompletedAt() { return completedAt; }
    public void setCompletedAt(Instant completedAt) { this.completedAt = completedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}

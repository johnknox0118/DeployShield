package com.deployshield.scanner;

import com.deployshield.common.BaseEntity;
import com.deployshield.common.Environment;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectSource;
import com.deployshield.user.User;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "scans")
public class Scan extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "organization_id", nullable = false)
    private Organization organization;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "source_id")
    private ProjectSource source;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "triggered_by_user_id", nullable = false)
    private User triggeredBy;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private ScanStatus status = ScanStatus.RUNNING;

    @Enumerated(EnumType.STRING)
    @Column(name = "lifecycle_state", nullable = false, length = 24)
    private ScanLifecycleState lifecycleState = ScanLifecycleState.QUEUED;

    @Enumerated(EnumType.STRING)
    @Column(name = "environment", nullable = false, length = 24)
    private Environment environment;

    @Column(name = "policy_profile", nullable = false, length = 60)
    private String policyProfile;

    @Column(name = "scanners_csv", nullable = false, length = 255)
    private String scannersCsv;

    @Column(name = "current_stage", length = 64)
    private String currentStage;

    @Column(name = "progress_percent", nullable = false)
    private int progressPercent;

    @Column(name = "findings_count", nullable = false)
    private int findingsCount;

    @Column(name = "critical_count", nullable = false)
    private int criticalCount;

    @Column(name = "high_count", nullable = false)
    private int highCount;

    @Column(name = "medium_count", nullable = false)
    private int mediumCount;

    @Column(name = "low_count", nullable = false)
    private int lowCount;

    @Column(name = "info_count", nullable = false)
    private int infoCount;

    @Column(name = "queued_at", nullable = false)
    private Instant queuedAt;

    @Column(name = "started_at", nullable = false)
    private Instant startedAt;

    @Column(name = "execution_started_at")
    private Instant executionStartedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "duration_ms")
    private Long durationMs;

    @Column(name = "version_tag", length = 64)
    private String versionTag;

    @Column(name = "scanner_version", length = 80)
    private String scannerVersion;

    @Column(name = "db_version", length = 120)
    private String dbVersion;

    @Column(name = "db_updated_at")
    private Instant dbUpdatedAt;

    @Column(name = "source_sha256", length = 64)
    private String sourceSha256;

    @Column(name = "error_code", length = 64)
    private String errorCode;

    @Column(name = "error_message", length = 300)
    private String errorMessage;

    @Column(name = "cancel_requested", nullable = false)
    private boolean cancelRequested;

    @Column(name = "heartbeat_at")
    private Instant heartbeatAt;

    protected Scan() {
    }

    public Scan(
            Organization organization,
            Project project,
            ProjectSource source,
            User triggeredBy,
            Environment environment,
            String policyProfile,
            String scannersCsv,
            String sourceSha256
    ) {
        this.organization = organization;
        this.project = project;
        this.source = source;
        this.triggeredBy = triggeredBy;
        this.environment = environment;
        this.policyProfile = policyProfile;
        this.scannersCsv = scannersCsv;
        this.sourceSha256 = sourceSha256;
        Instant now = Instant.now();
        this.queuedAt = now;
        this.startedAt = now;
        this.heartbeatAt = now;
        this.status = ScanStatus.RUNNING;
        this.lifecycleState = ScanLifecycleState.QUEUED;
        this.currentStage = "Queued";
        this.progressPercent = 0;
    }

    public Organization getOrganization() {
        return organization;
    }

    public UUID getOrganizationId() {
        return organization.getId();
    }

    public Project getProject() {
        return project;
    }

    public UUID getProjectId() {
        return project.getId();
    }

    public ProjectSource getSource() {
        return source;
    }

    public UUID getSourceId() {
        return source != null ? source.getId() : null;
    }

    public User getTriggeredBy() {
        return triggeredBy;
    }

    public ScanStatus getStatus() {
        return status;
    }

    public void setStatus(ScanStatus status) {
        this.status = status;
    }

    public ScanLifecycleState getLifecycleState() {
        return lifecycleState;
    }

    public void transitionTo(ScanLifecycleState next) {
        this.lifecycleState = next;
        this.status = next.toContractStatus();
    }

    public Environment getEnvironment() {
        return environment;
    }

    public String getPolicyProfile() {
        return policyProfile;
    }

    public String getScannersCsv() {
        return scannersCsv;
    }

    public String getCurrentStage() {
        return currentStage;
    }

    public void setCurrentStage(String currentStage) {
        this.currentStage = currentStage;
    }

    public int getProgressPercent() {
        return progressPercent;
    }

    public void setProgressPercent(int progressPercent) {
        this.progressPercent = Math.max(0, Math.min(100, progressPercent));
    }

    public int getFindingsCount() {
        return findingsCount;
    }

    public void setFindingsCount(int findingsCount) {
        this.findingsCount = findingsCount;
    }

    public int getCriticalCount() {
        return criticalCount;
    }

    public void setCriticalCount(int criticalCount) {
        this.criticalCount = criticalCount;
    }

    public int getHighCount() {
        return highCount;
    }

    public void setHighCount(int highCount) {
        this.highCount = highCount;
    }

    public int getMediumCount() {
        return mediumCount;
    }

    public void setMediumCount(int mediumCount) {
        this.mediumCount = mediumCount;
    }

    public int getLowCount() {
        return lowCount;
    }

    public void setLowCount(int lowCount) {
        this.lowCount = lowCount;
    }

    public int getInfoCount() {
        return infoCount;
    }

    public void setInfoCount(int infoCount) {
        this.infoCount = infoCount;
    }

    public Instant getQueuedAt() {
        return queuedAt;
    }

    public Instant getStartedAt() {
        return startedAt;
    }

    public Instant getExecutionStartedAt() {
        return executionStartedAt;
    }

    public void setExecutionStartedAt(Instant executionStartedAt) {
        this.executionStartedAt = executionStartedAt;
    }

    public Instant getCompletedAt() {
        return completedAt;
    }

    public void setCompletedAt(Instant completedAt) {
        this.completedAt = completedAt;
    }

    public Long getDurationMs() {
        return durationMs;
    }

    public void setDurationMs(Long durationMs) {
        this.durationMs = durationMs;
    }

    public String getVersionTag() {
        return versionTag;
    }

    public void setVersionTag(String versionTag) {
        this.versionTag = versionTag;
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

    public String getSourceSha256() {
        return sourceSha256;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public void setErrorCode(String errorCode) {
        this.errorCode = errorCode;
    }

    public String getErrorMessage() {
        return errorMessage;
    }

    public void setErrorMessage(String errorMessage) {
        this.errorMessage = errorMessage;
    }

    public boolean isCancelRequested() {
        return cancelRequested;
    }

    public void setCancelRequested(boolean cancelRequested) {
        this.cancelRequested = cancelRequested;
    }

    public Instant getHeartbeatAt() {
        return heartbeatAt;
    }

    public void setHeartbeatAt(Instant heartbeatAt) {
        this.heartbeatAt = heartbeatAt;
    }
}

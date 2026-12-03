package com.deployshield.project;

import com.deployshield.common.BaseEntity;
import com.deployshield.user.User;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

@Entity
@Table(name = "project_sources")
public class ProjectSource extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "created_by_user_id")
    private User createdBy;

    @Enumerated(EnumType.STRING)
    @Column(name = "type", nullable = false, length = 16)
    private SourceType type;

    @Column(name = "label", nullable = false, length = 512)
    private String label;

    @Column(name = "original_filename", length = 255)
    private String originalFilename;

    @Column(name = "repository_url", length = 512)
    private String repositoryUrl;

    @Column(name = "commit_sha", length = 64)
    private String commitSha;

    @Column(name = "size_bytes")
    private Long sizeBytes;

    @Column(name = "extracted_size_bytes", nullable = false)
    private long extractedSizeBytes;

    @Column(name = "file_count", nullable = false)
    private int fileCount;

    @Column(name = "storage_path", length = 512)
    private String storagePath;

    @Column(name = "storage_key", length = 128)
    private String storageKey;

    @Column(name = "sha256_digest", length = 64)
    private String sha256Digest;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private SourceStatus status = SourceStatus.RECEIVED;

    @Enumerated(EnumType.STRING)
    @Column(name = "lifecycle_state", nullable = false, length = 24)
    private SourceLifecycleState lifecycleState = SourceLifecycleState.PENDING;

    @Column(name = "failure_reason", length = 300)
    private String failureReason;

    protected ProjectSource() {
    }

    public ProjectSource(Project project, User createdBy, SourceType type, String label, Long sizeBytes) {
        this.project = project;
        this.createdBy = createdBy;
        this.type = type;
        this.label = label;
        this.sizeBytes = sizeBytes;
        this.status = SourceStatus.RECEIVED;
        this.lifecycleState = SourceLifecycleState.PENDING;
    }

    public Project getProject() {
        return project;
    }

    public User getCreatedBy() {
        return createdBy;
    }

    public SourceType getType() {
        return type;
    }

    public String getLabel() {
        return label;
    }

    public void setLabel(String label) {
        this.label = label;
    }

    public String getOriginalFilename() {
        return originalFilename;
    }

    public void setOriginalFilename(String originalFilename) {
        this.originalFilename = originalFilename;
    }

    public String getRepositoryUrl() {
        return repositoryUrl;
    }

    public void setRepositoryUrl(String repositoryUrl) {
        this.repositoryUrl = repositoryUrl;
    }

    public String getCommitSha() {
        return commitSha;
    }

    public void setCommitSha(String commitSha) {
        this.commitSha = commitSha;
    }

    public Long getSizeBytes() {
        return sizeBytes;
    }

    public void setSizeBytes(Long sizeBytes) {
        this.sizeBytes = sizeBytes;
    }

    public long getExtractedSizeBytes() {
        return extractedSizeBytes;
    }

    public void setExtractedSizeBytes(long extractedSizeBytes) {
        this.extractedSizeBytes = extractedSizeBytes;
    }

    public int getFileCount() {
        return fileCount;
    }

    public void setFileCount(int fileCount) {
        this.fileCount = fileCount;
    }

    public String getStoragePath() {
        return storagePath;
    }

    public void setStoragePath(String storagePath) {
        this.storagePath = storagePath;
    }

    public String getStorageKey() {
        return storageKey;
    }

    public void setStorageKey(String storageKey) {
        this.storageKey = storageKey;
    }

    public String getSha256Digest() {
        return sha256Digest;
    }

    public void setSha256Digest(String sha256Digest) {
        this.sha256Digest = sha256Digest;
    }

    public SourceStatus getStatus() {
        return status;
    }

    public SourceLifecycleState getLifecycleState() {
        return lifecycleState;
    }

    public void setLifecycleState(SourceLifecycleState lifecycleState) {
        this.lifecycleState = lifecycleState;
        this.status = lifecycleState.toContractStatus();
    }

    public String getFailureReason() {
        return failureReason;
    }

    public void setFailureReason(String failureReason) {
        this.failureReason = failureReason;
    }
}

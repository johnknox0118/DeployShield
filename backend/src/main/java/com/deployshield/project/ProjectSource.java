package com.deployshield.project;

import com.deployshield.common.BaseEntity;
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

    @Enumerated(EnumType.STRING)
    @Column(name = "type", nullable = false, length = 16)
    private SourceType type;

    @Column(name = "label", nullable = false, length = 512)
    private String label;

    @Column(name = "size_bytes")
    private Long sizeBytes;

    @Column(name = "storage_path", length = 512)
    private String storagePath;

    @Column(name = "sha256_digest", length = 64)
    private String sha256Digest;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private SourceStatus status = SourceStatus.RECEIVED;

    protected ProjectSource() {
    }

    public ProjectSource(Project project, SourceType type, String label, Long sizeBytes) {
        this.project = project;
        this.type = type;
        this.label = label;
        this.sizeBytes = sizeBytes;
    }

    public Project getProject() {
        return project;
    }

    public SourceType getType() {
        return type;
    }

    public String getLabel() {
        return label;
    }

    public Long getSizeBytes() {
        return sizeBytes;
    }

    public String getStoragePath() {
        return storagePath;
    }

    public String getSha256Digest() {
        return sha256Digest;
    }

    public SourceStatus getStatus() {
        return status;
    }
}

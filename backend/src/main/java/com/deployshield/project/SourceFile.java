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
@Table(name = "source_files")
public class SourceFile extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "source_id", nullable = false)
    private ProjectSource source;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @Column(name = "relative_path", nullable = false, length = 512)
    private String relativePath;

    @Column(name = "file_name", nullable = false, length = 255)
    private String fileName;

    @Column(name = "file_extension", length = 32)
    private String fileExtension;

    @Enumerated(EnumType.STRING)
    @Column(name = "category", nullable = false, length = 48)
    private SourceFileCategory category;

    @Column(name = "size_bytes", nullable = false)
    private long sizeBytes;

    @Column(name = "sha256_digest", nullable = false, length = 64)
    private String sha256Digest;

    protected SourceFile() {
    }

    public SourceFile(
            ProjectSource source,
            Project project,
            String relativePath,
            String fileName,
            String fileExtension,
            SourceFileCategory category,
            long sizeBytes,
            String sha256Digest
    ) {
        this.source = source;
        this.project = project;
        this.relativePath = relativePath;
        this.fileName = fileName;
        this.fileExtension = fileExtension;
        this.category = category;
        this.sizeBytes = sizeBytes;
        this.sha256Digest = sha256Digest;
    }

    public ProjectSource getSource() {
        return source;
    }

    public Project getProject() {
        return project;
    }

    public String getRelativePath() {
        return relativePath;
    }

    public String getFileName() {
        return fileName;
    }

    public String getFileExtension() {
        return fileExtension;
    }

    public SourceFileCategory getCategory() {
        return category;
    }

    public long getSizeBytes() {
        return sizeBytes;
    }

    public String getSha256Digest() {
        return sha256Digest;
    }
}

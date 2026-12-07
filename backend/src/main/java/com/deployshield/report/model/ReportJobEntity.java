package com.deployshield.report.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "report_jobs")
public class ReportJobEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id")
    private UUID projectId;

    @Column(name = "artifact_id")
    private UUID artifactId;

    @Enumerated(EnumType.STRING)
    @Column(name = "report_type", nullable = false, length = 32)
    private ReportJobType reportType;

    @Enumerated(EnumType.STRING)
    @Column(name = "format", nullable = false, length = 16)
    private ReportJobFormat format;

    @Column(name = "status", nullable = false, length = 24)
    private String status = "COMPLETED";

    @Column(name = "title", nullable = false, length = 200)
    private String title;

    @com.fasterxml.jackson.annotation.JsonProperty("name")
    public String getName() {
        return title;
    }

    @Column(name = "filename", nullable = false, length = 200)
    private String filename;

    @Column(name = "content_type", nullable = false, length = 80)
    private String contentType;

    @Column(name = "byte_size", nullable = false)
    private long byteSize;

    @Column(name = "sha256_digest", nullable = false, length = 64)
    private String sha256Digest;

    @Column(name = "storage_key", nullable = false, length = 260)
    private String storageKey;

    @Column(name = "compliance_summary_json", nullable = false, columnDefinition = "TEXT")
    private String complianceSummaryJson;

    @Column(name = "generated_by_email", nullable = false, length = 254)
    private String generatedByEmail;

    @Column(name = "generated_at", nullable = false)
    private Instant generatedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (generatedAt == null) generatedAt = now;
        if (createdAt == null) createdAt = now;
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getOrganizationId() { return organizationId; }
    public void setOrganizationId(UUID organizationId) { this.organizationId = organizationId; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public UUID getArtifactId() { return artifactId; }
    public void setArtifactId(UUID artifactId) { this.artifactId = artifactId; }
    public ReportJobType getReportType() { return reportType; }
    public void setReportType(ReportJobType reportType) { this.reportType = reportType; }
    public ReportJobFormat getFormat() { return format; }
    public void setFormat(ReportJobFormat format) { this.format = format; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getFilename() { return filename; }
    public void setFilename(String filename) { this.filename = filename; }
    public String getContentType() { return contentType; }
    public void setContentType(String contentType) { this.contentType = contentType; }
    public long getByteSize() { return byteSize; }
    public void setByteSize(long byteSize) { this.byteSize = byteSize; }
    public String getSha256Digest() { return sha256Digest; }
    public void setSha256Digest(String sha256Digest) { this.sha256Digest = sha256Digest; }
    public String getStorageKey() { return storageKey; }
    public void setStorageKey(String storageKey) { this.storageKey = storageKey; }
    public String getComplianceSummaryJson() { return complianceSummaryJson; }
    public void setComplianceSummaryJson(String complianceSummaryJson) { this.complianceSummaryJson = complianceSummaryJson; }
    public String getGeneratedByEmail() { return generatedByEmail; }
    public void setGeneratedByEmail(String generatedByEmail) { this.generatedByEmail = generatedByEmail; }
    public Instant getGeneratedAt() { return generatedAt; }
    public void setGeneratedAt(Instant generatedAt) { this.generatedAt = generatedAt; }
    public Instant getCreatedAt() { return createdAt; }
}

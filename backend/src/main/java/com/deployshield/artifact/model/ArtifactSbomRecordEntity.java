package com.deployshield.artifact.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "artifact_sbom_records")
public class ArtifactSbomRecordEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "artifact_id", nullable = false)
    private UUID artifactId;

    @Column(name = "artifact_scan_id", nullable = false, unique = true)
    private UUID artifactScanId;

    @Column(name = "source_scan_id")
    private UUID sourceScanId;

    @Column(name = "format", nullable = false, length = 32)
    private String format = "CYCLONEDX";

    @Column(name = "spec_version", nullable = false, length = 24)
    private String specVersion = "1.6";

    @Column(name = "component_count", nullable = false)
    private int componentCount = 0;

    @Column(name = "sha256_digest", nullable = false, length = 64)
    private String sha256Digest;

    @Column(name = "storage_key", nullable = false, length = 260)
    private String storageKey;

    @Column(name = "components_summary_json", nullable = false, columnDefinition = "TEXT")
    private String componentsSummaryJson;

    @Column(name = "source_diff_json", columnDefinition = "TEXT")
    private String sourceDiffJson;

    @Column(name = "generated_at", nullable = false)
    private Instant generatedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (generatedAt == null) generatedAt = now;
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
    public UUID getArtifactScanId() { return artifactScanId; }
    public void setArtifactScanId(UUID artifactScanId) { this.artifactScanId = artifactScanId; }
    public UUID getSourceScanId() { return sourceScanId; }
    public void setSourceScanId(UUID sourceScanId) { this.sourceScanId = sourceScanId; }
    public String getFormat() { return format; }
    public void setFormat(String format) { this.format = format; }
    public String getSpecVersion() { return specVersion; }
    public void setSpecVersion(String specVersion) { this.specVersion = specVersion; }
    public int getComponentCount() { return componentCount; }
    public void setComponentCount(int componentCount) { this.componentCount = componentCount; }
    public String getSha256Digest() { return sha256Digest; }
    public void setSha256Digest(String sha256Digest) { this.sha256Digest = sha256Digest; }
    public String getStorageKey() { return storageKey; }
    public void setStorageKey(String storageKey) { this.storageKey = storageKey; }
    public String getComponentsSummaryJson() { return componentsSummaryJson; }
    public void setComponentsSummaryJson(String componentsSummaryJson) { this.componentsSummaryJson = componentsSummaryJson; }
    public String getSourceDiffJson() { return sourceDiffJson; }
    public void setSourceDiffJson(String sourceDiffJson) { this.sourceDiffJson = sourceDiffJson; }
    public Instant getGeneratedAt() { return generatedAt; }
    public void setGeneratedAt(Instant generatedAt) { this.generatedAt = generatedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}

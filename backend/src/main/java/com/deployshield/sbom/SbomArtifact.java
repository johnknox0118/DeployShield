package com.deployshield.sbom;

import com.deployshield.common.BaseEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "sbom_artifacts")
public class SbomArtifact extends BaseEntity {

    @Column(name = "organization_id", nullable = false, updatable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false, updatable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false, unique = true, updatable = false)
    private UUID scanId;

    @Column(name = "format", nullable = false, length = 32)
    private String format;

    @Column(name = "spec_version", nullable = false, length = 24)
    private String specVersion;

    @Column(name = "component_count", nullable = false)
    private int componentCount;

    @Column(name = "sha256_digest", nullable = false, length = 64)
    private String sha256Digest;

    @Column(name = "scanner_version", length = 80)
    private String scannerVersion;

    @Column(name = "storage_key", nullable = false, length = 160)
    private String storageKey;

    @Column(name = "generated_at", nullable = false)
    private Instant generatedAt;

    @Column(name = "serial_number", length = 120)
    private String serialNumber;

    @Column(name = "tool_metadata_json", columnDefinition = "TEXT")
    private String toolMetadataJson;

    @Column(name = "dependency_edges_count", nullable = false)
    private int dependencyEdgesCount;

    @Column(name = "incomplete_graph", nullable = false)
    private boolean incompleteGraph;

    @Column(name = "metadata_backfilled_at")
    private Instant metadataBackfilledAt;

    protected SbomArtifact() {
    }

    public SbomArtifact(
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            String format,
            String specVersion,
            int componentCount,
            String sha256Digest,
            String scannerVersion,
            String storageKey,
            Instant generatedAt
    ) {
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.format = format;
        this.specVersion = specVersion;
        this.componentCount = componentCount;
        this.sha256Digest = sha256Digest;
        this.scannerVersion = scannerVersion;
        this.storageKey = storageKey;
        this.generatedAt = generatedAt;
    }

    public UUID getOrganizationId() {
        return organizationId;
    }

    public UUID getProjectId() {
        return projectId;
    }

    public UUID getScanId() {
        return scanId;
    }

    public String getFormat() {
        return format;
    }

    public String getSpecVersion() {
        return specVersion;
    }

    public int getComponentCount() {
        return componentCount;
    }

    public String getSha256Digest() {
        return sha256Digest;
    }

    public String getScannerVersion() {
        return scannerVersion;
    }

    public String getStorageKey() {
        return storageKey;
    }

    public Instant getGeneratedAt() {
        return generatedAt;
    }

    public String getSerialNumber() {
        return serialNumber;
    }

    public void setSerialNumber(String serialNumber) {
        this.serialNumber = serialNumber;
    }

    public String getToolMetadataJson() {
        return toolMetadataJson;
    }

    public void setToolMetadataJson(String toolMetadataJson) {
        this.toolMetadataJson = toolMetadataJson;
    }

    public int getDependencyEdgesCount() {
        return dependencyEdgesCount;
    }

    public void setDependencyEdgesCount(int dependencyEdgesCount) {
        this.dependencyEdgesCount = dependencyEdgesCount;
    }

    public boolean isIncompleteGraph() {
        return incompleteGraph;
    }

    public void setIncompleteGraph(boolean incompleteGraph) {
        this.incompleteGraph = incompleteGraph;
    }

    public Instant getMetadataBackfilledAt() {
        return metadataBackfilledAt;
    }

    public void setMetadataBackfilledAt(Instant metadataBackfilledAt) {
        this.metadataBackfilledAt = metadataBackfilledAt;
    }
}

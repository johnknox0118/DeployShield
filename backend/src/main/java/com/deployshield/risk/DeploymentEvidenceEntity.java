package com.deployshield.risk;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "deployment_evidence")
public class DeploymentEvidenceEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "source_id")
    private UUID sourceId;

    @Column(name = "evidence_domain", nullable = false, length = 24)
    private String evidenceDomain;

    @Column(name = "service_name", length = 180)
    private String serviceName;

    @Column(name = "file_path", nullable = false, length = 512)
    private String filePath;

    @Column(name = "line_start")
    private Integer lineStart;

    @Column(name = "line_end")
    private Integer lineEnd;

    @Column(name = "resource_kind", nullable = false, length = 64)
    private String resourceKind;

    @Column(name = "evidence_key", nullable = false, length = 80)
    private String evidenceKey;

    @Column(name = "evidence_value", nullable = false, length = 255)
    private String evidenceValue;

    @Column(name = "certainty", nullable = false, length = 24)
    private String certainty;

    @Column(name = "normalized_signal", nullable = false, precision = 5, scale = 4)
    private BigDecimal normalizedSignal;

    @Column(name = "summary", nullable = false, length = 400)
    private String summary;

    @Column(name = "extracted_at", nullable = false)
    private Instant extractedAt;

    protected DeploymentEvidenceEntity() {
    }

    public DeploymentEvidenceEntity(
            UUID organizationId, UUID projectId, UUID scanId, UUID sourceId,
            String evidenceDomain, String serviceName, String filePath,
            Integer lineStart, Integer lineEnd, String resourceKind,
            String evidenceKey, String evidenceValue, String certainty,
            BigDecimal normalizedSignal, String summary, Instant extractedAt
    ) {
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.sourceId = sourceId;
        this.evidenceDomain = evidenceDomain;
        this.serviceName = serviceName;
        this.filePath = filePath;
        this.lineStart = lineStart;
        this.lineEnd = lineEnd;
        this.resourceKind = resourceKind;
        this.evidenceKey = evidenceKey;
        this.evidenceValue = evidenceValue;
        this.certainty = certainty;
        this.normalizedSignal = normalizedSignal;
        this.summary = summary;
        this.extractedAt = extractedAt != null ? extractedAt : Instant.now();
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (extractedAt == null) extractedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getScanId() { return scanId; }
    public UUID getSourceId() { return sourceId; }
    public String getEvidenceDomain() { return evidenceDomain; }
    public String getServiceName() { return serviceName; }
    public String getFilePath() { return filePath; }
    public Integer getLineStart() { return lineStart; }
    public Integer getLineEnd() { return lineEnd; }
    public String getResourceKind() { return resourceKind; }
    public String getEvidenceKey() { return evidenceKey; }
    public String getEvidenceValue() { return evidenceValue; }
    public String getCertainty() { return certainty; }
    public BigDecimal getNormalizedSignal() { return normalizedSignal; }
    public String getSummary() { return summary; }
    public Instant getExtractedAt() { return extractedAt; }
}

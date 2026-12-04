package com.deployshield.risk;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "finding_context_correlations")
public class FindingContextCorrelationEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "finding_id", nullable = false)
    private UUID findingId;

    @Column(name = "sbom_component_id")
    private UUID sbomComponentId;

    @Column(name = "service_name", length = 180)
    private String serviceName;

    @Column(name = "deployment_evidence_id")
    private UUID deploymentEvidenceId;

    @Column(name = "correlation_method", nullable = false, length = 40)
    private String correlationMethod;

    @Column(name = "confidence", nullable = false, length = 24)
    private String confidence;

    @Column(name = "rationale", nullable = false, length = 400)
    private String rationale;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected FindingContextCorrelationEntity() {
    }

    public FindingContextCorrelationEntity(
            UUID organizationId, UUID projectId, UUID scanId, UUID findingId,
            UUID sbomComponentId, String serviceName, UUID deploymentEvidenceId,
            String correlationMethod, String confidence, String rationale
    ) {
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.findingId = findingId;
        this.sbomComponentId = sbomComponentId;
        this.serviceName = serviceName;
        this.deploymentEvidenceId = deploymentEvidenceId;
        this.correlationMethod = correlationMethod;
        this.confidence = confidence;
        this.rationale = rationale;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getFindingId() { return findingId; }
    public UUID getSbomComponentId() { return sbomComponentId; }
    public String getServiceName() { return serviceName; }
    public UUID getDeploymentEvidenceId() { return deploymentEvidenceId; }
    public String getCorrelationMethod() { return correlationMethod; }
    public String getConfidence() { return confidence; }
    public String getRationale() { return rationale; }
    public Instant getCreatedAt() { return createdAt; }
}

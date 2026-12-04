package com.deployshield.graph;

import com.deployshield.risk.RiskEvidenceState;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PostLoad;
import jakarta.persistence.PostPersist;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import org.springframework.data.domain.Persistable;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "security_graph_nodes")
public class SecurityGraphNodeEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "snapshot_id", nullable = false)
    private UUID snapshotId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "stable_key", nullable = false, length = 255)
    private String stableKey;

    @Enumerated(EnumType.STRING)
    @Column(name = "node_type", nullable = false, length = 40)
    private GraphNodeType nodeType;

    @Column(name = "display_label", nullable = false, length = 255)
    private String displayLabel;

    @Column(name = "source_reference", length = 512)
    private String sourceReference;

    @Enumerated(EnumType.STRING)
    @Column(name = "evidence_state", nullable = false, length = 24)
    private RiskEvidenceState evidenceState;

    @Column(name = "risk_level", nullable = false, length = 24)
    private String riskLevel;

    @Column(name = "finding_id")
    private UUID findingId;

    @Column(name = "assessment_id")
    private UUID assessmentId;

    @Column(name = "original_severity", length = 24)
    private String originalSeverity;

    @Column(name = "contextual_risk_score", precision = 5, scale = 2)
    private BigDecimal contextualRiskScore;

    @Column(name = "lower_bound_score", precision = 5, scale = 2)
    private BigDecimal lowerBoundScore;

    @Column(name = "upper_bound_score", precision = 5, scale = 2)
    private BigDecimal upperBoundScore;

    @Column(name = "evidence_coverage_percent", precision = 5, scale = 2)
    private BigDecimal evidenceCoveragePercent;

    @Column(name = "profile_version_label", length = 40)
    private String profileVersionLabel;

    @Column(name = "dcrs_algorithm_version", length = 32)
    private String dcrsAlgorithmVersion;

    @Column(name = "assessed_at")
    private Instant assessedAt;

    @Column(name = "metadata_json", columnDefinition = "TEXT")
    private String metadataJson;

    protected SecurityGraphNodeEntity() {
    }

    public SecurityGraphNodeEntity(
            UUID snapshotId,
            UUID organizationId,
            UUID projectId,
            String stableKey,
            GraphNodeType nodeType,
            String displayLabel,
            String sourceReference,
            RiskEvidenceState evidenceState,
            String riskLevel,
            UUID findingId,
            UUID assessmentId,
            String originalSeverity,
            BigDecimal contextualRiskScore,
            BigDecimal lowerBoundScore,
            BigDecimal upperBoundScore,
            BigDecimal evidenceCoveragePercent,
            String profileVersionLabel,
            String dcrsAlgorithmVersion,
            Instant assessedAt,
            String metadataJson
    ) {
        this.snapshotId = snapshotId;
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.stableKey = stableKey;
        this.nodeType = nodeType;
        this.displayLabel = displayLabel;
        this.sourceReference = sourceReference;
        this.evidenceState = evidenceState;
        this.riskLevel = riskLevel;
        this.findingId = findingId;
        this.assessmentId = assessmentId;
        this.originalSeverity = originalSeverity;
        this.contextualRiskScore = contextualRiskScore;
        this.lowerBoundScore = lowerBoundScore;
        this.upperBoundScore = upperBoundScore;
        this.evidenceCoveragePercent = evidenceCoveragePercent;
        this.profileVersionLabel = profileVersionLabel;
        this.dcrsAlgorithmVersion = dcrsAlgorithmVersion;
        this.assessedAt = assessedAt;
        this.metadataJson = metadataJson;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
    }

    @PostPersist
    @PostLoad
    void markNotNew() {
        this.isNew = false;
    }

    @Override
    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    @Override
    public boolean isNew() { return isNew || id == null; }
    public UUID getSnapshotId() { return snapshotId; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public String getStableKey() { return stableKey; }
    public GraphNodeType getNodeType() { return nodeType; }
    public String getDisplayLabel() { return displayLabel; }
    public String getSourceReference() { return sourceReference; }
    public RiskEvidenceState getEvidenceState() { return evidenceState; }
    public String getRiskLevel() { return riskLevel; }
    public void setRiskLevel(String riskLevel) { this.riskLevel = riskLevel; }
    public UUID getFindingId() { return findingId; }
    public UUID getAssessmentId() { return assessmentId; }
    public String getOriginalSeverity() { return originalSeverity; }
    public BigDecimal getContextualRiskScore() { return contextualRiskScore; }
    public BigDecimal getLowerBoundScore() { return lowerBoundScore; }
    public BigDecimal getUpperBoundScore() { return upperBoundScore; }
    public BigDecimal getEvidenceCoveragePercent() { return evidenceCoveragePercent; }
    public String getProfileVersionLabel() { return profileVersionLabel; }
    public String getDcrsAlgorithmVersion() { return dcrsAlgorithmVersion; }
    public Instant getAssessedAt() { return assessedAt; }
    public String getMetadataJson() { return metadataJson; }
}

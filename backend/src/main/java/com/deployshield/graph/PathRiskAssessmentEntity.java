package com.deployshield.graph;

import com.deployshield.risk.RiskClassification;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.util.UUID;

@Entity
@Table(name = "path_risk_assessments")
public class PathRiskAssessmentEntity {

    @Id
    private UUID id;

    @Column(name = "path_id", nullable = false, unique = true)
    private UUID pathId;

    @Column(name = "snapshot_id", nullable = false)
    private UUID snapshotId;

    @Column(name = "algorithm_version", nullable = false, length = 32)
    private String algorithmVersion;

    @Column(name = "priority_score", nullable = false, precision = 5, scale = 2)
    private BigDecimal priorityScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "priority_tier", nullable = false, length = 24)
    private RiskClassification priorityTier;

    @Column(name = "max_unique_finding_dcrs", precision = 5, scale = 2)
    private BigDecimal maxUniqueFindingDcrs;

    @Column(name = "unique_finding_count", nullable = false)
    private int uniqueFindingCount;

    @Column(name = "kev_finding_count", nullable = false)
    private int kevFindingCount;

    @Column(name = "has_exposure_evidence", nullable = false)
    private boolean hasExposureEvidence;

    @Column(name = "has_privilege_evidence", nullable = false)
    private boolean hasPrivilegeEvidence;

    @Column(name = "asset_criticality_tier", length = 32)
    private String assetCriticalityTier;

    @Column(name = "relationship_coverage_percent", nullable = false, precision = 5, scale = 2)
    private BigDecimal relationshipCoveragePercent;

    @Column(name = "tie_break_key", nullable = false, length = 160)
    private String tieBreakKey;

    @Column(name = "priority_rationale", nullable = false, columnDefinition = "TEXT")
    private String priorityRationale;

    protected PathRiskAssessmentEntity() {
    }

    public PathRiskAssessmentEntity(
            UUID pathId,
            UUID snapshotId,
            String algorithmVersion,
            BigDecimal priorityScore,
            RiskClassification priorityTier,
            BigDecimal maxUniqueFindingDcrs,
            int uniqueFindingCount,
            int kevFindingCount,
            boolean hasExposureEvidence,
            boolean hasPrivilegeEvidence,
            String assetCriticalityTier,
            BigDecimal relationshipCoveragePercent,
            String tieBreakKey,
            String priorityRationale
    ) {
        this.pathId = pathId;
        this.snapshotId = snapshotId;
        this.algorithmVersion = algorithmVersion;
        this.priorityScore = priorityScore;
        this.priorityTier = priorityTier;
        this.maxUniqueFindingDcrs = maxUniqueFindingDcrs;
        this.uniqueFindingCount = uniqueFindingCount;
        this.kevFindingCount = kevFindingCount;
        this.hasExposureEvidence = hasExposureEvidence;
        this.hasPrivilegeEvidence = hasPrivilegeEvidence;
        this.assetCriticalityTier = assetCriticalityTier;
        this.relationshipCoveragePercent = relationshipCoveragePercent;
        this.tieBreakKey = tieBreakKey;
        this.priorityRationale = priorityRationale;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
    }

    public UUID getId() { return id; }
    public UUID getPathId() { return pathId; }
    public UUID getSnapshotId() { return snapshotId; }
    public String getAlgorithmVersion() { return algorithmVersion; }
    public BigDecimal getPriorityScore() { return priorityScore; }
    public RiskClassification getPriorityTier() { return priorityTier; }
    public BigDecimal getMaxUniqueFindingDcrs() { return maxUniqueFindingDcrs; }
    public int getUniqueFindingCount() { return uniqueFindingCount; }
    public int getKevFindingCount() { return kevFindingCount; }
    public boolean isHasExposureEvidence() { return hasExposureEvidence; }
    public boolean isHasPrivilegeEvidence() { return hasPrivilegeEvidence; }
    public String getAssetCriticalityTier() { return assetCriticalityTier; }
    public BigDecimal getRelationshipCoveragePercent() { return relationshipCoveragePercent; }
    public String getTieBreakKey() { return tieBreakKey; }
    public String getPriorityRationale() { return priorityRationale; }
}

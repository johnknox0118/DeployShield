package com.deployshield.risk;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "finding_risk_assessments")
public class FindingRiskAssessmentEntity {

    @Id
    private UUID id;

    @Column(name = "run_id", nullable = false)
    private UUID runId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "finding_id", nullable = false)
    private UUID findingId;

    @Column(name = "algorithm_version", nullable = false, length = 32)
    private String algorithmVersion;

    @Column(name = "profile_version_label", nullable = false, length = 40)
    private String profileVersionLabel;

    @Column(name = "intel_snapshot_at")
    private Instant intelSnapshotAt;

    @Column(name = "evidence_timestamp", nullable = false)
    private Instant evidenceTimestamp;

    @Column(name = "assessed_at", nullable = false)
    private Instant assessedAt;

    @Column(name = "original_severity", nullable = false, length = 24)
    private String originalSeverity;

    @Column(name = "finding_category", nullable = false, length = 32)
    private String findingCategory;

    @Column(name = "contextual_risk_score", precision = 5, scale = 2)
    private BigDecimal contextualRiskScore;

    @Column(name = "lower_bound_score", nullable = false, precision = 5, scale = 2)
    private BigDecimal lowerBoundScore;

    @Column(name = "upper_bound_score", nullable = false, precision = 5, scale = 2)
    private BigDecimal upperBoundScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_classification", nullable = false, length = 24)
    private RiskClassification riskClassification;

    @Column(name = "uncertainty_band_span", length = 80)
    private String uncertaintyBandSpan;

    @Column(name = "evidence_coverage_percent", nullable = false, precision = 5, scale = 2)
    private BigDecimal evidenceCoveragePercent;

    @Column(name = "insufficient_context", nullable = false)
    private boolean insufficientContext;

    @Column(name = "kev_listed", nullable = false)
    private boolean kevListed;

    @Column(name = "epss_probability", precision = 10, scale = 9)
    private BigDecimal epssProbability;

    @Column(name = "asset_criticality_score", precision = 5, scale = 4)
    private BigDecimal assetCriticalityScore;

    @Column(name = "factor_contributions_json", nullable = false, columnDefinition = "TEXT")
    private String factorContributionsJson;

    @Column(name = "missing_factors_json", columnDefinition = "TEXT")
    private String missingFactorsJson;

    @Column(name = "stale_factors_json", columnDefinition = "TEXT")
    private String staleFactorsJson;

    @Column(name = "conflicting_factors_json", columnDefinition = "TEXT")
    private String conflictingFactorsJson;

    @Column(name = "inapplicable_factors_json", columnDefinition = "TEXT")
    private String inapplicableFactorsJson;

    @Column(name = "explanation", nullable = false, columnDefinition = "TEXT")
    private String explanation;

    protected FindingRiskAssessmentEntity() {
    }

    public FindingRiskAssessmentEntity(
            UUID runId, UUID organizationId, UUID projectId, UUID scanId, UUID findingId,
            String algorithmVersion, String profileVersionLabel, Instant intelSnapshotAt,
            Instant evidenceTimestamp, Instant assessedAt, String originalSeverity, String findingCategory,
            BigDecimal contextualRiskScore, BigDecimal lowerBoundScore, BigDecimal upperBoundScore,
            RiskClassification riskClassification, String uncertaintyBandSpan,
            BigDecimal evidenceCoveragePercent, boolean insufficientContext,
            boolean kevListed, BigDecimal epssProbability, BigDecimal assetCriticalityScore,
            String factorContributionsJson, String missingFactorsJson, String staleFactorsJson,
            String conflictingFactorsJson, String inapplicableFactorsJson, String explanation
    ) {
        this.runId = runId;
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.findingId = findingId;
        this.algorithmVersion = algorithmVersion;
        this.profileVersionLabel = profileVersionLabel;
        this.intelSnapshotAt = intelSnapshotAt;
        this.evidenceTimestamp = evidenceTimestamp;
        this.assessedAt = assessedAt;
        this.originalSeverity = originalSeverity;
        this.findingCategory = findingCategory;
        this.contextualRiskScore = contextualRiskScore;
        this.lowerBoundScore = lowerBoundScore;
        this.upperBoundScore = upperBoundScore;
        this.riskClassification = riskClassification;
        this.uncertaintyBandSpan = uncertaintyBandSpan;
        this.evidenceCoveragePercent = evidenceCoveragePercent;
        this.insufficientContext = insufficientContext;
        this.kevListed = kevListed;
        this.epssProbability = epssProbability;
        this.assetCriticalityScore = assetCriticalityScore;
        this.factorContributionsJson = factorContributionsJson;
        this.missingFactorsJson = missingFactorsJson;
        this.staleFactorsJson = staleFactorsJson;
        this.conflictingFactorsJson = conflictingFactorsJson;
        this.inapplicableFactorsJson = inapplicableFactorsJson;
        this.explanation = explanation;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
    }

    public UUID getId() { return id; }
    public UUID getRunId() { return runId; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getScanId() { return scanId; }
    public UUID getFindingId() { return findingId; }
    public String getAlgorithmVersion() { return algorithmVersion; }
    public String getProfileVersionLabel() { return profileVersionLabel; }
    public Instant getIntelSnapshotAt() { return intelSnapshotAt; }
    public Instant getEvidenceTimestamp() { return evidenceTimestamp; }
    public Instant getAssessedAt() { return assessedAt; }
    public String getOriginalSeverity() { return originalSeverity; }
    public String getFindingCategory() { return findingCategory; }
    public BigDecimal getContextualRiskScore() { return contextualRiskScore; }
    public BigDecimal getLowerBoundScore() { return lowerBoundScore; }
    public BigDecimal getUpperBoundScore() { return upperBoundScore; }
    public RiskClassification getRiskClassification() { return riskClassification; }
    public String getUncertaintyBandSpan() { return uncertaintyBandSpan; }
    public BigDecimal getEvidenceCoveragePercent() { return evidenceCoveragePercent; }
    public boolean isInsufficientContext() { return insufficientContext; }
    public boolean isKevListed() { return kevListed; }
    public BigDecimal getEpssProbability() { return epssProbability; }
    public BigDecimal getAssetCriticalityScore() { return assetCriticalityScore; }
    public String getFactorContributionsJson() { return factorContributionsJson; }
    public String getMissingFactorsJson() { return missingFactorsJson; }
    public String getStaleFactorsJson() { return staleFactorsJson; }
    public String getConflictingFactorsJson() { return conflictingFactorsJson; }
    public String getInapplicableFactorsJson() { return inapplicableFactorsJson; }
    public String getExplanation() { return explanation; }
}

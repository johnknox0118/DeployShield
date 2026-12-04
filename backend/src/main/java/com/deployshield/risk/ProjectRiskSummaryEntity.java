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
@Table(name = "project_risk_summaries")
public class ProjectRiskSummaryEntity {

    @Id
    private UUID id;

    @Column(name = "run_id", nullable = false, unique = true)
    private UUID runId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "project_risk_index", precision = 5, scale = 2)
    private BigDecimal projectRiskIndex;

    @Column(name = "highest_finding_score", precision = 5, scale = 2)
    private BigDecimal highestFindingScore;

    @Column(name = "critical_count", nullable = false)
    private int criticalCount;

    @Column(name = "high_count", nullable = false)
    private int highCount;

    @Column(name = "medium_count", nullable = false)
    private int mediumCount;

    @Column(name = "low_count", nullable = false)
    private int lowCount;

    @Column(name = "minimal_count", nullable = false)
    private int minimalCount;

    @Column(name = "insufficient_context_count", nullable = false)
    private int insufficientContextCount;

    @Column(name = "accepted_excluded_count", nullable = false)
    private int acceptedExcludedCount;

    @Column(name = "false_positive_excluded_count", nullable = false)
    private int falsePositiveExcludedCount;

    @Column(name = "duplicate_group_count", nullable = false)
    private int duplicateGroupCount;

    @Column(name = "average_evidence_coverage", nullable = false, precision = 5, scale = 2)
    private BigDecimal averageEvidenceCoverage;

    @Column(name = "kev_listed_count", nullable = false)
    private int kevListedCount;

    @Column(name = "assessed_at", nullable = false)
    private Instant assessedAt;

    protected ProjectRiskSummaryEntity() {
    }

    public ProjectRiskSummaryEntity(
            UUID runId, UUID organizationId, UUID projectId, UUID scanId,
            BigDecimal projectRiskIndex, BigDecimal highestFindingScore,
            int criticalCount, int highCount, int mediumCount, int lowCount, int minimalCount,
            int insufficientContextCount, int acceptedExcludedCount, int falsePositiveExcludedCount,
            int duplicateGroupCount, BigDecimal averageEvidenceCoverage, int kevListedCount, Instant assessedAt
    ) {
        this.runId = runId;
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.projectRiskIndex = projectRiskIndex;
        this.highestFindingScore = highestFindingScore;
        this.criticalCount = criticalCount;
        this.highCount = highCount;
        this.mediumCount = mediumCount;
        this.lowCount = lowCount;
        this.minimalCount = minimalCount;
        this.insufficientContextCount = insufficientContextCount;
        this.acceptedExcludedCount = acceptedExcludedCount;
        this.falsePositiveExcludedCount = falsePositiveExcludedCount;
        this.duplicateGroupCount = duplicateGroupCount;
        this.averageEvidenceCoverage = averageEvidenceCoverage;
        this.kevListedCount = kevListedCount;
        this.assessedAt = assessedAt;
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
    public BigDecimal getProjectRiskIndex() { return projectRiskIndex; }
    public BigDecimal getHighestFindingScore() { return highestFindingScore; }
    public int getCriticalCount() { return criticalCount; }
    public int getHighCount() { return highCount; }
    public int getMediumCount() { return mediumCount; }
    public int getLowCount() { return lowCount; }
    public int getMinimalCount() { return minimalCount; }
    public int getInsufficientContextCount() { return insufficientContextCount; }
    public int getAcceptedExcludedCount() { return acceptedExcludedCount; }
    public int getFalsePositiveExcludedCount() { return falsePositiveExcludedCount; }
    public int getDuplicateGroupCount() { return duplicateGroupCount; }
    public BigDecimal getAverageEvidenceCoverage() { return averageEvidenceCoverage; }
    public int getKevListedCount() { return kevListedCount; }
    public Instant getAssessedAt() { return assessedAt; }
}

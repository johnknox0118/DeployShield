package com.deployshield.remediation;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PostLoad;
import jakarta.persistence.PostPersist;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "remediation_simulations")
public class RemediationSimulationEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "baseline_scan_id", nullable = false)
    private UUID baselineScanId;

    @Column(name = "baseline_risk_run_id")
    private UUID baselineRiskRunId;

    @Column(name = "baseline_graph_snapshot_id")
    private UUID baselineGraphSnapshotId;

    @Column(name = "name", nullable = false, length = 200)
    private String name;

    @Column(name = "simulation_algorithm_version", nullable = false, length = 32)
    private String simulationAlgorithmVersion;

    @Column(name = "dcrs_algorithm_version", nullable = false, length = 32)
    private String dcrsAlgorithmVersion;

    @Column(name = "stale_baseline", nullable = false)
    private boolean staleBaseline;

    @Column(name = "status", nullable = false, length = 24)
    private String status;

    @Column(name = "baseline_risk_index", precision = 5, scale = 2)
    private BigDecimal baselineRiskIndex;

    @Column(name = "projected_risk_index", precision = 5, scale = 2)
    private BigDecimal projectedRiskIndex;

    @Column(name = "delta_risk", precision = 6, scale = 2)
    private BigDecimal deltaRisk;

    @Column(name = "relative_reduction_percent", precision = 7, scale = 2)
    private BigDecimal relativeReductionPercent;

    @Column(name = "baseline_lower_bound", precision = 5, scale = 2)
    private BigDecimal baselineLowerBound;

    @Column(name = "baseline_upper_bound", precision = 5, scale = 2)
    private BigDecimal baselineUpperBound;

    @Column(name = "projected_lower_bound", precision = 5, scale = 2)
    private BigDecimal projectedLowerBound;

    @Column(name = "projected_upper_bound", precision = 5, scale = 2)
    private BigDecimal projectedUpperBound;

    @Column(name = "lower_reduction", precision = 6, scale = 2)
    private BigDecimal lowerReduction;

    @Column(name = "upper_reduction", precision = 6, scale = 2)
    private BigDecimal upperReduction;

    @Column(name = "baseline_evidence_coverage", nullable = false, precision = 5, scale = 2)
    private BigDecimal baselineEvidenceCoverage;

    @Column(name = "projected_evidence_coverage", nullable = false, precision = 5, scale = 2)
    private BigDecimal projectedEvidenceCoverage;

    @Column(name = "baseline_path_count", nullable = false)
    private int baselinePathCount;

    @Column(name = "projected_path_count", nullable = false)
    private int projectedPathCount;

    @Column(name = "baseline_max_path_priority", precision = 5, scale = 2)
    private BigDecimal baselineMaxPathPriority;

    @Column(name = "projected_max_path_priority", precision = 5, scale = 2)
    private BigDecimal projectedMaxPathPriority;

    @Column(name = "graph_scope_compatible", nullable = false)
    private boolean graphScopeCompatible;

    @Column(name = "changed_relationships_json", columnDefinition = "TEXT")
    private String changedRelationshipsJson;

    @Column(name = "conflicts_detected_json", columnDefinition = "TEXT")
    private String conflictsDetectedJson;

    @Column(name = "assumptions_json", columnDefinition = "TEXT")
    private String assumptionsJson;

    @Column(name = "limitations_json", columnDefinition = "TEXT")
    private String limitationsJson;

    @Column(name = "explanation", nullable = false, columnDefinition = "TEXT")
    private String explanation;

    @Column(name = "created_by_user_id")
    private UUID createdByUserId;

    @Column(name = "created_by_email", length = 254)
    private String createdByEmail;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected RemediationSimulationEntity() {
    }

    public RemediationSimulationEntity(
            UUID id, UUID organizationId, UUID projectId, UUID baselineScanId,
            UUID baselineRiskRunId, UUID baselineGraphSnapshotId, String name,
            String simulationAlgorithmVersion, String dcrsAlgorithmVersion,
            boolean staleBaseline, String status, BigDecimal baselineRiskIndex,
            BigDecimal projectedRiskIndex, BigDecimal deltaRisk, BigDecimal relativeReductionPercent,
            BigDecimal baselineLowerBound, BigDecimal baselineUpperBound,
            BigDecimal projectedLowerBound, BigDecimal projectedUpperBound,
            BigDecimal lowerReduction, BigDecimal upperReduction,
            BigDecimal baselineEvidenceCoverage, BigDecimal projectedEvidenceCoverage,
            int baselinePathCount, int projectedPathCount,
            BigDecimal baselineMaxPathPriority, BigDecimal projectedMaxPathPriority,
            boolean graphScopeCompatible, String changedRelationshipsJson, String conflictsDetectedJson,
            String assumptionsJson, String limitationsJson, String explanation,
            UUID createdByUserId, String createdByEmail, Instant createdAt
    ) {
        this.id = id != null ? id : UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.baselineScanId = baselineScanId;
        this.baselineRiskRunId = baselineRiskRunId;
        this.baselineGraphSnapshotId = baselineGraphSnapshotId;
        this.name = name;
        this.simulationAlgorithmVersion = simulationAlgorithmVersion;
        this.dcrsAlgorithmVersion = dcrsAlgorithmVersion;
        this.staleBaseline = staleBaseline;
        this.status = status;
        this.baselineRiskIndex = baselineRiskIndex;
        this.projectedRiskIndex = projectedRiskIndex;
        this.deltaRisk = deltaRisk;
        this.relativeReductionPercent = relativeReductionPercent;
        this.baselineLowerBound = baselineLowerBound;
        this.baselineUpperBound = baselineUpperBound;
        this.projectedLowerBound = projectedLowerBound;
        this.projectedUpperBound = projectedUpperBound;
        this.lowerReduction = lowerReduction;
        this.upperReduction = upperReduction;
        this.baselineEvidenceCoverage = baselineEvidenceCoverage;
        this.projectedEvidenceCoverage = projectedEvidenceCoverage;
        this.baselinePathCount = baselinePathCount;
        this.projectedPathCount = projectedPathCount;
        this.baselineMaxPathPriority = baselineMaxPathPriority;
        this.projectedMaxPathPriority = projectedMaxPathPriority;
        this.graphScopeCompatible = graphScopeCompatible;
        this.changedRelationshipsJson = changedRelationshipsJson;
        this.conflictsDetectedJson = conflictsDetectedJson;
        this.assumptionsJson = assumptionsJson;
        this.limitationsJson = limitationsJson;
        this.explanation = explanation;
        this.createdByUserId = createdByUserId;
        this.createdByEmail = createdByEmail;
        this.createdAt = createdAt != null ? createdAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (createdAt == null) createdAt = Instant.now(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getBaselineScanId() { return baselineScanId; }
    public UUID getBaselineRiskRunId() { return baselineRiskRunId; }
    public UUID getBaselineGraphSnapshotId() { return baselineGraphSnapshotId; }
    public String getName() { return name; }
    public String getSimulationAlgorithmVersion() { return simulationAlgorithmVersion; }
    public String getDcrsAlgorithmVersion() { return dcrsAlgorithmVersion; }
    public boolean isStaleBaseline() { return staleBaseline; }
    public String getStatus() { return status; }
    public BigDecimal getBaselineRiskIndex() { return baselineRiskIndex; }
    public BigDecimal getProjectedRiskIndex() { return projectedRiskIndex; }
    public BigDecimal getDeltaRisk() { return deltaRisk; }
    public BigDecimal getRelativeReductionPercent() { return relativeReductionPercent; }
    public BigDecimal getBaselineLowerBound() { return baselineLowerBound; }
    public BigDecimal getBaselineUpperBound() { return baselineUpperBound; }
    public BigDecimal getProjectedLowerBound() { return projectedLowerBound; }
    public BigDecimal getProjectedUpperBound() { return projectedUpperBound; }
    public BigDecimal getLowerReduction() { return lowerReduction; }
    public BigDecimal getUpperReduction() { return upperReduction; }
    public BigDecimal getBaselineEvidenceCoverage() { return baselineEvidenceCoverage; }
    public BigDecimal getProjectedEvidenceCoverage() { return projectedEvidenceCoverage; }
    public int getBaselinePathCount() { return baselinePathCount; }
    public int getProjectedPathCount() { return projectedPathCount; }
    public BigDecimal getBaselineMaxPathPriority() { return baselineMaxPathPriority; }
    public BigDecimal getProjectedMaxPathPriority() { return projectedMaxPathPriority; }
    public boolean isGraphScopeCompatible() { return graphScopeCompatible; }
    public String getChangedRelationshipsJson() { return changedRelationshipsJson; }
    public String getConflictsDetectedJson() { return conflictsDetectedJson; }
    public String getAssumptionsJson() { return assumptionsJson; }
    public String getLimitationsJson() { return limitationsJson; }
    public String getExplanation() { return explanation; }
    public UUID getCreatedByUserId() { return createdByUserId; }
    public String getCreatedByEmail() { return createdByEmail; }
    public Instant getCreatedAt() { return createdAt; }
}

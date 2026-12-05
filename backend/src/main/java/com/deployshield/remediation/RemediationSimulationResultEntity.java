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
import java.util.UUID;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "remediation_simulation_results")
public class RemediationSimulationResultEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "simulation_id", nullable = false)
    private UUID simulationId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "finding_id", nullable = false)
    private UUID findingId;

    @Column(name = "baseline_score", precision = 5, scale = 2)
    private BigDecimal baselineScore;

    @Column(name = "projected_score", precision = 5, scale = 2)
    private BigDecimal projectedScore;

    @Column(name = "baseline_lower", nullable = false, precision = 5, scale = 2)
    private BigDecimal baselineLower;

    @Column(name = "baseline_upper", nullable = false, precision = 5, scale = 2)
    private BigDecimal baselineUpper;

    @Column(name = "projected_lower", nullable = false, precision = 5, scale = 2)
    private BigDecimal projectedLower;

    @Column(name = "projected_upper", nullable = false, precision = 5, scale = 2)
    private BigDecimal projectedUpper;

    @Column(name = "baseline_classification", nullable = false, length = 24)
    private String baselineClassification;

    @Column(name = "projected_classification", nullable = false, length = 24)
    private String projectedClassification;

    @Column(name = "changed_factors_json", columnDefinition = "TEXT")
    private String changedFactorsJson;

    @Column(name = "unchanged_factors_json", columnDefinition = "TEXT")
    private String unchangedFactorsJson;

    @Column(name = "unknown_factors_json", columnDefinition = "TEXT")
    private String unknownFactorsJson;

    @Column(name = "explanation", nullable = false, columnDefinition = "TEXT")
    private String explanation;

    protected RemediationSimulationResultEntity() {
    }

    public RemediationSimulationResultEntity(
            UUID simulationId, UUID organizationId, UUID findingId,
            BigDecimal baselineScore, BigDecimal projectedScore,
            BigDecimal baselineLower, BigDecimal baselineUpper,
            BigDecimal projectedLower, BigDecimal projectedUpper,
            String baselineClassification, String projectedClassification,
            String changedFactorsJson, String unchangedFactorsJson,
            String unknownFactorsJson, String explanation
    ) {
        this.id = UUID.randomUUID();
        this.simulationId = simulationId;
        this.organizationId = organizationId;
        this.findingId = findingId;
        this.baselineScore = baselineScore;
        this.projectedScore = projectedScore;
        this.baselineLower = baselineLower;
        this.baselineUpper = baselineUpper;
        this.projectedLower = projectedLower;
        this.projectedUpper = projectedUpper;
        this.baselineClassification = baselineClassification;
        this.projectedClassification = projectedClassification;
        this.changedFactorsJson = changedFactorsJson;
        this.unchangedFactorsJson = unchangedFactorsJson;
        this.unknownFactorsJson = unknownFactorsJson;
        this.explanation = explanation;
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getSimulationId() { return simulationId; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getFindingId() { return findingId; }
    public BigDecimal getBaselineScore() { return baselineScore; }
    public BigDecimal getProjectedScore() { return projectedScore; }
    public BigDecimal getBaselineLower() { return baselineLower; }
    public BigDecimal getBaselineUpper() { return baselineUpper; }
    public BigDecimal getProjectedLower() { return projectedLower; }
    public BigDecimal getProjectedUpper() { return projectedUpper; }
    public String getBaselineClassification() { return baselineClassification; }
    public String getProjectedClassification() { return projectedClassification; }
    public String getChangedFactorsJson() { return changedFactorsJson; }
    public String getUnchangedFactorsJson() { return unchangedFactorsJson; }
    public String getUnknownFactorsJson() { return unknownFactorsJson; }
    public String getExplanation() { return explanation; }
}

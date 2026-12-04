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
@Table(name = "risk_factor_assessments")
public class RiskFactorAssessmentEntity {

    @Id
    private UUID id;

    @Column(name = "assessment_id", nullable = false)
    private UUID assessmentId;

    @Column(name = "factor_key", nullable = false, length = 40)
    private String factorKey;

    @Column(name = "factor_label", nullable = false, length = 80)
    private String factorLabel;

    @Enumerated(EnumType.STRING)
    @Column(name = "evidence_state", nullable = false, length = 24)
    private RiskEvidenceState evidenceState;

    @Column(name = "normalized_value", precision = 6, scale = 4)
    private BigDecimal normalizedValue;

    @Column(name = "weight", nullable = false, precision = 6, scale = 4)
    private BigDecimal weight;

    @Column(name = "weighted_contribution", nullable = false, precision = 7, scale = 4)
    private BigDecimal weightedContribution;

    @Column(name = "evidence_source", length = 120)
    private String evidenceSource;

    @Column(name = "evidence_reference", length = 512)
    private String evidenceReference;

    @Column(name = "evidence_timestamp")
    private Instant evidenceTimestamp;

    @Column(name = "reason", nullable = false, columnDefinition = "TEXT")
    private String reason;

    protected RiskFactorAssessmentEntity() {
    }

    public RiskFactorAssessmentEntity(
            UUID assessmentId, String factorKey, String factorLabel, RiskEvidenceState evidenceState,
            BigDecimal normalizedValue, BigDecimal weight, BigDecimal weightedContribution,
            String evidenceSource, String evidenceReference, Instant evidenceTimestamp, String reason
    ) {
        this.assessmentId = assessmentId;
        this.factorKey = factorKey;
        this.factorLabel = factorLabel;
        this.evidenceState = evidenceState;
        this.normalizedValue = normalizedValue;
        this.weight = weight;
        this.weightedContribution = weightedContribution;
        this.evidenceSource = evidenceSource;
        this.evidenceReference = evidenceReference;
        this.evidenceTimestamp = evidenceTimestamp;
        this.reason = reason;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
    }

    public UUID getId() { return id; }
    public UUID getAssessmentId() { return assessmentId; }
    public String getFactorKey() { return factorKey; }
    public String getFactorLabel() { return factorLabel; }
    public RiskEvidenceState getEvidenceState() { return evidenceState; }
    public BigDecimal getNormalizedValue() { return normalizedValue; }
    public BigDecimal getWeight() { return weight; }
    public BigDecimal getWeightedContribution() { return weightedContribution; }
    public String getEvidenceSource() { return evidenceSource; }
    public String getEvidenceReference() { return evidenceReference; }
    public Instant getEvidenceTimestamp() { return evidenceTimestamp; }
    public String getReason() { return reason; }
}

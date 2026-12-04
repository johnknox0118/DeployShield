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
@Table(name = "risk_profile_versions")
public class RiskProfileVersionEntity {

    @Id
    private UUID id;

    @Column(name = "profile_id", nullable = false)
    private UUID profileId;

    @Column(name = "version_number", nullable = false)
    private int versionNumber;

    @Column(name = "version_label", nullable = false, length = 40)
    private String versionLabel;

    @Column(name = "algorithm_version", nullable = false, length = 32)
    private String algorithmVersion;

    @Column(name = "weights_json", nullable = false, columnDefinition = "TEXT")
    private String weightsJson;

    @Column(name = "thresholds_json", nullable = false, columnDefinition = "TEXT")
    private String thresholdsJson;

    @Column(name = "category_applicability_json", nullable = false, columnDefinition = "TEXT")
    private String categoryApplicabilityJson;

    @Column(name = "min_evidence_coverage", nullable = false, precision = 5, scale = 2)
    private BigDecimal minEvidenceCoverage = new BigDecimal("30.00");

    @Column(name = "is_active", nullable = false)
    private boolean active;

    @Column(name = "immutable_baseline", nullable = false)
    private boolean immutableBaseline;

    @Column(name = "created_by_email", length = 254)
    private String createdByEmail;

    @Column(name = "change_note", length = 300)
    private String changeNote;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected RiskProfileVersionEntity() {
    }

    public RiskProfileVersionEntity(
            UUID profileId, int versionNumber, String versionLabel, String algorithmVersion,
            String weightsJson, String thresholdsJson, String categoryApplicabilityJson,
            BigDecimal minEvidenceCoverage, boolean active, boolean immutableBaseline,
            String createdByEmail, String changeNote
    ) {
        this.profileId = profileId;
        this.versionNumber = versionNumber;
        this.versionLabel = versionLabel;
        this.algorithmVersion = algorithmVersion;
        this.weightsJson = weightsJson;
        this.thresholdsJson = thresholdsJson;
        this.categoryApplicabilityJson = categoryApplicabilityJson;
        if (minEvidenceCoverage != null) this.minEvidenceCoverage = minEvidenceCoverage;
        this.active = active;
        this.immutableBaseline = immutableBaseline;
        this.createdByEmail = createdByEmail;
        this.changeNote = changeNote;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getProfileId() { return profileId; }
    public int getVersionNumber() { return versionNumber; }
    public String getVersionLabel() { return versionLabel; }
    public String getAlgorithmVersion() { return algorithmVersion; }
    public String getWeightsJson() { return weightsJson; }
    public String getThresholdsJson() { return thresholdsJson; }
    public String getCategoryApplicabilityJson() { return categoryApplicabilityJson; }
    public BigDecimal getMinEvidenceCoverage() { return minEvidenceCoverage; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
    public boolean isImmutableBaseline() { return immutableBaseline; }
    public String getCreatedByEmail() { return createdByEmail; }
    public String getChangeNote() { return changeNote; }
    public Instant getCreatedAt() { return createdAt; }
}

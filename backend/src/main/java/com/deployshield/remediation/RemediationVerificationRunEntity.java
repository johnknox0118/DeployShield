package com.deployshield.remediation;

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
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "remediation_verification_runs")
public class RemediationVerificationRunEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "plan_id", nullable = false)
    private UUID planId;

    @Column(name = "baseline_scan_id", nullable = false)
    private UUID baselineScanId;

    @Column(name = "verification_scan_id", nullable = false)
    private UUID verificationScanId;

    @Enumerated(EnumType.STRING)
    @Column(name = "overall_outcome", nullable = false, length = 40)
    private RemediationVerificationOutcome overallOutcome;

    @Column(name = "scope_compatible", nullable = false)
    private boolean scopeCompatible;

    @Column(name = "missing_files_json", columnDefinition = "TEXT")
    private String missingFilesJson;

    @Column(name = "verified_resolved_count", nullable = false)
    private int verifiedResolvedCount;

    @Column(name = "still_present_count", nullable = false)
    private int stillPresentCount;

    @Column(name = "partially_addressed_count", nullable = false)
    private int partiallyAddressedCount;

    @Column(name = "inconclusive_count", nullable = false)
    private int inconclusiveCount;

    @Column(name = "manual_required_count", nullable = false)
    private int manualRequiredCount;

    @Column(name = "baseline_risk_index", precision = 5, scale = 2)
    private BigDecimal baselineRiskIndex;

    @Column(name = "verified_risk_index", precision = 5, scale = 2)
    private BigDecimal verifiedRiskIndex;

    @Column(name = "verified_delta_risk", precision = 6, scale = 2)
    private BigDecimal verifiedDeltaRisk;

    @Column(name = "projected_delta_risk", precision = 6, scale = 2)
    private BigDecimal projectedDeltaRisk;

    @Column(name = "item_outcomes_json", nullable = false, columnDefinition = "TEXT")
    private String itemOutcomesJson;

    @Column(name = "summary", nullable = false, columnDefinition = "TEXT")
    private String summary;

    @Column(name = "triggered_by_email", length = 254)
    private String triggeredByEmail;

    @Column(name = "verified_at", nullable = false)
    private Instant verifiedAt;

    protected RemediationVerificationRunEntity() {
    }

    public RemediationVerificationRunEntity(
            UUID organizationId, UUID projectId, UUID planId, UUID baselineScanId, UUID verificationScanId,
            RemediationVerificationOutcome overallOutcome, boolean scopeCompatible, String missingFilesJson,
            int verifiedResolvedCount, int stillPresentCount, int partiallyAddressedCount,
            int inconclusiveCount, int manualRequiredCount, BigDecimal baselineRiskIndex,
            BigDecimal verifiedRiskIndex, BigDecimal verifiedDeltaRisk, BigDecimal projectedDeltaRisk,
            String itemOutcomesJson, String summary, String triggeredByEmail, Instant verifiedAt
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.planId = planId;
        this.baselineScanId = baselineScanId;
        this.verificationScanId = verificationScanId;
        this.overallOutcome = overallOutcome;
        this.scopeCompatible = scopeCompatible;
        this.missingFilesJson = missingFilesJson;
        this.verifiedResolvedCount = verifiedResolvedCount;
        this.stillPresentCount = stillPresentCount;
        this.partiallyAddressedCount = partiallyAddressedCount;
        this.inconclusiveCount = inconclusiveCount;
        this.manualRequiredCount = manualRequiredCount;
        this.baselineRiskIndex = baselineRiskIndex;
        this.verifiedRiskIndex = verifiedRiskIndex;
        this.verifiedDeltaRisk = verifiedDeltaRisk;
        this.projectedDeltaRisk = projectedDeltaRisk;
        this.itemOutcomesJson = itemOutcomesJson;
        this.summary = summary;
        this.triggeredByEmail = triggeredByEmail;
        this.verifiedAt = verifiedAt != null ? verifiedAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (verifiedAt == null) verifiedAt = Instant.now(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getPlanId() { return planId; }
    public UUID getBaselineScanId() { return baselineScanId; }
    public UUID getVerificationScanId() { return verificationScanId; }
    public RemediationVerificationOutcome getOverallOutcome() { return overallOutcome; }
    public boolean isScopeCompatible() { return scopeCompatible; }
    public String getMissingFilesJson() { return missingFilesJson; }
    public int getVerifiedResolvedCount() { return verifiedResolvedCount; }
    public int getStillPresentCount() { return stillPresentCount; }
    public int getPartiallyAddressedCount() { return partiallyAddressedCount; }
    public int getInconclusiveCount() { return inconclusiveCount; }
    public int getManualRequiredCount() { return manualRequiredCount; }
    public BigDecimal getBaselineRiskIndex() { return baselineRiskIndex; }
    public BigDecimal getVerifiedRiskIndex() { return verifiedRiskIndex; }
    public BigDecimal getVerifiedDeltaRisk() { return verifiedDeltaRisk; }
    public BigDecimal getProjectedDeltaRisk() { return projectedDeltaRisk; }
    public String getItemOutcomesJson() { return itemOutcomesJson; }
    public String getSummary() { return summary; }
    public String getTriggeredByEmail() { return triggeredByEmail; }
    public Instant getVerifiedAt() { return verifiedAt; }
}

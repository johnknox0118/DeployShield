package com.deployshield.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "policy_simulation_runs")
public class PolicySimulationRunEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "policy_id")
    private UUID policyId;

    @Column(name = "draft_version_id")
    private UUID draftVersionId;

    @Column(name = "baseline_version_id")
    private UUID baselineVersionId;

    @Column(name = "environment", nullable = false, length = 24)
    private String environment;

    @Enumerated(EnumType.STRING)
    @Column(name = "simulated_decision", nullable = false, length = 24)
    private GateDecisionType simulatedDecision;

    @Enumerated(EnumType.STRING)
    @Column(name = "baseline_decision", length = 24)
    private GateDecisionType baselineDecision;

    @Column(name = "violated_count", nullable = false)
    private int violatedCount;

    @Column(name = "unknown_count", nullable = false)
    private int unknownCount;

    @Column(name = "satisfied_count", nullable = false)
    private int satisfiedCount;

    @Column(name = "result_diff_json", nullable = false, columnDefinition = "TEXT")
    private String resultDiffJson;

    @Column(name = "limitations", nullable = false, columnDefinition = "TEXT")
    private String limitations;

    @Column(name = "simulated_by_email", length = 254)
    private String simulatedByEmail;

    @Column(name = "simulated_at", nullable = false)
    private Instant simulatedAt;

    protected PolicySimulationRunEntity() {}

    public PolicySimulationRunEntity(
            UUID organizationId, UUID projectId, UUID scanId, UUID policyId, UUID draftVersionId,
            UUID baselineVersionId, String environment, GateDecisionType simulatedDecision,
            GateDecisionType baselineDecision, int violatedCount, int unknownCount, int satisfiedCount,
            String resultDiffJson, String limitations, String simulatedByEmail, Instant simulatedAt
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.policyId = policyId;
        this.draftVersionId = draftVersionId;
        this.baselineVersionId = baselineVersionId;
        this.environment = environment;
        this.simulatedDecision = simulatedDecision;
        this.baselineDecision = baselineDecision;
        this.violatedCount = violatedCount;
        this.unknownCount = unknownCount;
        this.satisfiedCount = satisfiedCount;
        this.resultDiffJson = resultDiffJson;
        this.limitations = limitations;
        this.simulatedByEmail = simulatedByEmail;
        this.simulatedAt = simulatedAt != null ? simulatedAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (simulatedAt == null) simulatedAt = Instant.now(); }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getScanId() { return scanId; }
    public UUID getPolicyId() { return policyId; }
    public UUID getDraftVersionId() { return draftVersionId; }
    public UUID getBaselineVersionId() { return baselineVersionId; }
    public String getEnvironment() { return environment; }
    public GateDecisionType getSimulatedDecision() { return simulatedDecision; }
    public GateDecisionType getBaselineDecision() { return baselineDecision; }
    public int getViolatedCount() { return violatedCount; }
    public int getUnknownCount() { return unknownCount; }
    public int getSatisfiedCount() { return satisfiedCount; }
    public String getResultDiffJson() { return resultDiffJson; }
    public String getLimitations() { return limitations; }
    public String getSimulatedByEmail() { return simulatedByEmail; }
    public Instant getSimulatedAt() { return simulatedAt; }
}

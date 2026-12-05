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
import java.util.UUID;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "remediation_simulation_actions")
public class RemediationSimulationActionEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "simulation_id", nullable = false)
    private UUID simulationId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "recommendation_id", nullable = false)
    private UUID recommendationId;

    @Column(name = "execution_order", nullable = false)
    private int executionOrder;

    @Enumerated(EnumType.STRING)
    @Column(name = "action_type", nullable = false, length = 48)
    private RemediationActionType actionType;

    @Column(name = "applied", nullable = false)
    private boolean applied;

    @Column(name = "transformation_summary", nullable = false, columnDefinition = "TEXT")
    private String transformationSummary;

    protected RemediationSimulationActionEntity() {
    }

    public RemediationSimulationActionEntity(
            UUID simulationId, UUID organizationId, UUID recommendationId,
            int executionOrder, RemediationActionType actionType, boolean applied, String transformationSummary
    ) {
        this.id = UUID.randomUUID();
        this.simulationId = simulationId;
        this.organizationId = organizationId;
        this.recommendationId = recommendationId;
        this.executionOrder = executionOrder;
        this.actionType = actionType;
        this.applied = applied;
        this.transformationSummary = transformationSummary;
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getSimulationId() { return simulationId; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getRecommendationId() { return recommendationId; }
    public int getExecutionOrder() { return executionOrder; }
    public RemediationActionType getActionType() { return actionType; }
    public boolean isApplied() { return applied; }
    public String getTransformationSummary() { return transformationSummary; }
}

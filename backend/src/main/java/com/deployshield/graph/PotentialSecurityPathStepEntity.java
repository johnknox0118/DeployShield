package com.deployshield.graph;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.util.UUID;

@Entity
@Table(name = "potential_security_path_steps")
public class PotentialSecurityPathStepEntity {

    @Id
    private UUID id;

    @Column(name = "path_id", nullable = false)
    private UUID pathId;

    @Column(name = "step_order", nullable = false)
    private int stepOrder;

    @Column(name = "node_id", nullable = false)
    private UUID nodeId;

    @Column(name = "edge_id")
    private UUID edgeId;

    @Column(name = "step_summary", nullable = false, length = 400)
    private String stepSummary;

    protected PotentialSecurityPathStepEntity() {
    }

    public PotentialSecurityPathStepEntity(UUID pathId, int stepOrder, UUID nodeId, UUID edgeId, String stepSummary) {
        this.pathId = pathId;
        this.stepOrder = stepOrder;
        this.nodeId = nodeId;
        this.edgeId = edgeId;
        this.stepSummary = stepSummary;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
    }

    public UUID getId() { return id; }
    public UUID getPathId() { return pathId; }
    public int getStepOrder() { return stepOrder; }
    public UUID getNodeId() { return nodeId; }
    public UUID getEdgeId() { return edgeId; }
    public String getStepSummary() { return stepSummary; }
}

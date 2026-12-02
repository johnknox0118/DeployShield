package com.deployshield.graph;

import com.deployshield.common.BaseEntity;
import com.deployshield.project.Project;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

@Entity
@Table(name = "graph_edges")
public class GraphEdgeEntity extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "source_node_id", nullable = false)
    private GraphNodeEntity sourceNode;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "target_node_id", nullable = false)
    private GraphNodeEntity targetNode;

    @Enumerated(EnumType.STRING)
    @Column(name = "type", nullable = false, length = 24)
    private GraphEdgeType type;

    protected GraphEdgeEntity() {
    }
}

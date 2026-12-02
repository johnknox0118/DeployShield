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
@Table(name = "graph_nodes")
public class GraphNodeEntity extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @Column(name = "node_key", nullable = false, length = 120)
    private String nodeKey;

    @Column(name = "label", nullable = false, length = 180)
    private String label;

    @Enumerated(EnumType.STRING)
    @Column(name = "type", nullable = false, length = 24)
    private GraphNodeType type;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk", nullable = false, length = 16)
    private GraphRiskLevel risk;

    @Column(name = "detail", length = 500)
    private String detail;

    protected GraphNodeEntity() {
    }
}

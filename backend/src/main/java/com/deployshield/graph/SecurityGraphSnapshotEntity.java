package com.deployshield.graph;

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
import org.springframework.data.domain.Persistable;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "security_graph_snapshots")
public class SecurityGraphSnapshotEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "run_id", nullable = false, unique = true)
    private UUID runId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "risk_run_id")
    private UUID riskRunId;

    @Column(name = "source_revision", length = 160)
    private String sourceRevision;

    @Column(name = "algorithm_version", nullable = false, length = 32)
    private String algorithmVersion;

    @Column(name = "path_algorithm_version", nullable = false, length = 32)
    private String pathAlgorithmVersion;

    @Enumerated(EnumType.STRING)
    @Column(name = "completeness_status", nullable = false, length = 40)
    private GraphCompletenessStatus completenessStatus;

    @Column(name = "evidence_coverage_percent", nullable = false, precision = 5, scale = 2)
    private BigDecimal evidenceCoveragePercent;

    @Column(name = "node_count", nullable = false)
    private int nodeCount;

    @Column(name = "edge_count", nullable = false)
    private int edgeCount;

    @Column(name = "potential_path_count", nullable = false)
    private int potentialPathCount;

    @Column(name = "ambiguous_edge_count", nullable = false)
    private int ambiguousEdgeCount;

    @Column(name = "truncated_traversal", nullable = false)
    private boolean truncatedTraversal;

    @Column(name = "missing_context_summary_json", columnDefinition = "TEXT")
    private String missingContextSummaryJson;

    @Column(name = "failure_reason", length = 300)
    private String failureReason;

    @Column(name = "generated_at", nullable = false)
    private Instant generatedAt;

    protected SecurityGraphSnapshotEntity() {
    }

    public SecurityGraphSnapshotEntity(
            UUID runId,
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            UUID riskRunId,
            String sourceRevision,
            String algorithmVersion,
            String pathAlgorithmVersion,
            GraphCompletenessStatus completenessStatus,
            BigDecimal evidenceCoveragePercent,
            int nodeCount,
            int edgeCount,
            int potentialPathCount,
            int ambiguousEdgeCount,
            boolean truncatedTraversal,
            String missingContextSummaryJson,
            String failureReason,
            Instant generatedAt
    ) {
        this.runId = runId;
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.riskRunId = riskRunId;
        this.sourceRevision = sourceRevision;
        this.algorithmVersion = algorithmVersion;
        this.pathAlgorithmVersion = pathAlgorithmVersion;
        this.completenessStatus = completenessStatus;
        this.evidenceCoveragePercent = evidenceCoveragePercent;
        this.nodeCount = nodeCount;
        this.edgeCount = edgeCount;
        this.potentialPathCount = potentialPathCount;
        this.ambiguousEdgeCount = ambiguousEdgeCount;
        this.truncatedTraversal = truncatedTraversal;
        this.missingContextSummaryJson = missingContextSummaryJson;
        this.failureReason = failureReason;
        this.generatedAt = generatedAt;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (generatedAt == null) generatedAt = Instant.now();
    }

    @PostPersist
    @PostLoad
    void markNotNew() {
        this.isNew = false;
    }

    @Override
    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    @Override
    public boolean isNew() { return isNew || id == null; }
    public UUID getRunId() { return runId; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getScanId() { return scanId; }
    public UUID getRiskRunId() { return riskRunId; }
    public String getSourceRevision() { return sourceRevision; }
    public String getAlgorithmVersion() { return algorithmVersion; }
    public String getPathAlgorithmVersion() { return pathAlgorithmVersion; }
    public GraphCompletenessStatus getCompletenessStatus() { return completenessStatus; }
    public void setCompletenessStatus(GraphCompletenessStatus completenessStatus) { this.completenessStatus = completenessStatus; }
    public BigDecimal getEvidenceCoveragePercent() { return evidenceCoveragePercent; }
    public void setEvidenceCoveragePercent(BigDecimal evidenceCoveragePercent) { this.evidenceCoveragePercent = evidenceCoveragePercent; }
    public int getNodeCount() { return nodeCount; }
    public void setNodeCount(int nodeCount) { this.nodeCount = nodeCount; }
    public int getEdgeCount() { return edgeCount; }
    public void setEdgeCount(int edgeCount) { this.edgeCount = edgeCount; }
    public int getPotentialPathCount() { return potentialPathCount; }
    public void setPotentialPathCount(int potentialPathCount) { this.potentialPathCount = potentialPathCount; }
    public int getAmbiguousEdgeCount() { return ambiguousEdgeCount; }
    public void setAmbiguousEdgeCount(int ambiguousEdgeCount) { this.ambiguousEdgeCount = ambiguousEdgeCount; }
    public boolean isTruncatedTraversal() { return truncatedTraversal; }
    public void setTruncatedTraversal(boolean truncatedTraversal) { this.truncatedTraversal = truncatedTraversal; }
    public String getMissingContextSummaryJson() { return missingContextSummaryJson; }
    public void setMissingContextSummaryJson(String missingContextSummaryJson) { this.missingContextSummaryJson = missingContextSummaryJson; }
    public String getFailureReason() { return failureReason; }
    public void setFailureReason(String failureReason) { this.failureReason = failureReason; }
    public Instant getGeneratedAt() { return generatedAt; }
}

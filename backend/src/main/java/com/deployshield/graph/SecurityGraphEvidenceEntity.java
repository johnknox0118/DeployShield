package com.deployshield.graph;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "security_graph_evidence")
public class SecurityGraphEvidenceEntity {

    @Id
    private UUID id;

    @Column(name = "snapshot_id", nullable = false)
    private UUID snapshotId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "node_id")
    private UUID nodeId;

    @Column(name = "edge_id")
    private UUID edgeId;

    @Column(name = "source_file", length = 512)
    private String sourceFile;

    @Column(name = "line_start")
    private Integer lineStart;

    @Column(name = "evidence_kind", nullable = false, length = 64)
    private String evidenceKind;

    @Column(name = "certainty", nullable = false, length = 24)
    private String certainty;

    @Column(name = "summary", nullable = false, length = 500)
    private String summary;

    @Column(name = "recorded_at", nullable = false)
    private Instant recordedAt;

    protected SecurityGraphEvidenceEntity() {
    }

    public SecurityGraphEvidenceEntity(
            UUID snapshotId,
            UUID organizationId,
            UUID nodeId,
            UUID edgeId,
            String sourceFile,
            Integer lineStart,
            String evidenceKind,
            String certainty,
            String summary,
            Instant recordedAt
    ) {
        this.snapshotId = snapshotId;
        this.organizationId = organizationId;
        this.nodeId = nodeId;
        this.edgeId = edgeId;
        this.sourceFile = sourceFile;
        this.lineStart = lineStart;
        this.evidenceKind = evidenceKind;
        this.certainty = certainty;
        this.summary = summary;
        this.recordedAt = recordedAt != null ? recordedAt : Instant.now();
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (recordedAt == null) recordedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getSnapshotId() { return snapshotId; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getNodeId() { return nodeId; }
    public UUID getEdgeId() { return edgeId; }
    public String getSourceFile() { return sourceFile; }
    public Integer getLineStart() { return lineStart; }
    public String getEvidenceKind() { return evidenceKind; }
    public String getCertainty() { return certainty; }
    public String getSummary() { return summary; }
    public Instant getRecordedAt() { return recordedAt; }
}

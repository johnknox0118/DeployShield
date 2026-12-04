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
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "security_graph_edges")
public class SecurityGraphEdgeEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "snapshot_id", nullable = false)
    private UUID snapshotId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "source_node_id", nullable = false)
    private UUID sourceNodeId;

    @Column(name = "target_node_id", nullable = false)
    private UUID targetNodeId;

    @Enumerated(EnumType.STRING)
    @Column(name = "relationship_type", nullable = false, length = 40)
    private GraphEdgeType relationshipType;

    @Column(name = "traversable", nullable = false)
    private boolean traversable;

    @Column(name = "evidence_reference", length = 512)
    private String evidenceReference;

    @Column(name = "evidence_certainty", nullable = false, length = 24)
    private String evidenceCertainty;

    @Column(name = "evidence_timestamp", nullable = false)
    private Instant evidenceTimestamp;

    @Column(name = "derivation_method", nullable = false, length = 64)
    private String derivationMethod;

    @Column(name = "algorithm_version", nullable = false, length = 32)
    private String algorithmVersion;

    @Column(name = "explanation", nullable = false, columnDefinition = "TEXT")
    private String explanation;

    @Column(name = "canonical_key", nullable = false, length = 320)
    private String canonicalKey;

    protected SecurityGraphEdgeEntity() {
    }

    public SecurityGraphEdgeEntity(
            UUID snapshotId,
            UUID organizationId,
            UUID projectId,
            UUID sourceNodeId,
            UUID targetNodeId,
            GraphEdgeType relationshipType,
            boolean traversable,
            String evidenceReference,
            String evidenceCertainty,
            Instant evidenceTimestamp,
            String derivationMethod,
            String algorithmVersion,
            String explanation,
            String canonicalKey
    ) {
        this.snapshotId = snapshotId;
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.sourceNodeId = sourceNodeId;
        this.targetNodeId = targetNodeId;
        this.relationshipType = relationshipType;
        this.traversable = traversable;
        this.evidenceReference = evidenceReference;
        this.evidenceCertainty = evidenceCertainty;
        this.evidenceTimestamp = evidenceTimestamp;
        this.derivationMethod = derivationMethod;
        this.algorithmVersion = algorithmVersion;
        this.explanation = explanation;
        this.canonicalKey = canonicalKey;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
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
    public UUID getSnapshotId() { return snapshotId; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getSourceNodeId() { return sourceNodeId; }
    public UUID getTargetNodeId() { return targetNodeId; }
    public GraphEdgeType getRelationshipType() { return relationshipType; }
    public boolean isTraversable() { return traversable; }
    public String getEvidenceReference() { return evidenceReference; }
    public String getEvidenceCertainty() { return evidenceCertainty; }
    public Instant getEvidenceTimestamp() { return evidenceTimestamp; }
    public String getDerivationMethod() { return derivationMethod; }
    public String getAlgorithmVersion() { return algorithmVersion; }
    public String getExplanation() { return explanation; }
    public String getCanonicalKey() { return canonicalKey; }
}

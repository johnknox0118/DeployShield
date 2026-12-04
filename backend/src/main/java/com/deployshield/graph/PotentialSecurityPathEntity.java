package com.deployshield.graph;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PostLoad;
import jakarta.persistence.PostPersist;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import org.springframework.data.domain.Persistable;
import java.util.UUID;

@Entity
@Table(name = "potential_security_paths")
public class PotentialSecurityPathEntity implements Persistable<UUID> {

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

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "canonical_path_key", nullable = false, length = 128)
    private String canonicalPathKey;

    @Column(name = "title", nullable = false, length = 255)
    private String title;

    @Column(name = "start_node_id", nullable = false)
    private UUID startNodeId;

    @Column(name = "target_node_id", nullable = false)
    private UUID targetNodeId;

    @Column(name = "hop_count", nullable = false)
    private int hopCount;

    @Column(name = "overall_certainty", nullable = false, length = 24)
    private String overallCertainty;

    @Column(name = "missing_context_json", columnDefinition = "TEXT")
    private String missingContextJson;

    @Column(name = "limitations_note", nullable = false, length = 500)
    private String limitationsNote;

    @Column(name = "explanation", nullable = false, columnDefinition = "TEXT")
    private String explanation;

    protected PotentialSecurityPathEntity() {
    }

    public PotentialSecurityPathEntity(
            UUID snapshotId,
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            String canonicalPathKey,
            String title,
            UUID startNodeId,
            UUID targetNodeId,
            int hopCount,
            String overallCertainty,
            String missingContextJson,
            String limitationsNote,
            String explanation
    ) {
        this.snapshotId = snapshotId;
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.canonicalPathKey = canonicalPathKey;
        this.title = title;
        this.startNodeId = startNodeId;
        this.targetNodeId = targetNodeId;
        this.hopCount = hopCount;
        this.overallCertainty = overallCertainty;
        this.missingContextJson = missingContextJson;
        this.limitationsNote = limitationsNote;
        this.explanation = explanation;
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
    public UUID getScanId() { return scanId; }
    public String getCanonicalPathKey() { return canonicalPathKey; }
    public String getTitle() { return title; }
    public UUID getStartNodeId() { return startNodeId; }
    public UUID getTargetNodeId() { return targetNodeId; }
    public int getHopCount() { return hopCount; }
    public String getOverallCertainty() { return overallCertainty; }
    public String getMissingContextJson() { return missingContextJson; }
    public String getLimitationsNote() { return limitationsNote; }
    public String getExplanation() { return explanation; }
}

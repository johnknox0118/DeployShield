package com.deployshield.sbom;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "sbom_dependency_edges")
public class SbomDependencyEdgeEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false, updatable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false, updatable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false, updatable = false)
    private UUID scanId;

    @Column(name = "source_ref", nullable = false, length = 512)
    private String sourceRef;

    @Column(name = "target_ref", nullable = false, length = 512)
    private String targetRef;

    @Column(name = "relationship_type", nullable = false, length = 32)
    private String relationshipType;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected SbomDependencyEdgeEntity() {
    }

    public SbomDependencyEdgeEntity(
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            String sourceRef,
            String targetRef,
            String relationshipType
    ) {
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.sourceRef = sourceRef;
        this.targetRef = targetRef;
        this.relationshipType = relationshipType;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getScanId() { return scanId; }
    public String getSourceRef() { return sourceRef; }
    public String getTargetRef() { return targetRef; }
    public String getRelationshipType() { return relationshipType; }
}

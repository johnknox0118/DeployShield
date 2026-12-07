package com.deployshield.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "deployment_candidates")
public class DeploymentCandidateEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "source_id")
    private UUID sourceId;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "source_label", nullable = false, length = 255)
    private String sourceLabel;

    @Column(name = "source_checksum", length = 64)
    private String sourceChecksum;

    @Column(name = "git_commit_sha", length = 64)
    private String gitCommitSha;

    @Column(name = "image_digest", length = 128)
    private String imageDigest;

    @Column(name = "artifact_type", nullable = false, length = 32)
    private String artifactType = "SOURCE_REVISION";

    @Column(name = "environment", nullable = false, length = 24)
    private String environment;

    @Column(name = "risk_run_id")
    private UUID riskRunId;

    @Column(name = "graph_snapshot_id")
    private UUID graphSnapshotId;

    @Column(name = "created_by_email", length = 254)
    private String createdByEmail;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected DeploymentCandidateEntity() {}

    public DeploymentCandidateEntity(
            UUID organizationId, UUID projectId, UUID sourceId, UUID scanId, String sourceLabel,
            String sourceChecksum, String gitCommitSha, String imageDigest, String environment,
            UUID riskRunId, UUID graphSnapshotId, String createdByEmail, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.sourceId = sourceId;
        this.scanId = scanId;
        this.sourceLabel = sourceLabel;
        this.sourceChecksum = sourceChecksum;
        this.gitCommitSha = gitCommitSha;
        this.imageDigest = imageDigest;
        this.artifactType = (imageDigest != null && !imageDigest.isBlank()) ? "CONTAINER_IMAGE_DIGEST" : "SOURCE_REVISION";
        this.environment = environment;
        this.riskRunId = riskRunId;
        this.graphSnapshotId = graphSnapshotId;
        this.createdByEmail = createdByEmail;
        this.createdAt = now != null ? now : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (createdAt == null) createdAt = Instant.now(); }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getSourceId() { return sourceId; }
    public UUID getScanId() { return scanId; }
    public String getSourceLabel() { return sourceLabel; }
    public String getSourceChecksum() { return sourceChecksum; }
    public String getGitCommitSha() { return gitCommitSha; }
    public String getImageDigest() { return imageDigest; }
    public String getArtifactType() { return artifactType; }
    public String getEnvironment() { return environment; }
    public UUID getRiskRunId() { return riskRunId; }
    public UUID getGraphSnapshotId() { return graphSnapshotId; }
    public String getCreatedByEmail() { return createdByEmail; }
    public Instant getCreatedAt() { return createdAt; }
}

package com.deployshield.artifact.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "container_artifacts")
public class ContainerArtifactEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "registry_id")
    private UUID registryId;

    @Column(name = "pipeline_execution_id")
    private UUID pipelineExecutionId;

    @Column(name = "source_id")
    private UUID sourceId;

    @Column(name = "source_scan_id")
    private UUID sourceScanId;

    @Column(name = "registry_host", nullable = false, length = 255)
    private String registryHost;

    @Column(name = "repository_name", nullable = false, length = 255)
    private String repositoryName;

    @Column(name = "requested_tag", length = 128)
    private String requestedTag;

    @Column(name = "requested_ref", nullable = false, length = 512)
    private String requestedRef;

    @Column(name = "manifest_digest", length = 128)
    private String manifestDigest;

    @Column(name = "digest_algorithm", length = 24)
    private String digestAlgorithm;

    @Column(name = "manifest_media_type", length = 160)
    private String manifestMediaType;

    @Column(name = "architecture", length = 32)
    private String architecture;

    @Column(name = "os_name", length = 32)
    private String osName;

    @Column(name = "is_multi_platform_index", nullable = false)
    private boolean multiPlatformIndex = false;

    @Column(name = "config_digest", length = 128)
    private String configDigest;

    @Column(name = "config_media_type", length = 160)
    private String configMediaType;

    @Column(name = "layer_digests_json", columnDefinition = "TEXT")
    private String layerDigestsJson;

    @Column(name = "compressed_size_bytes")
    private Long compressedSizeBytes;

    @Column(name = "source_commit_sha", length = 64)
    private String sourceCommitSha;

    @Column(name = "source_repo_url", length = 500)
    private String sourceRepoUrl;

    @Enumerated(EnumType.STRING)
    @Column(name = "digest_verification_status", nullable = false, length = 32)
    private DigestVerificationStatus digestVerificationStatus = DigestVerificationStatus.PENDING;

    @Column(name = "verification_error", length = 400)
    private String verificationError;

    @Column(name = "immutable_reference", length = 600)
    private String immutableReference;

    @Column(name = "created_by_email", nullable = false, length = 254)
    private String createdByEmail;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = now;
        updatedAt = now;
    }

    @PreUpdate
    void onUpdate() { updatedAt = Instant.now(); }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getOrganizationId() { return organizationId; }
    public void setOrganizationId(UUID organizationId) { this.organizationId = organizationId; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public UUID getRegistryId() { return registryId; }
    public void setRegistryId(UUID registryId) { this.registryId = registryId; }
    public UUID getPipelineExecutionId() { return pipelineExecutionId; }
    public void setPipelineExecutionId(UUID pipelineExecutionId) { this.pipelineExecutionId = pipelineExecutionId; }
    public UUID getSourceId() { return sourceId; }
    public void setSourceId(UUID sourceId) { this.sourceId = sourceId; }
    public UUID getSourceScanId() { return sourceScanId; }
    public void setSourceScanId(UUID sourceScanId) { this.sourceScanId = sourceScanId; }
    public String getRegistryHost() { return registryHost; }
    public void setRegistryHost(String registryHost) { this.registryHost = registryHost; }
    public String getRepositoryName() { return repositoryName; }
    public void setRepositoryName(String repositoryName) { this.repositoryName = repositoryName; }
    public String getRequestedTag() { return requestedTag; }
    public void setRequestedTag(String requestedTag) { this.requestedTag = requestedTag; }
    public String getRequestedRef() { return requestedRef; }
    public void setRequestedRef(String requestedRef) { this.requestedRef = requestedRef; }
    public String getManifestDigest() { return manifestDigest; }
    public void setManifestDigest(String manifestDigest) { this.manifestDigest = manifestDigest; }
    public String getDigestAlgorithm() { return digestAlgorithm; }
    public void setDigestAlgorithm(String digestAlgorithm) { this.digestAlgorithm = digestAlgorithm; }
    public String getManifestMediaType() { return manifestMediaType; }
    public void setManifestMediaType(String manifestMediaType) { this.manifestMediaType = manifestMediaType; }
    public String getArchitecture() { return architecture; }
    public void setArchitecture(String architecture) { this.architecture = architecture; }
    public String getOsName() { return osName; }
    public void setOsName(String osName) { this.osName = osName; }
    public boolean isMultiPlatformIndex() { return multiPlatformIndex; }
    public void setMultiPlatformIndex(boolean multiPlatformIndex) { this.multiPlatformIndex = multiPlatformIndex; }
    public String getConfigDigest() { return configDigest; }
    public void setConfigDigest(String configDigest) { this.configDigest = configDigest; }
    public String getConfigMediaType() { return configMediaType; }
    public void setConfigMediaType(String configMediaType) { this.configMediaType = configMediaType; }
    public String getLayerDigestsJson() { return layerDigestsJson; }
    public void setLayerDigestsJson(String layerDigestsJson) { this.layerDigestsJson = layerDigestsJson; }
    public Long getCompressedSizeBytes() { return compressedSizeBytes; }
    public void setCompressedSizeBytes(Long compressedSizeBytes) { this.compressedSizeBytes = compressedSizeBytes; }
    public String getSourceCommitSha() { return sourceCommitSha; }
    public void setSourceCommitSha(String sourceCommitSha) { this.sourceCommitSha = sourceCommitSha; }
    public String getSourceRepoUrl() { return sourceRepoUrl; }
    public void setSourceRepoUrl(String sourceRepoUrl) { this.sourceRepoUrl = sourceRepoUrl; }
    public DigestVerificationStatus getDigestVerificationStatus() { return digestVerificationStatus; }
    public void setDigestVerificationStatus(DigestVerificationStatus digestVerificationStatus) { this.digestVerificationStatus = digestVerificationStatus; }
    public String getVerificationError() { return verificationError; }
    public void setVerificationError(String verificationError) { this.verificationError = verificationError; }
    public String getImmutableReference() { return immutableReference; }
    public void setImmutableReference(String immutableReference) { this.immutableReference = immutableReference; }
    public String getCreatedByEmail() { return createdByEmail; }
    public void setCreatedByEmail(String createdByEmail) { this.createdByEmail = createdByEmail; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}

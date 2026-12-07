package com.deployshield.artifact.model;

import com.deployshield.finding.FindingType;
import com.deployshield.finding.Severity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "artifact_findings")
public class ArtifactFindingEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "artifact_id", nullable = false)
    private UUID artifactId;

    @Column(name = "artifact_scan_id", nullable = false)
    private UUID artifactScanId;

    @Column(name = "dedup_key", nullable = false, length = 128)
    private String dedupKey;

    @Column(name = "title", nullable = false, length = 255)
    private String title;

    @Column(name = "description", columnDefinition = "TEXT")
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(name = "type", nullable = false, length = 32)
    private FindingType type;

    @Enumerated(EnumType.STRING)
    @Column(name = "severity", nullable = false, length = 16)
    private Severity severity;

    @Column(name = "layer_digest", length = 128)
    private String layerDigest;

    @Column(name = "target", length = 260)
    private String target;

    @Column(name = "package_name", length = 180)
    private String packageName;

    @Column(name = "installed_version", length = 80)
    private String installedVersion;

    @Column(name = "fixed_version", length = 80)
    private String fixedVersion;

    @Column(name = "cve", length = 64)
    private String cve;

    @Column(name = "purl", length = 320)
    private String purl;

    @Column(name = "fix_available", nullable = false)
    private boolean fixAvailable = false;

    @Column(name = "kev_listed", nullable = false)
    private boolean kevListed = false;

    @Column(name = "epss_score")
    private Double epssScore;

    @Column(name = "cvss_score")
    private Double cvssScore;

    @Column(name = "contextual_score")
    private Double contextualScore;

    @Column(name = "uncertainty_upper")
    private Double uncertaintyUpper;

    @Column(name = "evidence_redacted", columnDefinition = "TEXT")
    private String evidenceRedacted;

    @Column(name = "raw_source", nullable = false, length = 64)
    private String rawSource;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @PrePersist
    void onCreate() {
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getOrganizationId() { return organizationId; }
    public void setOrganizationId(UUID organizationId) { this.organizationId = organizationId; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public UUID getArtifactId() { return artifactId; }
    public void setArtifactId(UUID artifactId) { this.artifactId = artifactId; }
    public UUID getArtifactScanId() { return artifactScanId; }
    public void setArtifactScanId(UUID artifactScanId) { this.artifactScanId = artifactScanId; }
    public String getDedupKey() { return dedupKey; }
    public void setDedupKey(String dedupKey) { this.dedupKey = dedupKey; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public FindingType getType() { return type; }
    public void setType(FindingType type) { this.type = type; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }
    public String getLayerDigest() { return layerDigest; }
    public void setLayerDigest(String layerDigest) { this.layerDigest = layerDigest; }
    public String getTarget() { return target; }
    public void setTarget(String target) { this.target = target; }
    public String getPackageName() { return packageName; }
    public void setPackageName(String packageName) { this.packageName = packageName; }
    public String getInstalledVersion() { return installedVersion; }
    public void setInstalledVersion(String installedVersion) { this.installedVersion = installedVersion; }
    public String getFixedVersion() { return fixedVersion; }
    public void setFixedVersion(String fixedVersion) { this.fixedVersion = fixedVersion; }
    public String getCve() { return cve; }
    public void setCve(String cve) { this.cve = cve; }
    public String getPurl() { return purl; }
    public void setPurl(String purl) { this.purl = purl; }
    public boolean isFixAvailable() { return fixAvailable; }
    public void setFixAvailable(boolean fixAvailable) { this.fixAvailable = fixAvailable; }
    public boolean isKevListed() { return kevListed; }
    public void setKevListed(boolean kevListed) { this.kevListed = kevListed; }
    public Double getEpssScore() { return epssScore; }
    public void setEpssScore(Double epssScore) { this.epssScore = epssScore; }
    public Double getCvssScore() { return cvssScore; }
    public void setCvssScore(Double cvssScore) { this.cvssScore = cvssScore; }
    public Double getContextualScore() { return contextualScore; }
    public void setContextualScore(Double contextualScore) { this.contextualScore = contextualScore; }
    public Double getUncertaintyUpper() { return uncertaintyUpper; }
    public void setUncertaintyUpper(Double uncertaintyUpper) { this.uncertaintyUpper = uncertaintyUpper; }
    public String getEvidenceRedacted() { return evidenceRedacted; }
    public void setEvidenceRedacted(String evidenceRedacted) { this.evidenceRedacted = evidenceRedacted; }
    public String getRawSource() { return rawSource; }
    public void setRawSource(String rawSource) { this.rawSource = rawSource; }
    public Instant getCreatedAt() { return createdAt; }
}

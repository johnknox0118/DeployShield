package com.deployshield.artifact.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "artifact_risk_assessments")
public class ArtifactRiskAssessmentEntity {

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

    @Column(name = "environment", nullable = false, length = 24)
    private String environment;

    @Column(name = "engine_version", nullable = false, length = 32)
    private String engineVersion = "dcrs-art-v1.0";

    @Column(name = "risk_index", nullable = false)
    private double riskIndex;

    @Column(name = "max_finding_score", nullable = false)
    private double maxFindingScore;

    @Column(name = "max_uncertainty_upper", nullable = false)
    private double maxUncertaintyUpper;

    @Column(name = "evidence_coverage_pct", nullable = false)
    private double evidenceCoveragePct;

    @Column(name = "graph_risk_summary_json", nullable = false, columnDefinition = "TEXT")
    private String graphRiskSummaryJson;

    @Column(name = "score_breakdown_json", nullable = false, columnDefinition = "TEXT")
    private String scoreBreakdownJson;

    @Column(name = "explanation", nullable = false, columnDefinition = "TEXT")
    private String explanation;

    @Column(name = "assessed_at", nullable = false)
    private Instant assessedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (id == null) id = UUID.randomUUID();
        if (assessedAt == null) assessedAt = now;
        if (createdAt == null) createdAt = now;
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
    public String getEnvironment() { return environment; }
    public void setEnvironment(String environment) { this.environment = environment; }
    public String getEngineVersion() { return engineVersion; }
    public void setEngineVersion(String engineVersion) { this.engineVersion = engineVersion; }
    public double getRiskIndex() { return riskIndex; }
    public void setRiskIndex(double riskIndex) { this.riskIndex = riskIndex; }
    public double getMaxFindingScore() { return maxFindingScore; }
    public void setMaxFindingScore(double maxFindingScore) { this.maxFindingScore = maxFindingScore; }
    public double getMaxUncertaintyUpper() { return maxUncertaintyUpper; }
    public void setMaxUncertaintyUpper(double maxUncertaintyUpper) { this.maxUncertaintyUpper = maxUncertaintyUpper; }
    public double getEvidenceCoveragePct() { return evidenceCoveragePct; }
    public void setEvidenceCoveragePct(double evidenceCoveragePct) { this.evidenceCoveragePct = evidenceCoveragePct; }
    public String getGraphRiskSummaryJson() { return graphRiskSummaryJson; }
    public void setGraphRiskSummaryJson(String graphRiskSummaryJson) { this.graphRiskSummaryJson = graphRiskSummaryJson; }
    public String getScoreBreakdownJson() { return scoreBreakdownJson; }
    public void setScoreBreakdownJson(String scoreBreakdownJson) { this.scoreBreakdownJson = scoreBreakdownJson; }
    public String getExplanation() { return explanation; }
    public void setExplanation(String explanation) { this.explanation = explanation; }
    public Instant getAssessedAt() { return assessedAt; }
    public void setAssessedAt(Instant assessedAt) { this.assessedAt = assessedAt; }
    public Instant getCreatedAt() { return createdAt; }
}

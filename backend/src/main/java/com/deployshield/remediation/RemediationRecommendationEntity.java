package com.deployshield.remediation;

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
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "remediation_recommendations")
public class RemediationRecommendationEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(name = "source_revision", length = 160)
    private String sourceRevision;

    @Column(name = "risk_run_id")
    private UUID riskRunId;

    @Column(name = "graph_snapshot_id")
    private UUID graphSnapshotId;

    @Column(name = "finding_id", nullable = false)
    private UUID findingId;

    @Column(name = "rule_version_id")
    private UUID ruleVersionId;

    @Column(name = "rule_code", nullable = false, length = 80)
    private String ruleCode;

    @Column(name = "finding_category", nullable = false, length = 32)
    private String findingCategory;

    @Enumerated(EnumType.STRING)
    @Column(name = "action_type", nullable = false, length = 48)
    private RemediationActionType actionType;

    @Enumerated(EnumType.STRING)
    @Column(name = "applicability_status", nullable = false, length = 40)
    private RemediationApplicability applicabilityStatus;

    @Column(name = "title", nullable = false, length = 255)
    private String title;

    @Column(name = "description", nullable = false, columnDefinition = "TEXT")
    private String description;

    @Column(name = "corrective_action", nullable = false, columnDefinition = "TEXT")
    private String correctiveAction;

    @Column(name = "cve_id", length = 64)
    private String cveId;

    @Column(name = "component_name", length = 255)
    private String componentName;

    @Column(name = "ecosystem", length = 64)
    private String ecosystem;

    @Column(name = "installed_version", length = 160)
    private String installedVersion;

    @Column(name = "fixed_version", length = 160)
    private String fixedVersion;

    @Column(name = "fix_source", length = 120)
    private String fixSource;

    @Column(name = "fix_available", nullable = false)
    private boolean fixAvailable;

    @Column(name = "dependency_depth")
    private Integer dependencyDepth;

    @Column(name = "dependency_type", length = 24)
    private String dependencyType;

    @Column(name = "dependency_path", columnDefinition = "TEXT")
    private String dependencyPath;

    @Column(name = "kev_listed", nullable = false)
    private boolean kevListed;

    @Column(name = "baseline_dcrs_score", precision = 5, scale = 2)
    private BigDecimal baselineDcrsScore;

    @Column(name = "evidence_coverage_percent", nullable = false, precision = 5, scale = 2)
    private BigDecimal evidenceCoveragePercent;

    @Column(name = "simulation_supported", nullable = false)
    private boolean simulationSupported;

    @Column(name = "manual_review_required", nullable = false)
    private boolean manualReviewRequired;

    @Enumerated(EnumType.STRING)
    @Column(name = "effort", nullable = false, length = 16)
    private RemediationEffort effort;

    @Column(name = "priority_score", nullable = false, precision = 6, scale = 2)
    private BigDecimal priorityScore;

    @Column(name = "priority_rank", nullable = false)
    private int priorityRank;

    @Column(name = "priority_rationale", nullable = false, columnDefinition = "TEXT")
    private String priorityRationale;

    @Column(name = "algorithm_version", nullable = false, length = 32)
    private String algorithmVersion;

    @Column(name = "affected_file", length = 512)
    private String affectedFile;

    @Column(name = "affected_line")
    private Integer affectedLine;

    @Column(name = "diff_available", nullable = false)
    private boolean diffAvailable;

    @Column(name = "original_config_snippet", columnDefinition = "TEXT")
    private String originalConfigSnippet;

    @Column(name = "proposed_config_snippet", columnDefinition = "TEXT")
    private String proposedConfigSnippet;

    @Column(name = "diff_preview", columnDefinition = "TEXT")
    private String diffPreview;

    @Column(name = "prerequisites_json", columnDefinition = "TEXT")
    private String prerequisitesJson;

    @Column(name = "compatibility_notes", columnDefinition = "TEXT")
    private String compatibilityNotes;

    @Column(name = "operational_impact", columnDefinition = "TEXT")
    private String operationalImpact;

    @Column(name = "side_effects", columnDefinition = "TEXT")
    private String sideEffects;

    @Column(name = "verification_instructions", nullable = false, columnDefinition = "TEXT")
    private String verificationInstructions;

    @Column(name = "limitations", nullable = false, columnDefinition = "TEXT")
    private String limitations;

    @Column(name = "references_json", columnDefinition = "TEXT")
    private String referencesJson;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 32)
    private RemediationPlanStatus status = RemediationPlanStatus.PROPOSED;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected RemediationRecommendationEntity() {
    }

    public RemediationRecommendationEntity(
            UUID id, UUID organizationId, UUID projectId, UUID scanId, String sourceRevision,
            UUID riskRunId, UUID graphSnapshotId, UUID findingId, UUID ruleVersionId, String ruleCode,
            String findingCategory, RemediationActionType actionType, RemediationApplicability applicabilityStatus,
            String title, String description, String correctiveAction, String cveId, String componentName,
            String ecosystem, String installedVersion, String fixedVersion, String fixSource, boolean fixAvailable,
            Integer dependencyDepth, String dependencyType, String dependencyPath, boolean kevListed,
            BigDecimal baselineDcrsScore, BigDecimal evidenceCoveragePercent, boolean simulationSupported,
            boolean manualReviewRequired, RemediationEffort effort, BigDecimal priorityScore, int priorityRank,
            String priorityRationale, String algorithmVersion, String affectedFile, Integer affectedLine,
            boolean diffAvailable, String originalConfigSnippet, String proposedConfigSnippet, String diffPreview,
            String prerequisitesJson, String compatibilityNotes, String operationalImpact, String sideEffects,
            String verificationInstructions, String limitations, String referencesJson,
            RemediationPlanStatus status, Instant createdAt
    ) {
        this.id = id != null ? id : UUID.randomUUID();
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.scanId = scanId;
        this.sourceRevision = sourceRevision;
        this.riskRunId = riskRunId;
        this.graphSnapshotId = graphSnapshotId;
        this.findingId = findingId;
        this.ruleVersionId = ruleVersionId;
        this.ruleCode = ruleCode;
        this.findingCategory = findingCategory;
        this.actionType = actionType;
        this.applicabilityStatus = applicabilityStatus;
        this.title = title;
        this.description = description;
        this.correctiveAction = correctiveAction;
        this.cveId = cveId;
        this.componentName = componentName;
        this.ecosystem = ecosystem;
        this.installedVersion = installedVersion;
        this.fixedVersion = fixedVersion;
        this.fixSource = fixSource;
        this.fixAvailable = fixAvailable;
        this.dependencyDepth = dependencyDepth;
        this.dependencyType = dependencyType;
        this.dependencyPath = dependencyPath;
        this.kevListed = kevListed;
        this.baselineDcrsScore = baselineDcrsScore;
        this.evidenceCoveragePercent = evidenceCoveragePercent;
        this.simulationSupported = simulationSupported;
        this.manualReviewRequired = manualReviewRequired;
        this.effort = effort;
        this.priorityScore = priorityScore;
        this.priorityRank = priorityRank;
        this.priorityRationale = priorityRationale;
        this.algorithmVersion = algorithmVersion;
        this.affectedFile = affectedFile;
        this.affectedLine = affectedLine;
        this.diffAvailable = diffAvailable;
        this.originalConfigSnippet = originalConfigSnippet;
        this.proposedConfigSnippet = proposedConfigSnippet;
        this.diffPreview = diffPreview;
        this.prerequisitesJson = prerequisitesJson;
        this.compatibilityNotes = compatibilityNotes;
        this.operationalImpact = operationalImpact;
        this.sideEffects = sideEffects;
        this.verificationInstructions = verificationInstructions;
        this.limitations = limitations;
        this.referencesJson = referencesJson;
        this.status = status != null ? status : RemediationPlanStatus.PROPOSED;
        this.createdAt = createdAt != null ? createdAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (createdAt == null) createdAt = Instant.now(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getProjectId() { return projectId; }
    public UUID getScanId() { return scanId; }
    public String getSourceRevision() { return sourceRevision; }
    public UUID getRiskRunId() { return riskRunId; }
    public UUID getGraphSnapshotId() { return graphSnapshotId; }
    public UUID getFindingId() { return findingId; }
    public UUID getRuleVersionId() { return ruleVersionId; }
    public String getRuleCode() { return ruleCode; }
    public String getFindingCategory() { return findingCategory; }
    public RemediationActionType getActionType() { return actionType; }
    public RemediationApplicability getApplicabilityStatus() { return applicabilityStatus; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public String getCorrectiveAction() { return correctiveAction; }
    public String getCveId() { return cveId; }
    public String getComponentName() { return componentName; }
    public String getEcosystem() { return ecosystem; }
    public String getInstalledVersion() { return installedVersion; }
    public String getFixedVersion() { return fixedVersion; }
    public String getFixSource() { return fixSource; }
    public boolean isFixAvailable() { return fixAvailable; }
    public Integer getDependencyDepth() { return dependencyDepth; }
    public String getDependencyType() { return dependencyType; }
    public String getDependencyPath() { return dependencyPath; }
    public boolean isKevListed() { return kevListed; }
    public BigDecimal getBaselineDcrsScore() { return baselineDcrsScore; }
    public BigDecimal getEvidenceCoveragePercent() { return evidenceCoveragePercent; }
    public boolean isSimulationSupported() { return simulationSupported; }
    public boolean isManualReviewRequired() { return manualReviewRequired; }
    public RemediationEffort getEffort() { return effort; }
    public BigDecimal getPriorityScore() { return priorityScore; }
    public void setPriorityScore(BigDecimal priorityScore) { this.priorityScore = priorityScore; }
    public int getPriorityRank() { return priorityRank; }
    public void setPriorityRank(int priorityRank) { this.priorityRank = priorityRank; }
    public String getPriorityRationale() { return priorityRationale; }
    public void setPriorityRationale(String priorityRationale) { this.priorityRationale = priorityRationale; }
    public String getAlgorithmVersion() { return algorithmVersion; }
    public String getAffectedFile() { return affectedFile; }
    public Integer getAffectedLine() { return affectedLine; }
    public boolean isDiffAvailable() { return diffAvailable; }
    public String getOriginalConfigSnippet() { return originalConfigSnippet; }
    public String getProposedConfigSnippet() { return proposedConfigSnippet; }
    public String getDiffPreview() { return diffPreview; }
    public String getPrerequisitesJson() { return prerequisitesJson; }
    public String getCompatibilityNotes() { return compatibilityNotes; }
    public String getOperationalImpact() { return operationalImpact; }
    public String getSideEffects() { return sideEffects; }
    public String getVerificationInstructions() { return verificationInstructions; }
    public String getLimitations() { return limitations; }
    public String getReferencesJson() { return referencesJson; }
    public RemediationPlanStatus getStatus() { return status; }
    public void setStatus(RemediationPlanStatus status) { this.status = status; }
    public Instant getCreatedAt() { return createdAt; }
}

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
import java.time.Instant;
import java.util.UUID;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "remediation_rule_versions")
public class RemediationRuleVersionEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "rule_id", nullable = false)
    private UUID ruleId;

    @Column(name = "version_label", nullable = false, length = 32)
    private String versionLabel;

    @Column(name = "scanner_rule_patterns_json", nullable = false, columnDefinition = "TEXT")
    private String scannerRulePatternsJson;

    @Column(name = "supported_technologies_json", nullable = false, columnDefinition = "TEXT")
    private String supportedTechnologiesJson;

    @Column(name = "applicability_conditions", nullable = false, columnDefinition = "TEXT")
    private String applicabilityConditions;

    @Enumerated(EnumType.STRING)
    @Column(name = "action_type", nullable = false, length = 48)
    private RemediationActionType actionType;

    @Column(name = "recommendation_title", nullable = false, length = 255)
    private String recommendationTitle;

    @Column(name = "recommendation_description", nullable = false, columnDefinition = "TEXT")
    private String recommendationDescription;

    @Column(name = "corrective_action", nullable = false, columnDefinition = "TEXT")
    private String correctiveAction;

    @Column(name = "required_evidence", nullable = false, columnDefinition = "TEXT")
    private String requiredEvidence;

    @Column(name = "prerequisites_json", nullable = false, columnDefinition = "TEXT")
    private String prerequisitesJson;

    @Column(name = "compatibility_considerations", nullable = false, columnDefinition = "TEXT")
    private String compatibilityConsiderations;

    @Column(name = "operational_impact", nullable = false, columnDefinition = "TEXT")
    private String operationalImpact;

    @Column(name = "verification_method", nullable = false, length = 255)
    private String verificationMethod;

    @Column(name = "documentation_refs_json", nullable = false, columnDefinition = "TEXT")
    private String documentationRefsJson;

    @Column(name = "limitations", nullable = false, columnDefinition = "TEXT")
    private String limitations;

    @Enumerated(EnumType.STRING)
    @Column(name = "default_effort", nullable = false, length = 16)
    private RemediationEffort defaultEffort;

    @Column(name = "active", nullable = false)
    private boolean active;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected RemediationRuleVersionEntity() {
    }

    public RemediationRuleVersionEntity(
            UUID id, UUID ruleId, String versionLabel, String scannerRulePatternsJson,
            String supportedTechnologiesJson, String applicabilityConditions, RemediationActionType actionType,
            String recommendationTitle, String recommendationDescription, String correctiveAction,
            String requiredEvidence, String prerequisitesJson, String compatibilityConsiderations,
            String operationalImpact, String verificationMethod, String documentationRefsJson,
            String limitations, RemediationEffort defaultEffort, boolean active, Instant createdAt
    ) {
        this.id = id != null ? id : UUID.randomUUID();
        this.ruleId = ruleId;
        this.versionLabel = versionLabel;
        this.scannerRulePatternsJson = scannerRulePatternsJson;
        this.supportedTechnologiesJson = supportedTechnologiesJson;
        this.applicabilityConditions = applicabilityConditions;
        this.actionType = actionType;
        this.recommendationTitle = recommendationTitle;
        this.recommendationDescription = recommendationDescription;
        this.correctiveAction = correctiveAction;
        this.requiredEvidence = requiredEvidence;
        this.prerequisitesJson = prerequisitesJson;
        this.compatibilityConsiderations = compatibilityConsiderations;
        this.operationalImpact = operationalImpact;
        this.verificationMethod = verificationMethod;
        this.documentationRefsJson = documentationRefsJson;
        this.limitations = limitations;
        this.defaultEffort = defaultEffort;
        this.active = active;
        this.createdAt = createdAt != null ? createdAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (createdAt == null) createdAt = Instant.now(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getRuleId() { return ruleId; }
    public String getVersionLabel() { return versionLabel; }
    public String getScannerRulePatternsJson() { return scannerRulePatternsJson; }
    public String getSupportedTechnologiesJson() { return supportedTechnologiesJson; }
    public String getApplicabilityConditions() { return applicabilityConditions; }
    public RemediationActionType getActionType() { return actionType; }
    public String getRecommendationTitle() { return recommendationTitle; }
    public String getRecommendationDescription() { return recommendationDescription; }
    public String getCorrectiveAction() { return correctiveAction; }
    public String getRequiredEvidence() { return requiredEvidence; }
    public String getPrerequisitesJson() { return prerequisitesJson; }
    public String getCompatibilityConsiderations() { return compatibilityConsiderations; }
    public String getOperationalImpact() { return operationalImpact; }
    public String getVerificationMethod() { return verificationMethod; }
    public String getDocumentationRefsJson() { return documentationRefsJson; }
    public String getLimitations() { return limitations; }
    public RemediationEffort getDefaultEffort() { return defaultEffort; }
    public boolean isActive() { return active; }
    public Instant getCreatedAt() { return createdAt; }
}

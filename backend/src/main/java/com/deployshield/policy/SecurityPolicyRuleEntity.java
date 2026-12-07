package com.deployshield.policy;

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
import java.util.UUID;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "security_policy_rules")
public class SecurityPolicyRuleEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "policy_version_id", nullable = false)
    private UUID policyVersionId;

    @Column(name = "rule_order", nullable = false)
    private int ruleOrder;

    @Column(name = "rule_code", nullable = false, length = 80)
    private String ruleCode;

    @Column(name = "rule_type", nullable = false, length = 64)
    private String ruleType;

    @Column(name = "name", nullable = false, length = 180)
    private String name;

    @Enumerated(EnumType.STRING)
    @Column(name = "category", nullable = false, length = 32)
    private PolicyRuleCategory category;

    @Enumerated(EnumType.STRING)
    @Column(name = "operator", nullable = false, length = 24)
    private PolicyOperator operator;

    @Column(name = "threshold_json", nullable = false, columnDefinition = "TEXT")
    private String thresholdJson;

    @Column(name = "required_evidence_json", nullable = false, columnDefinition = "TEXT")
    private String requiredEvidenceJson;

    @Column(name = "evaluation_scope", nullable = false, length = 32)
    private String evaluationScope;

    @Column(name = "severity", nullable = false, length = 16)
    private String severity;

    @Enumerated(EnumType.STRING)
    @Column(name = "enforcement_mode", nullable = false, length = 16)
    private PolicyEnforcementMode enforcementMode;

    @Enumerated(EnumType.STRING)
    @Column(name = "missing_evidence_behavior", nullable = false, length = 24)
    private MissingEvidenceBehavior missingEvidenceBehavior;

    @Column(name = "exception_eligible", nullable = false)
    private boolean exceptionEligible;

    @Column(name = "explanation_template", nullable = false, columnDefinition = "TEXT")
    private String explanationTemplate;

    @Column(name = "standards_refs_json", columnDefinition = "TEXT")
    private String standardsRefsJson;

    protected SecurityPolicyRuleEntity() {}

    public SecurityPolicyRuleEntity(
            UUID organizationId, UUID policyVersionId, int ruleOrder, String ruleCode, String ruleType,
            String name, PolicyRuleCategory category, PolicyOperator operator, String thresholdJson,
            String requiredEvidenceJson, String evaluationScope, String severity,
            PolicyEnforcementMode enforcementMode, MissingEvidenceBehavior missingEvidenceBehavior,
            boolean exceptionEligible, String explanationTemplate, String standardsRefsJson
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.policyVersionId = policyVersionId;
        this.ruleOrder = ruleOrder;
        this.ruleCode = ruleCode;
        this.ruleType = ruleType;
        this.name = name;
        this.category = category;
        this.operator = operator;
        this.thresholdJson = thresholdJson;
        this.requiredEvidenceJson = requiredEvidenceJson;
        this.evaluationScope = evaluationScope;
        this.severity = severity;
        this.enforcementMode = enforcementMode;
        this.missingEvidenceBehavior = missingEvidenceBehavior;
        this.exceptionEligible = exceptionEligible;
        this.explanationTemplate = explanationTemplate;
        this.standardsRefsJson = standardsRefsJson;
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getPolicyVersionId() { return policyVersionId; }
    public int getRuleOrder() { return ruleOrder; }
    public String getRuleCode() { return ruleCode; }
    public String getRuleType() { return ruleType; }
    public String getName() { return name; }
    public PolicyRuleCategory getCategory() { return category; }
    public PolicyOperator getOperator() { return operator; }
    public String getThresholdJson() { return thresholdJson; }
    public String getRequiredEvidenceJson() { return requiredEvidenceJson; }
    public String getEvaluationScope() { return evaluationScope; }
    public String getSeverity() { return severity; }
    public PolicyEnforcementMode getEnforcementMode() { return enforcementMode; }
    public MissingEvidenceBehavior getMissingEvidenceBehavior() { return missingEvidenceBehavior; }
    public boolean isExceptionEligible() { return exceptionEligible; }
    public String getExplanationTemplate() { return explanationTemplate; }
    public String getStandardsRefsJson() { return standardsRefsJson; }
}

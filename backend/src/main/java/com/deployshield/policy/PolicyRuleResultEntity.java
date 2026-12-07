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
@Table(name = "policy_rule_results")
public class PolicyRuleResultEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "evaluation_run_id", nullable = false)
    private UUID evaluationRunId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "policy_id", nullable = false)
    private UUID policyId;

    @Column(name = "policy_version_id", nullable = false)
    private UUID policyVersionId;

    @Column(name = "rule_id")
    private UUID ruleId;

    @Column(name = "rule_code", nullable = false, length = 80)
    private String ruleCode;

    @Column(name = "rule_type", nullable = false, length = 64)
    private String ruleType;

    @Column(name = "rule_name", nullable = false, length = 180)
    private String ruleName;

    @Enumerated(EnumType.STRING)
    @Column(name = "category", nullable = false, length = 32)
    private PolicyRuleCategory category;

    @Enumerated(EnumType.STRING)
    @Column(name = "enforcement_mode", nullable = false, length = 16)
    private PolicyEnforcementMode enforcementMode;

    @Enumerated(EnumType.STRING)
    @Column(name = "outcome", nullable = false, length = 24)
    private PolicyRuleOutcome outcome;

    @Enumerated(EnumType.STRING)
    @Column(name = "operator", nullable = false, length = 24)
    private PolicyOperator operator;

    @Column(name = "observed_value", length = 255)
    private String observedValue;

    @Column(name = "required_value", length = 255)
    private String requiredValue;

    @Column(name = "missing_evidence", length = 255)
    private String missingEvidence;

    @Column(name = "exception_eligible", nullable = false)
    private boolean exceptionEligible;

    @Column(name = "exception_applied", nullable = false)
    private boolean exceptionApplied;

    @Column(name = "applied_exception_id")
    private UUID appliedExceptionId;

    @Column(name = "explanation", nullable = false, columnDefinition = "TEXT")
    private String explanation;

    @Column(name = "standards_refs_json", columnDefinition = "TEXT")
    private String standardsRefsJson;

    protected PolicyRuleResultEntity() {}

    public PolicyRuleResultEntity(
            UUID id, UUID evaluationRunId, UUID organizationId, UUID policyId, UUID policyVersionId,
            UUID ruleId, String ruleCode, String ruleType, String ruleName, PolicyRuleCategory category,
            PolicyEnforcementMode enforcementMode, PolicyRuleOutcome outcome, PolicyOperator operator,
            String observedValue, String requiredValue, String missingEvidence,
            boolean exceptionEligible, boolean exceptionApplied, UUID appliedExceptionId,
            String explanation, String standardsRefsJson
    ) {
        this.id = id != null ? id : UUID.randomUUID();
        this.evaluationRunId = evaluationRunId;
        this.organizationId = organizationId;
        this.policyId = policyId;
        this.policyVersionId = policyVersionId;
        this.ruleId = ruleId;
        this.ruleCode = ruleCode;
        this.ruleType = ruleType;
        this.ruleName = ruleName;
        this.category = category;
        this.enforcementMode = enforcementMode;
        this.outcome = outcome;
        this.operator = operator;
        this.observedValue = observedValue;
        this.requiredValue = requiredValue;
        this.missingEvidence = missingEvidence;
        this.exceptionEligible = exceptionEligible;
        this.exceptionApplied = exceptionApplied;
        this.appliedExceptionId = appliedExceptionId;
        this.explanation = explanation;
        this.standardsRefsJson = standardsRefsJson;
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getEvaluationRunId() { return evaluationRunId; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getPolicyId() { return policyId; }
    public UUID getPolicyVersionId() { return policyVersionId; }
    public UUID getRuleId() { return ruleId; }
    public String getRuleCode() { return ruleCode; }
    public String getRuleType() { return ruleType; }
    public String getRuleName() { return ruleName; }
    public PolicyRuleCategory getCategory() { return category; }
    public PolicyEnforcementMode getEnforcementMode() { return enforcementMode; }
    public PolicyRuleOutcome getOutcome() { return outcome; }
    public PolicyOperator getOperator() { return operator; }
    public String getObservedValue() { return observedValue; }
    public String getRequiredValue() { return requiredValue; }
    public String getMissingEvidence() { return missingEvidence; }
    public boolean isExceptionEligible() { return exceptionEligible; }
    public boolean isExceptionApplied() { return exceptionApplied; }
    public UUID getAppliedExceptionId() { return appliedExceptionId; }
    public String getExplanation() { return explanation; }
    public String getStandardsRefsJson() { return standardsRefsJson; }
}

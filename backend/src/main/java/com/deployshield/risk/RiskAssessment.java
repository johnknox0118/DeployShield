package com.deployshield.risk;

import com.deployshield.common.BaseEntity;
import com.deployshield.finding.Finding;
import com.deployshield.project.Project;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;

@Entity
@Table(name = "risk_assessments")
public class RiskAssessment extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "finding_id", nullable = false, unique = true)
    private Finding finding;

    @Column(name = "base_risk", nullable = false)
    private int baseRisk;

    @Column(name = "contextual_risk", nullable = false)
    private int contextualRisk;

    @Column(name = "exposure_score", nullable = false)
    private int exposureScore;

    @Column(name = "privilege_score", nullable = false)
    private int privilegeScore;

    @Column(name = "sensitivity_score", nullable = false)
    private int sensitivityScore;

    @Column(name = "environment_score", nullable = false)
    private int environmentScore;

    @Column(name = "fix_availability_score", nullable = false)
    private int fixAvailabilityScore;

    @Column(name = "policy_importance_score", nullable = false)
    private int policyImportanceScore;

    @Column(name = "explanation", nullable = false, columnDefinition = "TEXT")
    private String explanation;

    protected RiskAssessment() {
    }
}

package com.deployshield.remediation;

import com.deployshield.common.BaseEntity;
import com.deployshield.finding.Finding;
import com.deployshield.finding.Severity;
import com.deployshield.project.Project;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

@Entity
@Table(name = "remediation_actions")
public class RemediationActionEntity extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "finding_id", nullable = false)
    private Finding finding;

    @Column(name = "title", nullable = false, length = 255)
    private String title;

    @Enumerated(EnumType.STRING)
    @Column(name = "severity", nullable = false, length = 16)
    private Severity severity;

    @Column(name = "recommendation", nullable = false, columnDefinition = "TEXT")
    private String recommendation;

    @Column(name = "score_delta", nullable = false)
    private int scoreDelta;

    @Enumerated(EnumType.STRING)
    @Column(name = "effort", nullable = false, length = 16)
    private RemediationEffort effort;

    @Column(name = "policy_name", nullable = false, length = 120)
    private String policyName;

    @Column(name = "verification", nullable = false, length = 255)
    private String verification;

    @Enumerated(EnumType.STRING)
    @Column(name = "state", nullable = false, length = 24)
    private RemediationState state = RemediationState.PRIORITIZED;

    protected RemediationActionEntity() {
    }
}

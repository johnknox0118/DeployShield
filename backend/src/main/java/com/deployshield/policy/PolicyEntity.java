package com.deployshield.policy;

import com.deployshield.common.BaseEntity;
import com.deployshield.finding.Severity;
import com.deployshield.organization.Organization;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

@Entity
@Table(name = "policies")
public class PolicyEntity extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "organization_id", nullable = false)
    private Organization organization;

    @Column(name = "policy_code", nullable = false, length = 64)
    private String policyCode;

    @Column(name = "name", nullable = false, length = 160)
    private String name;

    @Column(name = "description", nullable = false, columnDefinition = "TEXT")
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(name = "severity", nullable = false, length = 16)
    private Severity severity;

    @Column(name = "blocking", nullable = false)
    private boolean blocking;

    @Column(name = "environment_scope", nullable = false, length = 24)
    private String environmentScope;

    @Column(name = "threshold", nullable = false)
    private int threshold;

    @Column(name = "enabled", nullable = false)
    private boolean enabled = true;

    protected PolicyEntity() {
    }
}

package com.deployshield.project;

import com.deployshield.common.BaseEntity;
import com.deployshield.common.Environment;
import com.deployshield.deployment.GateResult;
import com.deployshield.organization.Organization;
import com.deployshield.user.User;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "projects")
public class Project extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "organization_id", nullable = false)
    private Organization organization;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "created_by_user_id", nullable = false)
    private User createdBy;

    @Column(name = "name", nullable = false, length = 80)
    private String name;

    @Column(name = "description", length = 500)
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(name = "environment", nullable = false, length = 24)
    private Environment environment;

    @Enumerated(EnumType.STRING)
    @Column(name = "repo_type", nullable = false, length = 24)
    private RepoType repoType;

    @Column(name = "technology", nullable = false, length = 80)
    private String technology;

    @Column(name = "latest_scan_at")
    private Instant latestScanAt;

    @Column(name = "risk_score", nullable = false)
    private int riskScore;

    @Column(name = "critical_count", nullable = false)
    private int criticalCount;

    @Column(name = "high_count", nullable = false)
    private int highCount;

    @Column(name = "medium_count", nullable = false)
    private int mediumCount;

    @Column(name = "low_count", nullable = false)
    private int lowCount;

    @Enumerated(EnumType.STRING)
    @Column(name = "gate_result", nullable = false, length = 16)
    private GateResult gateResult = GateResult.PASS;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private ProjectStatus status = ProjectStatus.ACTIVE;

    protected Project() {
    }

    public Project(
            Organization organization,
            User createdBy,
            String name,
            String description,
            Environment environment,
            RepoType repoType,
            String technology
    ) {
        this.organization = organization;
        this.createdBy = createdBy;
        this.name = name;
        this.description = description;
        this.environment = environment;
        this.repoType = repoType;
        this.technology = technology;
    }

    public Organization getOrganization() {
        return organization;
    }

    public User getCreatedBy() {
        return createdBy;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public Environment getEnvironment() {
        return environment;
    }

    public void setEnvironment(Environment environment) {
        this.environment = environment;
    }

    public RepoType getRepoType() {
        return repoType;
    }

    public String getTechnology() {
        return technology;
    }

    public void setTechnology(String technology) {
        this.technology = technology;
    }

    public Instant getLatestScanAt() {
        return latestScanAt;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(int riskScore) {
        this.riskScore = Math.max(0, Math.min(100, riskScore));
    }

    public int getCriticalCount() {
        return criticalCount;
    }

    public int getHighCount() {
        return highCount;
    }

    public int getMediumCount() {
        return mediumCount;
    }

    public int getLowCount() {
        return lowCount;
    }

    public GateResult getGateResult() {
        return gateResult;
    }

    public ProjectStatus getStatus() {
        return status;
    }

    public void setStatus(ProjectStatus status) {
        this.status = status;
    }

    public void updateScanSeveritySummary(Instant latestScanAt, int criticalCount, int highCount, int mediumCount, int lowCount) {
        this.latestScanAt = latestScanAt;
        this.criticalCount = Math.max(0, criticalCount);
        this.highCount = Math.max(0, highCount);
        this.mediumCount = Math.max(0, mediumCount);
        this.lowCount = Math.max(0, lowCount);
    }
}

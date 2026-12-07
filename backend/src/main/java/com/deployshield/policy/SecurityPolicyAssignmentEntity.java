package com.deployshield.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "security_policy_assignments")
public class SecurityPolicyAssignmentEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "policy_id", nullable = false)
    private UUID policyId;

    @Column(name = "project_id")
    private UUID projectId;

    @Column(name = "environment_scope", nullable = false, length = 24)
    private String environmentScope;

    @Column(name = "created_by_email", length = 254)
    private String createdByEmail;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected SecurityPolicyAssignmentEntity() {}

    public SecurityPolicyAssignmentEntity(
            UUID organizationId, UUID policyId, UUID projectId, String environmentScope, String createdByEmail, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.policyId = policyId;
        this.projectId = projectId;
        this.environmentScope = environmentScope;
        this.createdByEmail = createdByEmail;
        this.createdAt = now != null ? now : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (createdAt == null) createdAt = Instant.now(); }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getPolicyId() { return policyId; }
    public UUID getProjectId() { return projectId; }
    public String getEnvironmentScope() { return environmentScope; }
    public String getCreatedByEmail() { return createdByEmail; }
    public Instant getCreatedAt() { return createdAt; }
}

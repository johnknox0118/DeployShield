package com.deployshield.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "security_policy_versions")
public class SecurityPolicyVersionEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "policy_id", nullable = false)
    private UUID policyId;

    @Column(name = "version_number", nullable = false)
    private int versionNumber;

    @Column(name = "version_label", nullable = false, length = 40)
    private String versionLabel;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 20)
    private PolicyStatus status = PolicyStatus.DRAFT;

    @Column(name = "change_description", columnDefinition = "TEXT")
    private String changeDescription;

    @Column(name = "rules_payload_json", nullable = false, columnDefinition = "TEXT")
    private String rulesPayloadJson;

    @Column(name = "immutable_checksum", length = 64)
    private String immutableChecksum;

    @Column(name = "effective_from")
    private Instant effectiveFrom;

    @Column(name = "created_by_email", length = 254)
    private String createdByEmail;

    @Column(name = "activated_by_email", length = 254)
    private String activatedByEmail;

    @Column(name = "activated_at")
    private Instant activatedAt;

    @Version
    @Column(name = "version_lock", nullable = false)
    private long versionLock;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected SecurityPolicyVersionEntity() {}

    public SecurityPolicyVersionEntity(
            UUID organizationId, UUID policyId, int versionNumber, String versionLabel, PolicyStatus status,
            String changeDescription, String rulesPayloadJson, String immutableChecksum, Instant effectiveFrom,
            String createdByEmail, Instant now
    ) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.policyId = policyId;
        this.versionNumber = versionNumber;
        this.versionLabel = versionLabel;
        this.status = status != null ? status : PolicyStatus.DRAFT;
        this.changeDescription = changeDescription;
        this.rulesPayloadJson = rulesPayloadJson;
        this.immutableChecksum = immutableChecksum;
        this.effectiveFrom = effectiveFrom;
        this.createdByEmail = createdByEmail;
        this.createdAt = now != null ? now : Instant.now();
        this.updatedAt = this.createdAt;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = Instant.now();
        if (updatedAt == null) updatedAt = createdAt;
    }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public UUID getPolicyId() { return policyId; }
    public int getVersionNumber() { return versionNumber; }
    public String getVersionLabel() { return versionLabel; }
    public PolicyStatus getStatus() { return status; }
    public void setStatus(PolicyStatus status) { this.status = status; }
    public String getChangeDescription() { return changeDescription; }
    public void setChangeDescription(String changeDescription) { this.changeDescription = changeDescription; }
    public String getRulesPayloadJson() { return rulesPayloadJson; }
    public void setRulesPayloadJson(String rulesPayloadJson) { this.rulesPayloadJson = rulesPayloadJson; }
    public String getImmutableChecksum() { return immutableChecksum; }
    public void setImmutableChecksum(String immutableChecksum) { this.immutableChecksum = immutableChecksum; }
    public Instant getEffectiveFrom() { return effectiveFrom; }
    public void setEffectiveFrom(Instant effectiveFrom) { this.effectiveFrom = effectiveFrom; }
    public String getCreatedByEmail() { return createdByEmail; }
    public String getActivatedByEmail() { return activatedByEmail; }
    public void setActivatedByEmail(String activatedByEmail) { this.activatedByEmail = activatedByEmail; }
    public Instant getActivatedAt() { return activatedAt; }
    public void setActivatedAt(Instant activatedAt) { this.activatedAt = activatedAt; }
    public long getVersionLock() { return versionLock; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}

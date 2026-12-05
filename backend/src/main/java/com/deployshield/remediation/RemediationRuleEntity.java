package com.deployshield.remediation;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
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
@Table(name = "remediation_rules")
public class RemediationRuleEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "rule_code", nullable = false, unique = true, length = 80)
    private String ruleCode;

    @Column(name = "finding_category", nullable = false, length = 32)
    private String findingCategory;

    @Column(name = "name", nullable = false, length = 200)
    private String name;

    @Column(name = "system_baseline", nullable = false)
    private boolean systemBaseline;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected RemediationRuleEntity() {
    }

    public RemediationRuleEntity(UUID id, String ruleCode, String findingCategory, String name, boolean systemBaseline, Instant createdAt) {
        this.id = id != null ? id : UUID.randomUUID();
        this.ruleCode = ruleCode;
        this.findingCategory = findingCategory;
        this.name = name;
        this.systemBaseline = systemBaseline;
        this.createdAt = createdAt != null ? createdAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (createdAt == null) createdAt = Instant.now(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public String getRuleCode() { return ruleCode; }
    public String getFindingCategory() { return findingCategory; }
    public String getName() { return name; }
    public boolean isSystemBaseline() { return systemBaseline; }
    public Instant getCreatedAt() { return createdAt; }
}

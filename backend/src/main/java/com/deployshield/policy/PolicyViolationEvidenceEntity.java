package com.deployshield.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PostLoad;
import jakarta.persistence.PostPersist;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import java.util.UUID;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "policy_violation_evidence")
public class PolicyViolationEvidenceEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "rule_result_id", nullable = false)
    private UUID ruleResultId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "evidence_kind", nullable = false, length = 48)
    private String evidenceKind;

    @Column(name = "finding_id")
    private UUID findingId;

    @Column(name = "source_file", length = 512)
    private String sourceFile;

    @Column(name = "line_start")
    private Integer lineStart;

    @Column(name = "certainty", nullable = false, length = 24)
    private String certainty;

    @Column(name = "summary", nullable = false, columnDefinition = "TEXT")
    private String summary;

    protected PolicyViolationEvidenceEntity() {}

    public PolicyViolationEvidenceEntity(
            UUID ruleResultId, UUID organizationId, String evidenceKind, UUID findingId,
            String sourceFile, Integer lineStart, String certainty, String summary
    ) {
        this.id = UUID.randomUUID();
        this.ruleResultId = ruleResultId;
        this.organizationId = organizationId;
        this.evidenceKind = evidenceKind;
        this.findingId = findingId;
        this.sourceFile = sourceFile;
        this.lineStart = lineStart;
        this.certainty = certainty;
        this.summary = summary;
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getRuleResultId() { return ruleResultId; }
    public UUID getOrganizationId() { return organizationId; }
    public String getEvidenceKind() { return evidenceKind; }
    public UUID getFindingId() { return findingId; }
    public String getSourceFile() { return sourceFile; }
    public Integer getLineStart() { return lineStart; }
    public String getCertainty() { return certainty; }
    public String getSummary() { return summary; }
}

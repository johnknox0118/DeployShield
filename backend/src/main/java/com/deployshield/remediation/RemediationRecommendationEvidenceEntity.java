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
@Table(name = "remediation_recommendation_evidence")
public class RemediationRecommendationEvidenceEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Transient
    private boolean isNew = true;

    @Column(name = "recommendation_id", nullable = false)
    private UUID recommendationId;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "evidence_kind", nullable = false, length = 64)
    private String evidenceKind;

    @Column(name = "source_file", length = 512)
    private String sourceFile;

    @Column(name = "line_start")
    private Integer lineStart;

    @Column(name = "certainty", nullable = false, length = 24)
    private String certainty;

    @Column(name = "summary", nullable = false, columnDefinition = "TEXT")
    private String summary;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected RemediationRecommendationEvidenceEntity() {
    }

    public RemediationRecommendationEvidenceEntity(
            UUID recommendationId, UUID organizationId, String evidenceKind,
            String sourceFile, Integer lineStart, String certainty, String summary, Instant createdAt
    ) {
        this.id = UUID.randomUUID();
        this.recommendationId = recommendationId;
        this.organizationId = organizationId;
        this.evidenceKind = evidenceKind;
        this.sourceFile = sourceFile;
        this.lineStart = lineStart;
        this.certainty = certainty;
        this.summary = summary;
        this.createdAt = createdAt != null ? createdAt : Instant.now();
    }

    @PrePersist void prePersist() { if (id == null) id = UUID.randomUUID(); if (createdAt == null) createdAt = Instant.now(); }
    @PostPersist @PostLoad void markNotNew() { this.isNew = false; }

    @Override public UUID getId() { return id; }
    @Override public boolean isNew() { return isNew || id == null; }
    public UUID getRecommendationId() { return recommendationId; }
    public UUID getOrganizationId() { return organizationId; }
    public String getEvidenceKind() { return evidenceKind; }
    public String getSourceFile() { return sourceFile; }
    public Integer getLineStart() { return lineStart; }
    public String getCertainty() { return certainty; }
    public String getSummary() { return summary; }
    public Instant getCreatedAt() { return createdAt; }
}

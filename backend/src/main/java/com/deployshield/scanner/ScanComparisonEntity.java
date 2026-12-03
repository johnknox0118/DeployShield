package com.deployshield.scanner;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "scan_comparisons")
public class ScanComparisonEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false, updatable = false)
    private UUID organizationId;

    @Column(name = "project_id", nullable = false, updatable = false)
    private UUID projectId;

    @Column(name = "baseline_scan_id", nullable = false, updatable = false)
    private UUID baselineScanId;

    @Column(name = "target_scan_id", nullable = false, updatable = false)
    private UUID targetScanId;

    @Column(name = "created_by_user_id")
    private UUID createdByUserId;

    @Column(name = "new_findings_count", nullable = false)
    private int newFindingsCount;

    @Column(name = "resolved_not_detected_count", nullable = false)
    private int resolvedNotDetectedCount;

    @Column(name = "persistent_findings_count", nullable = false)
    private int persistentFindingsCount;

    @Column(name = "changed_findings_count", nullable = false)
    private int changedFindingsCount;

    @Column(name = "added_components_count", nullable = false)
    private int addedComponentsCount;

    @Column(name = "removed_components_count", nullable = false)
    private int removedComponentsCount;

    @Column(name = "updated_components_count", nullable = false)
    private int updatedComponentsCount;

    @Column(name = "summary_json", nullable = false, columnDefinition = "TEXT")
    private String summaryJson;

    @Column(name = "limitations_json", nullable = false, columnDefinition = "TEXT")
    private String limitationsJson;

    @Column(name = "compared_at", nullable = false)
    private Instant comparedAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected ScanComparisonEntity() {
    }

    public ScanComparisonEntity(
            UUID organizationId,
            UUID projectId,
            UUID baselineScanId,
            UUID targetScanId,
            UUID createdByUserId,
            int newFindingsCount,
            int resolvedNotDetectedCount,
            int persistentFindingsCount,
            int changedFindingsCount,
            int addedComponentsCount,
            int removedComponentsCount,
            int updatedComponentsCount,
            String summaryJson,
            String limitationsJson,
            Instant comparedAt
    ) {
        this.organizationId = organizationId;
        this.projectId = projectId;
        this.baselineScanId = baselineScanId;
        this.targetScanId = targetScanId;
        this.createdByUserId = createdByUserId;
        this.newFindingsCount = newFindingsCount;
        this.resolvedNotDetectedCount = resolvedNotDetectedCount;
        this.persistentFindingsCount = persistentFindingsCount;
        this.changedFindingsCount = changedFindingsCount;
        this.addedComponentsCount = addedComponentsCount;
        this.removedComponentsCount = removedComponentsCount;
        this.updatedComponentsCount = updatedComponentsCount;
        this.summaryJson = summaryJson;
        this.limitationsJson = limitationsJson;
        this.comparedAt = comparedAt;
    }

    @PrePersist
    void prePersist() {
        if (id == null) id = UUID.randomUUID();
        if (createdAt == null) createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public int getNewFindingsCount() { return newFindingsCount; }
    public int getResolvedNotDetectedCount() { return resolvedNotDetectedCount; }
    public int getPersistentFindingsCount() { return persistentFindingsCount; }
    public int getChangedFindingsCount() { return changedFindingsCount; }
    public int getAddedComponentsCount() { return addedComponentsCount; }
    public int getRemovedComponentsCount() { return removedComponentsCount; }
    public int getUpdatedComponentsCount() { return updatedComponentsCount; }
    public Instant getComparedAt() { return comparedAt; }
}

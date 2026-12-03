package com.deployshield.intelligence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.time.LocalDate;

@Entity
@Table(name = "kev_catalog_entries")
public class KevCatalogEntryEntity {

    @Id
    @Column(name = "cve_id", length = 64)
    private String cveId;

    @Column(name = "vendor_project", nullable = false, length = 160)
    private String vendorProject;

    @Column(name = "product", nullable = false, length = 160)
    private String product;

    @Column(name = "vulnerability_name", nullable = false, length = 255)
    private String vulnerabilityName;

    @Column(name = "date_added", nullable = false)
    private LocalDate dateAdded;

    @Column(name = "short_description", columnDefinition = "TEXT")
    private String shortDescription;

    @Column(name = "required_action", columnDefinition = "TEXT")
    private String requiredAction;

    @Column(name = "due_date")
    private LocalDate dueDate;

    @Column(name = "known_ransomware_campaign_use", length = 40)
    private String knownRansomwareCampaignUse;

    @Column(name = "notes", columnDefinition = "TEXT")
    private String notes;

    @Column(name = "catalog_version", length = 64)
    private String catalogVersion;

    @Column(name = "date_released")
    private Instant dateReleased;

    @Column(name = "retrieved_at", nullable = false)
    private Instant retrievedAt;

    protected KevCatalogEntryEntity() {
    }

    public KevCatalogEntryEntity(
            String cveId, String vendorProject, String product, String vulnerabilityName, LocalDate dateAdded,
            String shortDescription, String requiredAction, LocalDate dueDate, String knownRansomwareCampaignUse,
            String notes, String catalogVersion, Instant dateReleased, Instant retrievedAt
    ) {
        this.cveId = cveId;
        this.vendorProject = vendorProject;
        this.product = product;
        this.vulnerabilityName = vulnerabilityName;
        this.dateAdded = dateAdded;
        this.shortDescription = shortDescription;
        this.requiredAction = requiredAction;
        this.dueDate = dueDate;
        this.knownRansomwareCampaignUse = knownRansomwareCampaignUse;
        this.notes = notes;
        this.catalogVersion = catalogVersion;
        this.dateReleased = dateReleased;
        this.retrievedAt = retrievedAt;
    }

    public String getCveId() { return cveId; }
    public String getVendorProject() { return vendorProject; }
    public String getProduct() { return product; }
    public String getVulnerabilityName() { return vulnerabilityName; }
    public LocalDate getDateAdded() { return dateAdded; }
    public String getShortDescription() { return shortDescription; }
    public String getRequiredAction() { return requiredAction; }
    public LocalDate getDueDate() { return dueDate; }
    public String getKnownRansomwareCampaignUse() { return knownRansomwareCampaignUse; }
    public String getNotes() { return notes; }
    public String getCatalogVersion() { return catalogVersion; }
    public Instant getDateReleased() { return dateReleased; }
    public Instant getRetrievedAt() { return retrievedAt; }
}

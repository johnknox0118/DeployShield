package com.deployshield.sbom;

import com.deployshield.common.BaseEntity;
import com.deployshield.project.Project;
import com.deployshield.scanner.Scan;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.util.UUID;

@Entity
@Table(name = "sbom_components")
public class SbomComponent extends BaseEntity {

    @Column(name = "organization_id", nullable = false, updatable = false)
    private UUID organizationId;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_id", nullable = false)
    private Scan scan;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "package_identity_id")
    private PackageIdentityEntity packageIdentity;

    @Column(name = "name", nullable = false, length = 255)
    private String name;

    @Column(name = "version", nullable = false, length = 120)
    private String version;

    @Column(name = "ecosystem", nullable = false, length = 64)
    private String ecosystem;

    @Enumerated(EnumType.STRING)
    @Column(name = "dependency_type", nullable = false, length = 16)
    private DependencyType dependencyType;

    @Column(name = "license", nullable = false, length = 255)
    private String license;

    @Column(name = "vulnerabilities_count", nullable = false)
    private int vulnerabilitiesCount;

    @Column(name = "fix_status", nullable = false, length = 32)
    private String fixStatus;

    @Column(name = "parent_component", length = 255)
    private String parentComponent;

    @Column(name = "bom_ref", length = 512)
    private String bomRef;

    @Column(name = "purl", length = 512)
    private String purl;

    @Column(name = "cpe", length = 255)
    private String cpe;

    @Column(name = "component_type", length = 40)
    private String componentType;

    @Column(name = "group_name", length = 180)
    private String groupName;

    @Column(name = "supplier", length = 180)
    private String supplier;

    @Column(name = "hashes_json", columnDefinition = "TEXT")
    private String hashesJson;

    @Column(name = "external_refs_json", columnDefinition = "TEXT")
    private String externalRefsJson;

    @Column(name = "license_expression", length = 255)
    private String licenseExpression;

    @Column(name = "license_source", length = 48)
    private String licenseSource;

    @Column(name = "relationship_confidence", nullable = false, length = 24)
    private String relationshipConfidence = "UNKNOWN";

    @Column(name = "dependency_depth")
    private Integer dependencyDepth;

    @Column(name = "source_location", length = 255)
    private String sourceLocation;

    protected SbomComponent() {
    }

    public SbomComponent(
            Project project,
            Scan scan,
            String name,
            String version,
            String ecosystem,
            DependencyType dependencyType,
            String license,
            int vulnerabilitiesCount,
            String fixStatus,
            String parentComponent
    ) {
        this.organizationId = project.getOrganization().getId();
        this.project = project;
        this.scan = scan;
        this.name = name;
        this.version = version;
        this.ecosystem = ecosystem;
        this.dependencyType = dependencyType;
        this.license = license;
        this.vulnerabilitiesCount = vulnerabilitiesCount;
        this.fixStatus = fixStatus;
        this.parentComponent = parentComponent;
        this.relationshipConfidence = "UNKNOWN";
    }

    public UUID getOrganizationId() { return organizationId; }
    public Project getProject() { return project; }
    public Scan getScan() { return scan; }
    public PackageIdentityEntity getPackageIdentity() { return packageIdentity; }
    public void setPackageIdentity(PackageIdentityEntity packageIdentity) { this.packageIdentity = packageIdentity; }
    public String getName() { return name; }
    public String getVersion() { return version; }
    public String getEcosystem() { return ecosystem; }
    public DependencyType getDependencyType() { return dependencyType; }
    public void setDependencyType(DependencyType dependencyType) { this.dependencyType = dependencyType; }
    public String getLicense() { return license; }
    public void setLicense(String license) { this.license = license; }
    public int getVulnerabilitiesCount() { return vulnerabilitiesCount; }
    public void setVulnerabilitiesCount(int vulnerabilitiesCount) { this.vulnerabilitiesCount = vulnerabilitiesCount; }
    public String getFixStatus() { return fixStatus; }
    public void setFixStatus(String fixStatus) { this.fixStatus = fixStatus; }
    public String getParentComponent() { return parentComponent; }
    public void setParentComponent(String parentComponent) { this.parentComponent = parentComponent; }
    public String getBomRef() { return bomRef; }
    public void setBomRef(String bomRef) { this.bomRef = bomRef; }
    public String getPurl() { return purl; }
    public void setPurl(String purl) { this.purl = purl; }
    public String getCpe() { return cpe; }
    public void setCpe(String cpe) { this.cpe = cpe; }
    public String getComponentType() { return componentType; }
    public void setComponentType(String componentType) { this.componentType = componentType; }
    public String getGroupName() { return groupName; }
    public void setGroupName(String groupName) { this.groupName = groupName; }
    public String getSupplier() { return supplier; }
    public void setSupplier(String supplier) { this.supplier = supplier; }
    public String getHashesJson() { return hashesJson; }
    public void setHashesJson(String hashesJson) { this.hashesJson = hashesJson; }
    public String getExternalRefsJson() { return externalRefsJson; }
    public void setExternalRefsJson(String externalRefsJson) { this.externalRefsJson = externalRefsJson; }
    public String getLicenseExpression() { return licenseExpression; }
    public void setLicenseExpression(String licenseExpression) { this.licenseExpression = licenseExpression; }
    public String getLicenseSource() { return licenseSource; }
    public void setLicenseSource(String licenseSource) { this.licenseSource = licenseSource; }
    public String getRelationshipConfidence() { return relationshipConfidence; }
    public void setRelationshipConfidence(String relationshipConfidence) { this.relationshipConfidence = relationshipConfidence; }
    public Integer getDependencyDepth() { return dependencyDepth; }
    public void setDependencyDepth(Integer dependencyDepth) { this.dependencyDepth = dependencyDepth; }
    public String getSourceLocation() { return sourceLocation; }
    public void setSourceLocation(String sourceLocation) { this.sourceLocation = sourceLocation; }
}

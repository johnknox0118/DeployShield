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

@Entity
@Table(name = "sbom_components")
public class SbomComponent extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_id", nullable = false)
    private Scan scan;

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
    }

    public Project getProject() {
        return project;
    }

    public Scan getScan() {
        return scan;
    }

    public String getName() {
        return name;
    }

    public String getVersion() {
        return version;
    }

    public String getEcosystem() {
        return ecosystem;
    }

    public DependencyType getDependencyType() {
        return dependencyType;
    }

    public String getLicense() {
        return license;
    }

    public int getVulnerabilitiesCount() {
        return vulnerabilitiesCount;
    }

    public String getFixStatus() {
        return fixStatus;
    }

    public String getParentComponent() {
        return parentComponent;
    }
}

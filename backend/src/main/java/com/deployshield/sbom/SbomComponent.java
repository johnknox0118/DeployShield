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

    @Column(name = "name", nullable = false, length = 180)
    private String name;

    @Column(name = "version", nullable = false, length = 80)
    private String version;

    @Column(name = "ecosystem", nullable = false, length = 40)
    private String ecosystem;

    @Enumerated(EnumType.STRING)
    @Column(name = "dependency_type", nullable = false, length = 16)
    private DependencyType dependencyType;

    @Column(name = "license", nullable = false, length = 80)
    private String license;

    @Column(name = "vulnerabilities_count", nullable = false)
    private int vulnerabilitiesCount;

    @Column(name = "fix_status", nullable = false, length = 32)
    private String fixStatus;

    @Column(name = "parent_component", length = 180)
    private String parentComponent;

    protected SbomComponent() {
    }
}

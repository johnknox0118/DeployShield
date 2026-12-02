package com.deployshield.finding;

import com.deployshield.common.BaseEntity;
import com.deployshield.common.Environment;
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
import java.time.Instant;

@Entity
@Table(name = "findings")
public class Finding extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_id", nullable = false)
    private Scan scan;

    @Column(name = "title", nullable = false, length = 255)
    private String title;

    @Column(name = "description", columnDefinition = "TEXT")
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(name = "type", nullable = false, length = 32)
    private FindingType type;

    @Enumerated(EnumType.STRING)
    @Column(name = "severity", nullable = false, length = 16)
    private Severity severity;

    @Column(name = "source", nullable = false, length = 80)
    private String source;

    @Column(name = "resource", length = 255)
    private String resource;

    @Column(name = "file_path", length = 512)
    private String filePath;

    @Column(name = "line_start")
    private Integer lineStart;

    @Column(name = "line_end")
    private Integer lineEnd;

    @Column(name = "cve", length = 64)
    private String cve;

    @Column(name = "policy_code", length = 64)
    private String policyCode;

    @Column(name = "package_name", length = 180)
    private String packageName;

    @Column(name = "installed_version", length = 80)
    private String installedVersion;

    @Column(name = "fixed_version", length = 80)
    private String fixedVersion;

    @Column(name = "context_score")
    private Integer contextScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private FindingStatus status = FindingStatus.OPEN;

    @Column(name = "fix_available", nullable = false)
    private boolean fixAvailable;

    @Column(name = "first_seen_at", nullable = false)
    private Instant firstSeenAt;

    @Column(name = "last_seen_at", nullable = false)
    private Instant lastSeenAt;

    @Enumerated(EnumType.STRING)
    @Column(name = "environment", length = 24)
    private Environment environment;

    @Column(name = "evidence", columnDefinition = "TEXT")
    private String evidence;

    protected Finding() {
    }
}

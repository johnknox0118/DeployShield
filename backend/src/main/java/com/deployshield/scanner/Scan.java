package com.deployshield.scanner;

import com.deployshield.common.BaseEntity;
import com.deployshield.common.Environment;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectSource;
import com.deployshield.user.User;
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
@Table(name = "scans")
public class Scan extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "source_id")
    private ProjectSource source;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "triggered_by_user_id", nullable = false)
    private User triggeredBy;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private ScanStatus status = ScanStatus.RUNNING;

    @Enumerated(EnumType.STRING)
    @Column(name = "environment", nullable = false, length = 24)
    private Environment environment;

    @Column(name = "policy_profile", nullable = false, length = 60)
    private String policyProfile;

    @Column(name = "scanners_csv", nullable = false, length = 255)
    private String scannersCsv;

    @Column(name = "findings_count", nullable = false)
    private int findingsCount;

    @Column(name = "started_at", nullable = false)
    private Instant startedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "version_tag", length = 64)
    private String versionTag;

    protected Scan() {
    }
}

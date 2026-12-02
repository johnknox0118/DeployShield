package com.deployshield.deployment;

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
@Table(name = "gate_evaluations")
public class GateEvaluationEntity extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "scan_id")
    private Scan scan;

    @Enumerated(EnumType.STRING)
    @Column(name = "environment", nullable = false, length = 24)
    private Environment environment;

    @Enumerated(EnumType.STRING)
    @Column(name = "result", nullable = false, length = 16)
    private GateResult result;

    @Column(name = "explanation", nullable = false, columnDefinition = "TEXT")
    private String explanation;

    @Column(name = "rules_json", nullable = false, columnDefinition = "TEXT")
    private String rulesJson;

    @Column(name = "evaluated_at", nullable = false)
    private Instant evaluatedAt;

    protected GateEvaluationEntity() {
    }
}

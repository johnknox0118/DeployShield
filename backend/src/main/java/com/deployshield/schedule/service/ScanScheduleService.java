package com.deployshield.schedule.service;

import com.deployshield.artifact.service.ArtifactScanService;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.Environment;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.project.ProjectRepository;
import com.deployshield.scanner.ScanService;
import com.deployshield.schedule.model.ScanScheduleCadence;
import com.deployshield.schedule.model.ScanScheduleEntity;
import com.deployshield.schedule.model.ScanScheduleTargetType;
import com.deployshield.schedule.repository.ScanScheduleRepository;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.scheduling.support.CronExpression;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ScanScheduleService {

    private static final Logger log = LoggerFactory.getLogger(ScanScheduleService.class);

    public record CreateScheduleRequest(
            @NotNull UUID projectId,
            @NotNull ScanScheduleTargetType targetType,
            UUID artifactId,
            @NotBlank String name,
            @NotNull ScanScheduleCadence cadence,
            String cronExpression,
            String environment
    ) {}

    private final ScanScheduleRepository scheduleRepository;
    private final ProjectRepository projectRepository;
    private final ArtifactScanService artifactScanService;
    private final ScanService scanService;
    private final AuditService auditService;

    public ScanScheduleService(
            ScanScheduleRepository scheduleRepository,
            ProjectRepository projectRepository,
            ArtifactScanService artifactScanService,
            ScanService scanService,
            AuditService auditService
    ) {
        this.scheduleRepository = scheduleRepository;
        this.projectRepository = projectRepository;
        this.artifactScanService = artifactScanService;
        this.scanService = scanService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public List<ScanScheduleEntity> list(UUID organizationId) {
        return scheduleRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId);
    }

    @Transactional
    public ScanScheduleEntity create(
            DeployShieldPrincipal principal,
            CreateScheduleRequest req,
            String sourceIp
    ) {
        projectRepository.findByIdAndOrganizationId(req.projectId(), principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        if (req.targetType() == ScanScheduleTargetType.CONTAINER_ARTIFACT) {
            if (req.artifactId() == null) {
                throw new BadRequestException("ARTIFACT_ID_REQUIRED", "artifactId is required for container artifact schedules.");
            }
            artifactScanService.requireArtifact(principal.getOrganizationId(), req.artifactId());
        }
        if (req.cadence() == ScanScheduleCadence.CRON) {
            if (req.cronExpression() == null || !CronExpression.isValidExpression(req.cronExpression().trim())) {
                throw new BadRequestException("INVALID_CRON", "Invalid Spring cron expression.");
            }
        }
        String env = req.environment() != null ? req.environment().trim().toUpperCase(Locale.ROOT) : "PRODUCTION";
        Instant nextRun = computeNextRun(req.cadence(), req.cronExpression(), Instant.now());

        ScanScheduleEntity e = new ScanScheduleEntity();
        e.setOrganizationId(principal.getOrganizationId());
        e.setProjectId(req.projectId());
        e.setTargetType(req.targetType());
        e.setArtifactId(req.artifactId());
        e.setName(req.name().trim());
        e.setCadence(req.cadence());
        e.setCronExpression(req.cronExpression() != null ? req.cronExpression().trim() : null);
        e.setEnvironment(env);
        e.setEnabled(true);
        e.setNextRunAt(nextRun);
        e.setCreatedByEmail(principal.getEmail());
        e = scheduleRepository.saveAndFlush(e);

        auditService.record(principal.getOrganizationId(), principal.getUserId(), principal.getEmail(),
                e.getId(), "SCAN_SCHEDULE_CREATED", e.getName(), "-", AuditResult.SUCCESS, sourceIp, null);
        return e;
    }

    @Transactional
    public ScanScheduleEntity toggle(DeployShieldPrincipal principal, UUID scheduleId, boolean enabled) {
        ScanScheduleEntity e = scheduleRepository.findByIdAndOrganizationId(scheduleId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Scan schedule not found."));
        e.setEnabled(enabled);
        if (enabled && e.getNextRunAt().isBefore(Instant.now())) {
            e.setNextRunAt(computeNextRun(e.getCadence(), e.getCronExpression(), Instant.now()));
        }
        return scheduleRepository.saveAndFlush(e);
    }

    @Transactional
    public ScanScheduleEntity runNow(DeployShieldPrincipal principal, UUID scheduleId, String sourceIp) {
        ScanScheduleEntity e = scheduleRepository.findByIdAndOrganizationId(scheduleId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Scan schedule not found."));
        executeSchedule(e, principal.getEmail(), sourceIp);
        return scheduleRepository.saveAndFlush(e);
    }

    @Transactional
    public void delete(DeployShieldPrincipal principal, UUID scheduleId) {
        ScanScheduleEntity e = scheduleRepository.findByIdAndOrganizationId(scheduleId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Scan schedule not found."));
        scheduleRepository.delete(e);
    }

    @Scheduled(fixedDelayString = "PT60S", initialDelayString = "PT30S")
    @Transactional
    public void processDueSchedules() {
        List<ScanScheduleEntity> due = scheduleRepository.findAllByEnabledTrueAndNextRunAtLessThanEqual(Instant.now());
        for (ScanScheduleEntity sched : due) {
            try {
                executeSchedule(sched, "scheduler:" + sched.getId(), null);
                scheduleRepository.save(sched);
            } catch (Exception ex) {
                log.warn("Scheduled scan {} failed: {}", sched.getId(), ex.getMessage());
            }
        }
    }

    private void executeSchedule(ScanScheduleEntity sched, String actorEmail, String sourceIp) {
        sched.setLastRunAt(Instant.now());
        sched.setNextRunAt(computeNextRun(sched.getCadence(), sched.getCronExpression(), Instant.now()));
        try {
            if (sched.getTargetType() == ScanScheduleTargetType.CONTAINER_ARTIFACT && sched.getArtifactId() != null) {
                var job = artifactScanService.triggerScan(sched.getOrganizationId(), sched.getArtifactId(), actorEmail, sourceIp);
                sched.setLastRunRefId(job.id());
                sched.setLastRunStatus("QUEUED:" + job.status());
            } else {
                Environment env = Environment.valueOf(sched.getEnvironment());
                UUID scanId = scanService.startScheduledSourceScan(sched.getOrganizationId(), sched.getProjectId(), env, actorEmail);
                sched.setLastRunRefId(scanId);
                sched.setLastRunStatus(scanId != null ? "QUEUED" : "SKIPPED_DUPLICATE_OR_NO_SOURCE");
            }
        } catch (Exception ex) {
            sched.setLastRunStatus("FAILED:" + ex.getMessage());
        }
    }

    private static Instant computeNextRun(ScanScheduleCadence cadence, String cronExpr, Instant from) {
        return switch (cadence) {
            case WEEKLY -> from.plus(Duration.ofDays(7));
            case DAILY -> from.plus(Duration.ofDays(1));
            case CRON -> {
                if (cronExpr != null && CronExpression.isValidExpression(cronExpr.trim())) {
                    var parsed = CronExpression.parse(cronExpr.trim());
                    var zdt = parsed.next(from.atZone(java.time.ZoneOffset.UTC));
                    if (zdt != null) yield zdt.toInstant();
                }
                yield from.plus(Duration.ofDays(1));
            }
        };
    }
}

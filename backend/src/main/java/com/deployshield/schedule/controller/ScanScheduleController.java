package com.deployshield.schedule.controller;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.schedule.model.ReassessmentJobEntity;
import com.deployshield.schedule.model.ScanScheduleEntity;
import com.deployshield.schedule.service.ContinuousReassessmentService;
import com.deployshield.schedule.service.ScanScheduleService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
public class ScanScheduleController {

    private final ScanScheduleService scheduleService;
    private final ContinuousReassessmentService reassessmentService;

    public ScanScheduleController(
            ScanScheduleService scheduleService,
            ContinuousReassessmentService reassessmentService
    ) {
        this.scheduleService = scheduleService;
        this.reassessmentService = reassessmentService;
    }

    @GetMapping("/api/v1/schedules")
    @PreAuthorize("isAuthenticated()")
    public List<ScanScheduleEntity> list(@AuthenticationPrincipal DeployShieldPrincipal principal) {
        return scheduleService.list(principal.getOrganizationId());
    }

    @PostMapping("/api/v1/schedules")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public ScanScheduleEntity create(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @Valid @RequestBody ScanScheduleService.CreateScheduleRequest req,
            HttpServletRequest servletRequest
    ) {
        return scheduleService.create(principal, req, servletRequest.getRemoteAddr());
    }

    @PatchMapping("/api/v1/schedules/{scheduleId}")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public ScanScheduleEntity toggle(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID scheduleId,
            @RequestBody Map<String, Boolean> body
    ) {
        return scheduleService.toggle(principal, scheduleId, Boolean.TRUE.equals(body.get("enabled")));
    }

    @PostMapping("/api/v1/schedules/{scheduleId}/run")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public ScanScheduleEntity runNow(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID scheduleId,
            HttpServletRequest servletRequest
    ) {
        return scheduleService.runNow(principal, scheduleId, servletRequest.getRemoteAddr());
    }

    @DeleteMapping("/api/v1/schedules/{scheduleId}")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public void delete(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID scheduleId
    ) {
        scheduleService.delete(principal, scheduleId);
    }

    @GetMapping("/api/v1/reassessments")
    @PreAuthorize("isAuthenticated()")
    public List<ReassessmentJobEntity> listReassessments(@AuthenticationPrincipal DeployShieldPrincipal principal) {
        return reassessmentService.listRecent(principal.getOrganizationId());
    }

    @PostMapping("/api/v1/reassessments/run")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public ReassessmentJobEntity triggerReassessment(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestParam(required = false) UUID projectId,
            @RequestParam(defaultValue = "MANUAL_SECURITY_REFRESH") String reason
    ) {
        return reassessmentService.reassessOrganization(
                principal.getOrganizationId(), projectId, reason, "manual-api", principal.getEmail());
    }
}

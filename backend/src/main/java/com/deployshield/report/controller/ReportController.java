package com.deployshield.report.controller;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.report.model.ReportJobEntity;
import com.deployshield.report.service.ReportGenerationService;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/reports")
public class ReportController {

    private final ReportGenerationService reportService;

    public ReportController(ReportGenerationService reportService) {
        this.reportService = reportService;
    }

    @GetMapping
    @PreAuthorize("isAuthenticated()")
    public List<ReportJobEntity> list(@AuthenticationPrincipal DeployShieldPrincipal principal) {
        return reportService.listReports(principal.getOrganizationId());
    }

    @PostMapping
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'REVIEWER', 'DEVELOPER')")
    public ReportJobEntity generate(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestBody ReportGenerationService.CreateReportRequest req,
            HttpServletRequest servletRequest
    ) throws IOException {
        return reportService.generateReport(principal, req, servletRequest.getRemoteAddr());
    }

    @GetMapping("/compliance-controls")
    @PreAuthorize("isAuthenticated()")
    public List<ReportGenerationService.ComplianceControlStatus> complianceControls(
            @AuthenticationPrincipal DeployShieldPrincipal principal
    ) {
        return reportService.buildComplianceControls(principal.getOrganizationId(), null, null);
    }

    @GetMapping("/{reportId}/download")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<byte[]> download(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID reportId
    ) throws IOException {
        ReportGenerationService.DownloadedReport dl = reportService.downloadReport(principal.getOrganizationId(), reportId);
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType(dl.contentType()))
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + dl.filename() + "\"")
                .body(dl.bytes());
    }
}

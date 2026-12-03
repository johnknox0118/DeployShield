package com.deployshield.finding;

import com.deployshield.auth.DeployShieldPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/analytics")
@Tag(name = "Supply Chain Analytics", description = "PostgreSQL-backed vulnerability, KEV, EPSS, and SBOM trend analytics")
public class AnalyticsController {

    private final SupplyChainAnalyticsService analyticsService;

    public AnalyticsController(SupplyChainAnalyticsService analyticsService) {
        this.analyticsService = analyticsService;
    }

    @GetMapping
    @Operation(summary = "Compute organization, project, or scan-scoped vulnerability and SBOM analytics")
    public ResponseEntity<AnalyticsDto> getAnalytics(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestParam(required = false) UUID projectId,
            @RequestParam(required = false) UUID scanId
    ) {
        return ResponseEntity.ok(analyticsService.computeAnalytics(principal, projectId, scanId));
    }
}

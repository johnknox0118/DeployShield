package com.deployshield.risk;

import com.deployshield.auth.DeployShieldPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import java.math.BigDecimal;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
@Tag(name = "Contextual Risk Engine", description = "Explainable DCRS risk prioritization, asset context governance, profiles, and evaluation history")
public class RiskController {

    private final RiskAssessmentService assessmentService;
    private final AssetContextService assetContextService;
    private final RiskProfileService profileService;
    private final RiskAnalyticsService analyticsService;

    public RiskController(
            RiskAssessmentService assessmentService,
            AssetContextService assetContextService,
            RiskProfileService profileService,
            RiskAnalyticsService analyticsService
    ) {
        this.assessmentService = assessmentService;
        this.assetContextService = assetContextService;
        this.profileService = profileService;
        this.analyticsService = analyticsService;
    }

    @GetMapping("/projects/{projectId}/risk")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List contextual risk assessments for a project (compatible with legacy risk view)")
    public ResponseEntity<List<RiskDtos.LegacyCompatibleRiskItemDto>> getProjectRisk(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(
                assessmentService.getLegacyCompatibleProjectRisk(principal.getOrganizationId(), projectId)
        );
    }

    @GetMapping("/projects/{projectId}/risk/summary")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get latest aggregated contextual risk summary for a project")
    public ResponseEntity<RiskDtos.ProjectRiskSummaryDto> getProjectRiskSummary(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(
                assessmentService.getProjectSummary(principal.getOrganizationId(), projectId)
        );
    }

    @GetMapping("/projects/{projectId}/risk/prioritized")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Query prioritized findings ranked by DCRS contextual risk score and filters")
    public ResponseEntity<List<RiskDtos.PrioritizedFindingRiskDto>> getPrioritizedFindings(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestParam(required = false) String classification,
            @RequestParam(required = false) Boolean kevOnly,
            @RequestParam(required = false) Boolean unknownContextOnly,
            @RequestParam(required = false) String category,
            @RequestParam(required = false) BigDecimal minCoverage,
            @RequestParam(defaultValue = "score") String sortBy,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "100") int size
    ) {
        return ResponseEntity.ok(assessmentService.getPrioritizedFindings(
                principal.getOrganizationId(),
                projectId,
                classification,
                kevOnly,
                unknownContextOnly,
                category,
                minCoverage,
                sortBy,
                page,
                size
        ));
    }

    @GetMapping("/projects/{projectId}/risk/history")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List immutable historical contextual risk evaluation runs for a project")
    public ResponseEntity<List<RiskDtos.RiskEvaluationRunDto>> getRiskHistory(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(
                assessmentService.getProjectHistory(principal.getOrganizationId(), projectId)
        );
    }

    @PostMapping("/projects/{projectId}/risk/reassess")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Trigger deterministic contextual risk reassessment on the latest completed scan")
    public ResponseEntity<RiskDtos.ProjectRiskSummaryDto> reassessProjectRisk(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestParam(required = false) UUID profileVersionId,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(assessmentService.reassessLatestScan(
                principal, projectId, "MANUAL_REASSESS", profileVersionId, request.getRemoteAddr()
        ));
    }

    @GetMapping("/scans/{scanId}/risk")
    @Operation(summary = "Get contextual risk summary computed for a specific scan")
    public ResponseEntity<RiskDtos.ProjectRiskSummaryDto> getScanRisk(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID scanId
    ) {
        return ResponseEntity.ok(
                assessmentService.getScanRiskSummary(principal.getOrganizationId(), scanId)
        );
    }

    @GetMapping("/findings/{findingId}/risk")
    @Operation(summary = "Get full factor-by-factor explainability breakdown for a finding")
    public ResponseEntity<RiskDtos.FindingRiskAssessmentDto> getFindingRisk(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID findingId
    ) {
        return ResponseEntity.ok(
                assessmentService.getFindingRisk(principal.getOrganizationId(), findingId)
        );
    }

    @GetMapping("/projects/{projectId}/asset-context")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get authorized asset criticality and data sensitivity metadata for a project")
    public ResponseEntity<RiskDtos.AssetContextDto> getAssetContext(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(
                assetContextService.getAssetContext(principal.getOrganizationId(), projectId)
        );
    }

    @PutMapping("/projects/{projectId}/asset-context")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Update authorized project asset criticality and data sensitivity metadata")
    public ResponseEntity<RiskDtos.AssetContextDto> updateAssetContext(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestBody RiskDtos.UpdateAssetContextRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(assetContextService.updateAssetContext(
                principal, projectId, body, request.getRemoteAddr()
        ));
    }

    @GetMapping("/projects/{projectId}/asset-context/history")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get immutable change log of project asset context metadata")
    public ResponseEntity<List<RiskDtos.AssetContextHistoryDto>> getAssetContextHistory(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(
                assetContextService.getHistory(principal.getOrganizationId(), projectId)
        );
    }

    @GetMapping("/risk/profiles")
    @Operation(summary = "List available baseline and custom risk scoring profiles and versions")
    public ResponseEntity<List<RiskDtos.RiskProfileDto>> listProfiles(
            @AuthenticationPrincipal DeployShieldPrincipal principal
    ) {
        return ResponseEntity.ok(profileService.listProfiles(principal.getOrganizationId()));
    }

    @PostMapping("/admin/risk-profiles")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    @Operation(summary = "Create or version a custom organization risk scoring profile")
    public ResponseEntity<RiskDtos.RiskProfileDto> createOrUpdateProfile(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestBody RiskDtos.CreateRiskProfileRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(
                profileService.createOrUpdateCustomProfile(principal, body, request.getRemoteAddr())
        );
    }

    @PostMapping("/admin/risk-profiles/{profileId}/activate")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    @Operation(summary = "Activate a baseline or custom risk scoring profile for future evaluations")
    public ResponseEntity<RiskDtos.RiskProfileDto> activateProfile(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID profileId,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(
                profileService.activateProfile(principal, profileId, request.getRemoteAddr())
        );
    }

    @GetMapping("/risk/analytics")
    @Operation(summary = "Get portfolio-wide contextual risk prioritization and evidence coverage analytics")
    public ResponseEntity<RiskDtos.RiskAnalyticsDto> getRiskAnalytics(
            @AuthenticationPrincipal DeployShieldPrincipal principal
    ) {
        return ResponseEntity.ok(analyticsService.getOrganizationAnalytics(principal.getOrganizationId()));
    }
}

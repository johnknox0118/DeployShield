package com.deployshield.remediation;

import com.deployshield.auth.DeployShieldPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
@Tag(name = "Remediation & Simulation", description = "Phase 7 evidence-based remediation, isolated DCRS/graph what-if simulation, bounded optimization, plans, and rescan verification")
public class RemediationController {

    private final RemediationRecommendationService recommendationService;
    private final WhatIfSimulationService simulationService;
    private final RemediationOptimizationService optimizationService;
    private final RemediationPlanService planService;
    private final RemediationVerificationService verificationService;
    private final RemediationAnalyticsService analyticsService;

    public RemediationController(
            RemediationRecommendationService recommendationService,
            WhatIfSimulationService simulationService,
            RemediationOptimizationService optimizationService,
            RemediationPlanService planService,
            RemediationVerificationService verificationService,
            RemediationAnalyticsService analyticsService
    ) {
        this.recommendationService = recommendationService;
        this.simulationService = simulationService;
        this.optimizationService = optimizationService;
        this.planService = planService;
        this.verificationService = verificationService;
        this.analyticsService = analyticsService;
    }

    @GetMapping("/projects/{projectId}/remediations")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List legacy-compatible remediation summaries for a project")
    public ResponseEntity<List<RemediationDtos.LegacyCompatibleRemediationDto>> listLegacyProjectRemediations(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(recommendationService.listLegacyCompatible(principal.getOrganizationId(), projectId));
    }

    @GetMapping("/projects/{projectId}/remediations/recommendations")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List evidence-backed Phase 7 remediation recommendations for the latest completed project scan")
    public ResponseEntity<List<RemediationDtos.RecommendationSummaryDto>> listProjectRecommendations(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(recommendationService.listProjectRecommendations(principal.getOrganizationId(), projectId));
    }

    @PostMapping("/projects/{projectId}/remediations/generate")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Generate or refresh remediation recommendations from the latest completed project scan")
    public ResponseEntity<List<RemediationDtos.RecommendationSummaryDto>> generateRecommendations(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(recommendationService.generateLatestForProject(principal, projectId, request.getRemoteAddr()));
    }

    @GetMapping("/findings/{findingId}/remediations")
    @Operation(summary = "List remediation recommendations attached to a specific normalized finding")
    public ResponseEntity<List<RemediationDtos.RecommendationSummaryDto>> listFindingRemediations(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID findingId
    ) {
        return ResponseEntity.ok(recommendationService.listForFinding(principal.getOrganizationId(), findingId));
    }

    @GetMapping("/remediations/{recommendationId}")
    @Operation(summary = "Retrieve full evidence, prerequisites, conflicts, and redacted config diff preview for a recommendation")
    public ResponseEntity<RemediationDtos.RecommendationDetailDto> getRecommendationDetail(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID recommendationId
    ) {
        return ResponseEntity.ok(recommendationService.getRecommendationDetail(principal.getOrganizationId(), recommendationId));
    }

    @GetMapping("/remediations/{recommendationId}/patch")
    @Operation(summary = "Download safe redacted textual patch preview when explicitly requested")
    public ResponseEntity<String> downloadRedactedPatch(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID recommendationId
    ) {
        var detail = recommendationService.getRecommendationDetail(principal.getOrganizationId(), recommendationId);
        if (!detail.recommendation().diffAvailable() || detail.diffPreview() == null) {
            return ResponseEntity.noContent().build();
        }
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"remediation-" + recommendationId + ".patch\"")
                .contentType(MediaType.TEXT_PLAIN)
                .body(detail.diffPreview());
    }

    @PostMapping("/projects/{projectId}/remediation-simulations")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Run an isolated read-only what-if simulation against immutable DCRS & graph baselines")
    public ResponseEntity<RemediationDtos.SimulationResultDto> runSimulation(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestBody RemediationDtos.SimulationRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(simulationService.runAndPersistSimulation(principal, projectId, body, request.getRemoteAddr()));
    }

    @GetMapping("/projects/{projectId}/remediation-simulations")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List saved what-if simulations for a project")
    public ResponseEntity<List<RemediationDtos.SimulationResultDto>> listSimulations(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(simulationService.listProjectSimulations(principal.getOrganizationId(), projectId));
    }

    @GetMapping("/remediation-simulations/{simulationId}")
    @Operation(summary = "Inspect full what-if simulation results, uncertainty bounds, and graph impact")
    public ResponseEntity<RemediationDtos.SimulationResultDto> getSimulation(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID simulationId
    ) {
        return ResponseEntity.ok(simulationService.getSimulation(principal.getOrganizationId(), simulationId));
    }

    @PostMapping("/projects/{projectId}/remediation-optimization")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Compute a bounded greedy remediation action bundle under conflict and effort constraints")
    public ResponseEntity<RemediationDtos.OptimizationResponseDto> optimize(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestBody(required = false) RemediationDtos.OptimizationRequest body
    ) {
        return ResponseEntity.ok(optimizationService.optimize(principal, projectId, body));
    }

    @PostMapping("/projects/{projectId}/remediation-plans")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Create a persistent remediation improvement plan")
    public ResponseEntity<RemediationDtos.RemediationPlanDto> createPlan(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestBody RemediationDtos.CreatePlanRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(planService.createPlan(principal, projectId, body, request.getRemoteAddr()));
    }

    @GetMapping("/projects/{projectId}/remediation-plans")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List remediation plans for a project")
    public ResponseEntity<List<RemediationDtos.RemediationPlanDto>> listPlans(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(planService.listProjectPlans(principal.getOrganizationId(), projectId));
    }

    @GetMapping("/remediation-plans/{planId}")
    @Operation(summary = "Get a remediation plan with items and verification run history")
    public ResponseEntity<RemediationDtos.RemediationPlanDto> getPlan(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID planId
    ) {
        return ResponseEntity.ok(planService.getPlan(principal.getOrganizationId(), planId));
    }

    @PostMapping("/remediation-plans/{planId}/items")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Add a recommended corrective action to an existing remediation plan")
    public ResponseEntity<RemediationDtos.RemediationPlanDto> addPlanItem(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID planId,
            @RequestBody RemediationDtos.AddPlanItemRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(planService.addItem(principal, planId, body, request.getRemoteAddr()));
    }

    @PatchMapping("/remediation-plans/{planId}/items/{itemId}")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Update remediation plan item workflow state, assignment, order, or notes")
    public ResponseEntity<RemediationDtos.RemediationPlanDto> updatePlanItem(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID planId,
            @PathVariable UUID itemId,
            @RequestBody RemediationDtos.UpdatePlanItemRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(planService.updateItem(principal, planId, itemId, body, request.getRemoteAddr()));
    }

    @PostMapping("/remediation-plans/{planId}/archive")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Archive a remediation plan cleanly")
    public ResponseEntity<RemediationDtos.RemediationPlanDto> archivePlan(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID planId
    ) {
        return ResponseEntity.ok(planService.archivePlan(principal, planId));
    }

    @PostMapping("/remediation-plans/{planId}/verify")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Verify remediation plan outcomes against a completed subsequent security scan")
    public ResponseEntity<RemediationDtos.VerificationRunDto> verifyPlan(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID planId,
            @RequestBody(required = false) RemediationDtos.VerifyPlanRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(verificationService.verifyPlan(
                principal, planId, body != null ? body.verificationScanId() : null, request.getRemoteAddr()
        ));
    }

    @GetMapping("/projects/{projectId}/remediations/history")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List immutable remediation status transition history for a project")
    public ResponseEntity<List<RemediationDtos.StatusHistoryDto>> getHistory(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(planService.getHistory(principal.getOrganizationId(), projectId));
    }

    @GetMapping("/projects/{projectId}/remediations/analytics")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get remediation, projected vs verified risk reduction, and open plan metrics for a project")
    public ResponseEntity<RemediationDtos.RemediationAnalyticsDto> getProjectAnalytics(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(analyticsService.computeProjectAnalytics(principal.getOrganizationId(), projectId));
    }

    @GetMapping("/remediations/analytics")
    @Operation(summary = "Get organization-wide remediation analytics")
    public ResponseEntity<RemediationDtos.RemediationAnalyticsDto> getOrgAnalytics(
            @AuthenticationPrincipal DeployShieldPrincipal principal
    ) {
        return ResponseEntity.ok(analyticsService.computeOrgAnalytics(principal.getOrganizationId()));
    }
}

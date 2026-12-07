package com.deployshield.policy;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST API for Phase 8 deployment candidates, automated gate decisions,
 * validity/staleness verification, bounded temporary exceptions, and manual review approvals.
 */
@RestController
@RequestMapping("/api/v1")
@Tag(name = "Deployment Gate & Governance", description = "Phase 8 candidate eligibility, PASS/BLOCK/REVIEW_REQUIRED gate decisions, exceptions, and reviews")
public class DeploymentGateController {

    private final DeploymentCandidateService candidateService;
    private final DeploymentCandidateRepository candidateRepository;
    private final DeploymentGateService gateService;
    private final PolicyExceptionService exceptionService;
    private final PolicyApprovalService approvalService;
    private final PolicyScopeResolver scopeResolver;
    private final PolicyPrecedenceResolver precedenceResolver;

    public DeploymentGateController(
            DeploymentCandidateService candidateService,
            DeploymentCandidateRepository candidateRepository,
            DeploymentGateService gateService,
            PolicyExceptionService exceptionService,
            PolicyApprovalService approvalService,
            PolicyScopeResolver scopeResolver,
            PolicyPrecedenceResolver precedenceResolver
    ) {
        this.candidateService = candidateService;
        this.candidateRepository = candidateRepository;
        this.gateService = gateService;
        this.exceptionService = exceptionService;
        this.approvalService = approvalService;
        this.scopeResolver = scopeResolver;
        this.precedenceResolver = precedenceResolver;
    }

    public record LegacyGateEvaluateRequest(
            UUID projectId,
            String environment,
            UUID scanId,
            String gitCommitSha,
            String imageDigest,
            Integer maxScanAgeHours
    ) {}

    @GetMapping("/projects/{projectId}/deployment-candidates")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List registered deployment candidates for a project")
    public ResponseEntity<List<PolicyDtos.DeploymentCandidateDto>> listCandidates(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(candidateService.listCandidates(principal.getOrganizationId(), projectId));
    }

    @PostMapping("/projects/{projectId}/deployment-candidates")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Register an immutable deployment candidate bound to project source/scan evidence")
    public ResponseEntity<PolicyDtos.DeploymentCandidateDto> createCandidate(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestBody(required = false) PolicyDtos.CreateCandidateRequest body
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(candidateService.toDto(candidateService.createCandidate(principal, projectId, body)));
    }

    @PostMapping("/deployment-candidates/{candidateId}/evaluate")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Evaluate a deployment candidate against all active scoped policies and return PASS, BLOCK, or REVIEW_REQUIRED")
    public ResponseEntity<PolicyDtos.DeploymentGateDecisionDto> evaluateCandidate(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID candidateId,
            @RequestBody(required = false) PolicyDtos.EvaluateCandidateRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(gateService.evaluateCandidate(principal, candidateId, body, request.getRemoteAddr()));
    }

    @GetMapping("/deployment-candidates/{candidateId}/eligibility")
    @Operation(summary = "Verify current validity, freshness, and eligibility of a deployment candidate decision")
    public ResponseEntity<PolicyDtos.DeploymentGateDecisionDto> getCandidateEligibility(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID candidateId
    ) {
        return ResponseEntity.ok(gateService.getCurrentEligibility(principal, candidateId));
    }

    @PostMapping("/projects/{projectId}/policy-gates/evaluate")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Register a deployment candidate for the project scan and run the deployment gate")
    public ResponseEntity<PolicyDtos.DeploymentGateDecisionDto> evaluateProjectGate(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestBody(required = false) PolicyDtos.EvaluateCandidateRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(gateService.evaluateLatestForProject(principal, projectId, body, request.getRemoteAddr()));
    }

    @PostMapping("/policy-gates/evaluate")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Evaluate deployment gate eligibility for a project/environment payload")
    public ResponseEntity<PolicyDtos.DeploymentGateDecisionDto> evaluateGateUnified(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestBody LegacyGateEvaluateRequest body,
            HttpServletRequest request
    ) {
        if (body == null || body.projectId() == null) {
            throw new BadRequestException("MISSING_PROJECT_ID", "projectId is required for deployment gate evaluation.");
        }
        var mapped = new PolicyDtos.EvaluateCandidateRequest(
                body.environment(), body.scanId(), body.gitCommitSha(), body.imageDigest(), body.maxScanAgeHours(), null
        );
        return ResponseEntity.ok(gateService.evaluateLatestForProject(
                principal, body.projectId(), mapped, request.getRemoteAddr()));
    }

    @GetMapping("/projects/{projectId}/deployment-decisions")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List historical deployment gate decisions and live freshness/invalidation status")
    public ResponseEntity<List<PolicyDtos.DeploymentGateDecisionDto>> listProjectDecisions(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(gateService.listProjectDecisions(principal, projectId));
    }

    @GetMapping("/policy-exceptions")
    @Operation(summary = "List organization policy exception requests and statuses")
    public ResponseEntity<List<PolicyDtos.PolicyExceptionDto>> listOrgExceptions(
            @AuthenticationPrincipal DeployShieldPrincipal principal
    ) {
        return ResponseEntity.ok(exceptionService.listExceptions(principal.getOrganizationId(), null));
    }

    @GetMapping("/projects/{projectId}/policy-exceptions")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List temporary policy exceptions scoped to a project")
    public ResponseEntity<List<PolicyDtos.PolicyExceptionDto>> listProjectExceptions(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(exceptionService.listExceptions(principal.getOrganizationId(), projectId));
    }

    @PostMapping("/policy-exceptions")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Request a bounded temporary exception for an exception-eligible policy rule")
    public ResponseEntity<PolicyDtos.PolicyExceptionDto> requestException(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestBody PolicyDtos.CreateExceptionRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(exceptionService.requestException(principal, body, request.getRemoteAddr()));
    }

    @PostMapping("/policy-exceptions/{exceptionId}/approve")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','REVIEWER','ADMINISTRATOR')")
    @Operation(summary = "Approve a temporary policy exception (enforces separation of duties against self-approval)")
    public ResponseEntity<PolicyDtos.PolicyExceptionDto> approveException(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID exceptionId,
            @RequestBody(required = false) PolicyDtos.ExceptionDecisionRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(exceptionService.approveException(principal, exceptionId, body, request.getRemoteAddr()));
    }

    @PostMapping("/policy-exceptions/{exceptionId}/reject")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','REVIEWER','ADMINISTRATOR')")
    @Operation(summary = "Reject a pending policy exception request")
    public ResponseEntity<PolicyDtos.PolicyExceptionDto> rejectException(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID exceptionId,
            @RequestBody(required = false) PolicyDtos.ExceptionDecisionRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(exceptionService.revokeOrRejectException(principal, exceptionId, true, body, request.getRemoteAddr()));
    }

    @PostMapping("/policy-exceptions/{exceptionId}/revoke")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','REVIEWER','ADMINISTRATOR')")
    @Operation(summary = "Revoke an active policy exception and immediately invalidate dependent PASS decisions")
    public ResponseEntity<PolicyDtos.PolicyExceptionDto> revokeException(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID exceptionId,
            @RequestBody(required = false) PolicyDtos.ExceptionDecisionRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(exceptionService.revokeOrRejectException(principal, exceptionId, false, body, request.getRemoteAddr()));
    }

    @GetMapping("/policy-reviews")
    @Operation(summary = "List manual deployment review requests across the organization")
    public ResponseEntity<List<PolicyDtos.PolicyApprovalDto>> listOrgReviews(
            @AuthenticationPrincipal DeployShieldPrincipal principal
    ) {
        return ResponseEntity.ok(approvalService.listReviews(principal.getOrganizationId(), null));
    }

    @GetMapping("/projects/{projectId}/policy-reviews")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List manual deployment review requests for a project")
    public ResponseEntity<List<PolicyDtos.PolicyApprovalDto>> listProjectReviews(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(approvalService.listReviews(principal.getOrganizationId(), projectId));
    }

    @PostMapping("/policy-reviews")
    @PreAuthorize("hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Create a candidate- and policy-version-bound manual review request for REVIEW_REQUIRED gates")
    public ResponseEntity<PolicyDtos.PolicyApprovalDto> requestReview(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestBody PolicyDtos.CreateApprovalRequest body,
            HttpServletRequest request
    ) {
        if (body == null || body.candidateId() == null) {
            throw new BadRequestException("INVALID_REVIEW_REQUEST", "candidateId is required.");
        }
        DeploymentCandidateEntity cand = candidateRepository
                .findByIdAndOrganizationId(body.candidateId(), principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Deployment candidate not found."));
        var scoped = scopeResolver.resolveActivePolicies(
                principal.getOrganizationId(), cand.getProjectId(), cand.getEnvironment());
        List<String> verIds = precedenceResolver.activeVersionIds(scoped);
        String verJson = "[" + String.join(",", verIds.stream().map(v -> "\"" + v + "\"").toList()) + "]";

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(approvalService.createApprovalRequest(principal, body, verJson, request.getRemoteAddr()));
    }

    @PostMapping("/policy-reviews/{reviewId}/approve")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','REVIEWER','ADMINISTRATOR')")
    @Operation(summary = "Approve a pending manual review request (blocks self-approval; resolves REVIEW_REQUIRED only)")
    public ResponseEntity<PolicyDtos.PolicyApprovalDto> approveReview(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID reviewId,
            @RequestBody(required = false) PolicyDtos.ApprovalDecisionRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(approvalService.decideReview(principal, reviewId, true, body, request.getRemoteAddr()));
    }

    @PostMapping("/policy-reviews/{reviewId}/reject")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','REVIEWER','ADMINISTRATOR')")
    @Operation(summary = "Reject a pending manual review request")
    public ResponseEntity<PolicyDtos.PolicyApprovalDto> rejectReview(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID reviewId,
            @RequestBody(required = false) PolicyDtos.ApprovalDecisionRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(approvalService.decideReview(principal, reviewId, false, body, request.getRemoteAddr()));
    }

    @PostMapping("/policy-reviews/{reviewId}/revoke")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','REVIEWER','ADMINISTRATOR')")
    @Operation(summary = "Revoke an existing review approval and immediately invalidate dependent PASS decisions")
    public ResponseEntity<PolicyDtos.PolicyApprovalDto> revokeReview(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID reviewId,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(approvalService.revokeApproval(principal, reviewId, request.getRemoteAddr()));
    }
}

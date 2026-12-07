package com.deployshield.policy;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST API for Phase 8 security policies, immutable versions, templates,
 * effective project resolution, policy evaluations, draft simulations, and policy analytics.
 */
@RestController
@RequestMapping("/api/v1")
@Tag(name = "Policy Engine", description = "Phase 8 typed security policy management, immutable versioning, evaluation, and dry-run simulation")
public class PolicyController {

    private final PolicyRuleRegistry ruleRegistry;
    private final PolicyTemplateService templateService;
    private final SecurityPolicyService policyService;
    private final PolicyVersionService versionService;
    private final PolicyScopeResolver scopeResolver;
    private final PolicyPrecedenceResolver precedenceResolver;
    private final PolicyEvaluationService evaluationService;
    private final PolicySimulationService simulationService;
    private final PolicyAnalyticsService analyticsService;

    public PolicyController(
            PolicyRuleRegistry ruleRegistry,
            PolicyTemplateService templateService,
            SecurityPolicyService policyService,
            PolicyVersionService versionService,
            PolicyScopeResolver scopeResolver,
            PolicyPrecedenceResolver precedenceResolver,
            PolicyEvaluationService evaluationService,
            PolicySimulationService simulationService,
            PolicyAnalyticsService analyticsService
    ) {
        this.ruleRegistry = ruleRegistry;
        this.templateService = templateService;
        this.policyService = policyService;
        this.versionService = versionService;
        this.scopeResolver = scopeResolver;
        this.precedenceResolver = precedenceResolver;
        this.evaluationService = evaluationService;
        this.simulationService = simulationService;
        this.analyticsService = analyticsService;
    }

    @GetMapping("/policy-rule-registry")
    @Operation(summary = "List supported Phase 8 typed security policy rule definitions (pr-v1.0)")
    public ResponseEntity<List<PolicyDtos.PolicyRuleRegistryEntryDto>> listRuleRegistry() {
        return ResponseEntity.ok(ruleRegistry.toDtoList());
    }

    @GetMapping("/policy-templates")
    @Operation(summary = "List starter security policy templates across environments and risk baselines")
    public ResponseEntity<List<PolicyDtos.PolicyTemplateDto>> listTemplates() {
        return ResponseEntity.ok(templateService.listTemplates());
    }

    @GetMapping("/policies")
    @Operation(summary = "List organization and project security policies with version histories")
    public ResponseEntity<List<PolicyDtos.SecurityPolicyDto>> listPolicies(
            @AuthenticationPrincipal DeployShieldPrincipal principal
    ) {
        return ResponseEntity.ok(policyService.listPolicies(principal.getOrganizationId()));
    }

    @PostMapping("/policies")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Create a typed security policy with an initial v1.0 draft version")
    public ResponseEntity<PolicyDtos.SecurityPolicyDto> createPolicy(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestBody PolicyDtos.CreatePolicyRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(policyService.createPolicy(principal, body, request.getRemoteAddr()));
    }

    @GetMapping("/policies/{policyId}")
    @Operation(summary = "Retrieve a single security policy and all of its versions")
    public ResponseEntity<PolicyDtos.SecurityPolicyDto> getPolicy(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID policyId
    ) {
        return ResponseEntity.ok(policyService.getPolicy(principal.getOrganizationId(), policyId));
    }

    @PostMapping("/policies/{policyId}/deactivate")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Deactivate an active security policy")
    public ResponseEntity<PolicyDtos.SecurityPolicyDto> deactivatePolicy(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID policyId,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(policyService.deactivatePolicy(principal, policyId, request.getRemoteAddr()));
    }

    @PostMapping("/policies/{policyId}/archive")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Archive a security policy without mutating historical evaluations")
    public ResponseEntity<PolicyDtos.SecurityPolicyDto> archivePolicy(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID policyId,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(policyService.archivePolicy(principal, policyId, request.getRemoteAddr()));
    }

    @PostMapping("/policies/{policyId}/versions")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Create a new editable DRAFT version of a security policy")
    public ResponseEntity<PolicyDtos.PolicyVersionDto> createDraftVersion(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID policyId,
            @RequestBody PolicyDtos.CreatePolicyVersionRequest body,
            HttpServletRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(versionService.createDraftVersion(principal, policyId, body, request.getRemoteAddr()));
    }

    @PatchMapping("/policies/{policyId}/versions/{versionId}")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Edit an existing DRAFT policy version (rejected for immutable ACTIVE/INACTIVE versions)")
    public ResponseEntity<PolicyDtos.PolicyVersionDto> updateDraftVersion(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID policyId,
            @PathVariable UUID versionId,
            @RequestBody PolicyDtos.CreatePolicyVersionRequest body
    ) {
        return ResponseEntity.ok(versionService.updateDraftVersion(principal, policyId, versionId, body));
    }

    @PostMapping("/policies/{policyId}/activate")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Activate a target (or latest) policy version, sealing it as immutable")
    public ResponseEntity<PolicyDtos.SecurityPolicyDto> activatePolicy(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID policyId,
            @RequestParam(required = false) UUID versionId,
            HttpServletRequest request
    ) {
        return ResponseEntity.ok(versionService.activateVersion(principal, policyId, versionId, request.getRemoteAddr()));
    }

    @PostMapping("/policies/{policyId}/versions/{versionId}/restore")
    @PreAuthorize("hasAnyRole('SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Clone a historical policy version into a new editable DRAFT version")
    public ResponseEntity<PolicyDtos.PolicyVersionDto> restoreAsDraft(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID policyId,
            @PathVariable UUID versionId,
            HttpServletRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(versionService.restoreAsNewDraft(principal, policyId, versionId, request.getRemoteAddr()));
    }

    @GetMapping("/policies/{policyId}/versions/compare")
    @Operation(summary = "Compare added, removed, and modified rule codes between two policy versions")
    public ResponseEntity<Map<String, Object>> compareVersions(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID policyId,
            @RequestParam UUID baselineVersionId,
            @RequestParam UUID targetVersionId
    ) {
        return ResponseEntity.ok(versionService.compareVersions(
                principal.getOrganizationId(), policyId, baselineVersionId, targetVersionId));
    }

    @GetMapping("/projects/{projectId}/effective-policies")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Resolve deterministic effective policies, rules, and precedence conflicts for project & environment")
    public ResponseEntity<PolicyDtos.EffectivePolicySetDto> getEffectivePolicies(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestParam(defaultValue = "PRODUCTION") String environment
    ) {
        String env = SecurityPolicyService.normalizeEnvScope(environment);
        if ("ALL".equals(env)) env = "PRODUCTION";
        var scoped = scopeResolver.resolveActivePolicies(principal.getOrganizationId(), projectId, env);
        var plan = precedenceResolver.resolve(scoped);

        List<PolicyDtos.SecurityPolicyDto> policyDtos = plan.activePolicies().stream()
                .map(sp -> policyService.toDto(sp.policy()))
                .toList();
        List<PolicyDtos.PolicyRuleDto> ruleDtos = plan.effectiveRules().stream()
                .map(b -> policyService.toRuleDto(b.rule()))
                .toList();

        return ResponseEntity.ok(new PolicyDtos.EffectivePolicySetDto(
                projectId.toString(),
                env,
                policyDtos.size(),
                ruleDtos.size(),
                policyDtos,
                ruleDtos,
                plan.conflicts(),
                plan.precedenceNotes()
        ));
    }

    @PostMapping("/projects/{projectId}/policy-evaluations")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Run a standalone persisted policy evaluation against canonical project security evidence")
    public ResponseEntity<PolicyDtos.PolicyEvaluationSummaryDto> evaluateProjectPolicies(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestBody(required = false) PolicyDtos.EvaluateCandidateRequest body,
            HttpServletRequest request
    ) {
        String env = SecurityPolicyService.normalizeEnvScope(
                body != null && body.environment() != null ? body.environment() : "PRODUCTION");
        if ("ALL".equals(env)) env = "PRODUCTION";
        int maxAge = (body != null && body.maxScanAgeHours() != null && body.maxScanAgeHours() > 0)
                ? body.maxScanAgeHours() : DeploymentGateService.DEFAULT_SCAN_AGE_HOURS;

        var outcome = evaluationService.evaluateAndPersist(
                principal, projectId, null, body != null ? body.scanId() : null,
                env, null, maxAge, true, request.getRemoteAddr());
        return ResponseEntity.ok(evaluationService.toSummaryDto(outcome.runEntity()));
    }

    @GetMapping("/projects/{projectId}/policy-evaluations")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "List persisted policy evaluation runs for a project")
    public ResponseEntity<List<PolicyDtos.PolicyEvaluationSummaryDto>> listProjectEvaluations(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(evaluationService.listProjectEvaluations(principal.getOrganizationId(), projectId));
    }

    @GetMapping("/policy-evaluations/{evaluationId}")
    @Operation(summary = "Inspect full rule outcomes and evidence citations for a policy evaluation run")
    public ResponseEntity<PolicyDtos.PolicyEvaluationSummaryDto> getEvaluationDetail(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID evaluationId
    ) {
        return ResponseEntity.ok(evaluationService.getEvaluationDetail(principal.getOrganizationId(), evaluationId));
    }

    @PostMapping("/projects/{projectId}/policy-simulations")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('DEVELOPER','SECURITY_ANALYST','ADMINISTRATOR')")
    @Operation(summary = "Run an isolated non-authoritative dry-run policy simulation against a project scan")
    public ResponseEntity<PolicyDtos.PolicySimulationResultDto> simulatePolicy(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @RequestBody PolicyDtos.PolicySimulationRequest body,
            HttpServletRequest request
    ) {
        if (body == null) {
            throw new BadRequestException("INVALID_SIMULATION", "Simulation payload is required.");
        }
        return ResponseEntity.ok(simulationService.simulate(principal, projectId, body, request.getRemoteAddr()));
    }

    @GetMapping("/policies/analytics")
    @Operation(summary = "Get organization-wide policy coverage, gate outcome distribution, and stale decision analytics")
    public ResponseEntity<PolicyDtos.PolicyAnalyticsDto> getOrgAnalytics(
            @AuthenticationPrincipal DeployShieldPrincipal principal
    ) {
        return ResponseEntity.ok(analyticsService.computeOrgAnalytics(principal.getOrganizationId()));
    }

    @GetMapping("/projects/{projectId}/policies/analytics")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    @Operation(summary = "Get project-scoped policy coverage, top violated rules, and exception analytics")
    public ResponseEntity<PolicyDtos.PolicyAnalyticsDto> getProjectAnalytics(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return ResponseEntity.ok(analyticsService.computeProjectAnalytics(principal.getOrganizationId(), projectId));
    }
}

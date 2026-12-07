package com.deployshield.integration;

import com.deployshield.common.ForbiddenOperationException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.integration.dto.IntegrationDtos;
import com.deployshield.integration.security.MachinePrincipal;
import com.deployshield.integration.security.MachineScope;
import jakarta.servlet.http.HttpServletRequest;
import java.util.UUID;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Stateless machine bearer-token API strictly isolated under /api/v1/ci/**.
 * Enforces credential scopes and single-integration ownership on every call.
 */
@RestController
@RequestMapping("/api/v1/ci/pipelines")
public class CiMachinePipelineController {

    public record RevalidateGateRequest(
            String repository,
            String gitRef,
            String commitSha,
            String environment
    ) {}

    private final PipelineOrchestrationService orchestrationService;
    private final PipelineGateEnforcementService gateEnforcementService;
    private final CiPipelineExecutionRepository executionRepository;

    public CiMachinePipelineController(
            PipelineOrchestrationService orchestrationService,
            PipelineGateEnforcementService gateEnforcementService,
            CiPipelineExecutionRepository executionRepository
    ) {
        this.orchestrationService = orchestrationService;
        this.gateEnforcementService = gateEnforcementService;
        this.executionRepository = executionRepository;
    }

    @PostMapping("/trigger")
    public IntegrationDtos.PipelineExecutionDetailDto triggerPipeline(
            @AuthenticationPrincipal MachinePrincipal principal,
            @RequestBody IntegrationDtos.TriggerPipelineRequest req,
            HttpServletRequest request
    ) {
        requireScope(principal, MachineScope.PIPELINE_TRIGGER);
        return orchestrationService.triggerFromMachine(principal, req, request.getRemoteAddr());
    }

    @GetMapping("/{executionId}")
    public IntegrationDtos.PipelineExecutionDetailDto getExecutionStatus(
            @AuthenticationPrincipal MachinePrincipal principal,
            @PathVariable UUID executionId,
            HttpServletRequest request
    ) {
        requireScope(principal, MachineScope.PIPELINE_READ);
        verifyExecutionOwnership(principal, executionId);
        return orchestrationService.getExecutionDetail(
                principal.organizationId(), executionId, request.getRemoteAddr(), false);
    }

    @PostMapping("/{executionId}/cancel")
    public IntegrationDtos.PipelineExecutionDetailDto cancelExecution(
            @AuthenticationPrincipal MachinePrincipal principal,
            @PathVariable UUID executionId,
            HttpServletRequest request
    ) {
        requireScope(principal, MachineScope.PIPELINE_CANCEL);
        verifyExecutionOwnership(principal, executionId);
        return orchestrationService.cancelExecution(
                principal.organizationId(), executionId, "credential:" + principal.publicCredentialId(), request.getRemoteAddr());
    }

    @GetMapping("/{executionId}/gate")
    public IntegrationDtos.PipelineGateResponseDto getGateDecision(
            @AuthenticationPrincipal MachinePrincipal principal,
            @PathVariable UUID executionId,
            HttpServletRequest request
    ) {
        if (!principal.hasScope(MachineScope.GATE_READ) && !principal.hasScope(MachineScope.PIPELINE_READ)) {
            throw new ForbiddenOperationException("Credential lacks gate:read or pipeline:read scope.");
        }
        verifyExecutionOwnership(principal, executionId);
        return gateEnforcementService.revalidateAndGetGateStatus(
                principal.organizationId(),
                executionId,
                null, null, null, null,
                "credential:" + principal.publicCredentialId(),
                request.getRemoteAddr(),
                false
        );
    }

    @PostMapping("/{executionId}/revalidate")
    public IntegrationDtos.PipelineGateResponseDto revalidateBeforeContinuation(
            @AuthenticationPrincipal MachinePrincipal principal,
            @PathVariable UUID executionId,
            @RequestBody(required = false) RevalidateGateRequest req,
            HttpServletRequest request
    ) {
        requireScope(principal, MachineScope.GATE_READ);
        verifyExecutionOwnership(principal, executionId);
        return gateEnforcementService.revalidateAndGetGateStatus(
                principal.organizationId(),
                executionId,
                req != null ? req.repository() : null,
                req != null ? req.gitRef() : null,
                req != null ? req.commitSha() : null,
                req != null ? req.environment() : null,
                "credential:" + principal.publicCredentialId(),
                request.getRemoteAddr(),
                true
        );
    }

    private void verifyExecutionOwnership(MachinePrincipal principal, UUID executionId) {
        CiPipelineExecutionEntity exec = executionRepository.findByIdAndOrganizationId(executionId, principal.organizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Pipeline execution not found."));
        if (!exec.getIntegrationId().equals(principal.integrationId())) {
            throw new ResourceNotFoundException("Pipeline execution not found for this CI integration.");
        }
    }

    private static void requireScope(MachinePrincipal principal, MachineScope required) {
        if (principal == null || !principal.hasScope(required)) {
            throw new ForbiddenOperationException("Machine credential requires scope '" + required.getValue() + "'.");
        }
    }
}

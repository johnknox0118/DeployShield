package com.deployshield.integration;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.integration.dto.IntegrationDtos;
import com.deployshield.integration.provider.IntegrationStatus;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Browser-authenticated session/CSRF-protected endpoints for managing CI/CD integrations,
 * credentials, webhook secrets, deliveries, pipeline history, and analytics.
 */
@RestController
@RequestMapping("/api/v1")
public class CiIntegrationController {

    private final CiIntegrationService integrationService;
    private final MachineCredentialService credentialService;
    private final GitHubWebhookService webhookService;
    private final PipelineOrchestrationService orchestrationService;

    public CiIntegrationController(
            CiIntegrationService integrationService,
            MachineCredentialService credentialService,
            GitHubWebhookService webhookService,
            PipelineOrchestrationService orchestrationService
    ) {
        this.integrationService = integrationService;
        this.credentialService = credentialService;
        this.webhookService = webhookService;
        this.orchestrationService = orchestrationService;
    }

    @GetMapping("/integrations")
    public List<IntegrationDtos.CiIntegrationDto> listIntegrations(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestParam(required = false) UUID projectId
    ) {
        return integrationService.listIntegrations(principal, projectId);
    }

    @GetMapping("/projects/{projectId}/integrations")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    public List<IntegrationDtos.CiIntegrationDto> listProjectIntegrations(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return integrationService.listIntegrations(principal, projectId);
    }

    @GetMapping("/integrations/analytics")
    public IntegrationDtos.CicdAnalyticsDto getAnalytics(
            @AuthenticationPrincipal DeployShieldPrincipal principal
    ) {
        return orchestrationService.getAnalytics(principal.getOrganizationId());
    }

    @GetMapping("/integrations/{integrationId}")
    public IntegrationDtos.CiIntegrationDto getIntegration(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID integrationId
    ) {
        return integrationService.getIntegration(principal, integrationId);
    }

    @PostMapping("/integrations")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public IntegrationDtos.CiIntegrationDto createIntegration(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestBody IntegrationDtos.CreateIntegrationRequest req,
            HttpServletRequest request
    ) {
        return integrationService.createIntegration(principal, req, request.getRemoteAddr());
    }

    @PatchMapping("/integrations/{integrationId}")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public IntegrationDtos.CiIntegrationDto updateIntegration(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID integrationId,
            @RequestBody IntegrationDtos.UpdateIntegrationRequest req,
            HttpServletRequest request
    ) {
        return integrationService.updateIntegration(principal, integrationId, req, request.getRemoteAddr());
    }

    @PostMapping("/integrations/{integrationId}/enable")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public IntegrationDtos.CiIntegrationDto enableIntegration(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID integrationId,
            HttpServletRequest request
    ) {
        return integrationService.setStatus(principal, integrationId, IntegrationStatus.ACTIVE, request.getRemoteAddr());
    }

    @PostMapping("/integrations/{integrationId}/disable")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public IntegrationDtos.CiIntegrationDto disableIntegration(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID integrationId,
            HttpServletRequest request
    ) {
        return integrationService.setStatus(principal, integrationId, IntegrationStatus.DISABLED, request.getRemoteAddr());
    }

    @DeleteMapping("/integrations/{integrationId}")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public ResponseEntity<Void> deleteIntegration(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID integrationId,
            HttpServletRequest request
    ) {
        integrationService.deleteIntegration(principal, integrationId, request.getRemoteAddr());
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/integrations/{integrationId}/credentials")
    public List<IntegrationDtos.IntegrationCredentialDto> listCredentials(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID integrationId
    ) {
        return credentialService.listCredentials(principal, integrationId);
    }

    @PostMapping("/integrations/{integrationId}/credentials")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public IntegrationDtos.GeneratedCredentialResponseDto createCredential(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID integrationId,
            @RequestBody(required = false) IntegrationDtos.CreateCredentialRequest req,
            HttpServletRequest request
    ) {
        return credentialService.createCredential(principal, integrationId, req, request.getRemoteAddr());
    }

    @PostMapping("/integrations/{integrationId}/credentials/{credentialId}/rotate")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public IntegrationDtos.GeneratedCredentialResponseDto rotateCredential(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID integrationId,
            @PathVariable UUID credentialId,
            HttpServletRequest request
    ) {
        return credentialService.rotateCredential(principal, integrationId, credentialId, request.getRemoteAddr());
    }

    @PostMapping("/integrations/{integrationId}/credentials/{credentialId}/revoke")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public IntegrationDtos.IntegrationCredentialDto revokeCredential(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID integrationId,
            @PathVariable UUID credentialId,
            HttpServletRequest request
    ) {
        return credentialService.revokeCredential(principal, integrationId, credentialId, request.getRemoteAddr());
    }

    @PostMapping("/integrations/{integrationId}/webhook-secret")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public IntegrationDtos.WebhookConfigSummaryDto configureWebhookSecret(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID integrationId,
            @RequestBody IntegrationDtos.WebhookSecretRequest req,
            HttpServletRequest request
    ) {
        return webhookService.configureSecret(principal, integrationId, req, request.getRemoteAddr());
    }

    @GetMapping("/integrations/{integrationId}/webhook-deliveries")
    public List<IntegrationDtos.WebhookDeliveryDto> listWebhookDeliveries(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID integrationId
    ) {
        return webhookService.listDeliveries(principal, integrationId);
    }

    @GetMapping("/pipeline-executions")
    public List<IntegrationDtos.PipelineExecutionDetailDto> listExecutions(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestParam(required = false) UUID projectId
    ) {
        return orchestrationService.listExecutions(principal.getOrganizationId(), projectId);
    }

    @GetMapping("/projects/{projectId}/pipeline-executions")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    public List<IntegrationDtos.PipelineExecutionDetailDto> listProjectExecutions(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return orchestrationService.listExecutions(principal.getOrganizationId(), projectId);
    }

    @GetMapping("/pipeline-executions/{executionId}")
    public IntegrationDtos.PipelineExecutionDetailDto getExecutionDetail(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID executionId,
            HttpServletRequest request
    ) {
        return orchestrationService.getExecutionDetail(
                principal.getOrganizationId(), executionId, request.getRemoteAddr(), false);
    }

    @PostMapping("/pipeline-executions/{executionId}/cancel")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public IntegrationDtos.PipelineExecutionDetailDto cancelExecution(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID executionId,
            HttpServletRequest request
    ) {
        return orchestrationService.cancelExecution(
                principal.getOrganizationId(), executionId, principal.getEmail(), request.getRemoteAddr());
    }
}

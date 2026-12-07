package com.deployshield.kubernetes.controller;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.kubernetes.dto.KubernetesDtos;
import com.deployshield.kubernetes.service.KubernetesClusterService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
public class KubernetesClusterController {

    private final KubernetesClusterService clusterService;

    public KubernetesClusterController(KubernetesClusterService clusterService) {
        this.clusterService = clusterService;
    }

    @GetMapping("/api/v1/clusters")
    @PreAuthorize("isAuthenticated()")
    public List<KubernetesDtos.ClusterDto> listClusters(@AuthenticationPrincipal DeployShieldPrincipal principal) {
        return clusterService.listClusters(principal.getOrganizationId());
    }

    @PostMapping("/api/v1/clusters")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public KubernetesDtos.ClusterCreatedResponse registerCluster(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @Valid @RequestBody KubernetesDtos.CreateClusterRequest req,
            HttpServletRequest servletRequest
    ) {
        return clusterService.registerCluster(principal, req, servletRequest.getRemoteAddr());
    }

    @PostMapping("/api/v1/clusters/{clusterId}/rotate-token")
    @PreAuthorize("hasRole('ADMINISTRATOR')")
    public KubernetesDtos.ClusterCreatedResponse rotateToken(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID clusterId,
            HttpServletRequest servletRequest
    ) {
        return clusterService.rotateToken(principal, clusterId, servletRequest.getRemoteAddr());
    }

    @PatchMapping("/api/v1/clusters/{clusterId}/mode")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public KubernetesDtos.ClusterDto updateMode(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID clusterId,
            @Valid @RequestBody KubernetesDtos.UpdateClusterModeRequest req,
            HttpServletRequest servletRequest
    ) {
        return clusterService.updateMode(principal, clusterId, req, servletRequest.getRemoteAddr());
    }

    @GetMapping("/api/v1/clusters/{clusterId}/bindings")
    @PreAuthorize("isAuthenticated()")
    public List<KubernetesDtos.NamespaceBindingDto> listBindings(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID clusterId
    ) {
        return clusterService.listBindings(principal.getOrganizationId(), clusterId);
    }

    @PostMapping("/api/v1/clusters/{clusterId}/bindings")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public KubernetesDtos.NamespaceBindingDto upsertBinding(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID clusterId,
            @Valid @RequestBody KubernetesDtos.CreateNamespaceBindingRequest req,
            HttpServletRequest servletRequest
    ) {
        return clusterService.upsertBinding(principal, clusterId, req, servletRequest.getRemoteAddr());
    }

    @GetMapping("/api/v1/clusters/{clusterId}/webhook-manifest")
    @PreAuthorize("isAuthenticated()")
    public Map<String, String> getWebhookManifest(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID clusterId,
            @RequestParam(required = false) String webhookUrl,
            @RequestParam(required = false) String caBundle
    ) {
        String yaml = clusterService.generateValidatingWebhookYaml(
                principal.getOrganizationId(), clusterId, webhookUrl, caBundle);
        return Map.of("yaml", yaml);
    }

    @GetMapping("/api/v1/admissions")
    @PreAuthorize("isAuthenticated()")
    public List<KubernetesDtos.AdmissionEventDto> listAdmissionEvents(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @RequestParam(required = false) UUID clusterId
    ) {
        return clusterService.listAdmissionEvents(principal.getOrganizationId(), clusterId);
    }
}

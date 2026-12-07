package com.deployshield.artifact.controller;

import com.deployshield.artifact.dto.ArtifactDtos;
import com.deployshield.artifact.service.TrustPolicyService;
import com.deployshield.auth.DeployShieldPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/trust-policies")
public class TrustPolicyController {

    private final TrustPolicyService trustPolicyService;

    public TrustPolicyController(TrustPolicyService trustPolicyService) {
        this.trustPolicyService = trustPolicyService;
    }

    @GetMapping
    @PreAuthorize("isAuthenticated()")
    public List<ArtifactDtos.TrustPolicyDto> list(@AuthenticationPrincipal DeployShieldPrincipal principal) {
        return trustPolicyService.list(principal.getOrganizationId());
    }

    @PostMapping
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public ArtifactDtos.TrustPolicyDto create(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @Valid @RequestBody ArtifactDtos.CreateTrustPolicyRequest request,
            HttpServletRequest servletRequest
    ) {
        return trustPolicyService.create(principal, request, servletRequest.getRemoteAddr());
    }

    @PostMapping("/{trustPolicyId}/rotate")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public ArtifactDtos.TrustPolicyDto rotate(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID trustPolicyId,
            @Valid @RequestBody ArtifactDtos.CreateTrustPolicyRequest request,
            HttpServletRequest servletRequest
    ) {
        return trustPolicyService.rotateVersion(principal, trustPolicyId, request, servletRequest.getRemoteAddr());
    }

    @PostMapping("/{trustPolicyId}/revoke")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public ArtifactDtos.TrustPolicyDto revoke(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID trustPolicyId,
            HttpServletRequest servletRequest
    ) {
        return trustPolicyService.revoke(principal, trustPolicyId, servletRequest.getRemoteAddr());
    }
}

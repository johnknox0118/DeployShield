package com.deployshield.artifact.controller;

import com.deployshield.artifact.dto.ArtifactDtos;
import com.deployshield.artifact.service.ArtifactRegistryService;
import com.deployshield.auth.DeployShieldPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/registries")
public class ArtifactRegistryController {

    private final ArtifactRegistryService registryService;

    public ArtifactRegistryController(ArtifactRegistryService registryService) {
        this.registryService = registryService;
    }

    @GetMapping
    @PreAuthorize("isAuthenticated()")
    public List<ArtifactDtos.RegistryDto> list(@AuthenticationPrincipal DeployShieldPrincipal principal) {
        return registryService.listRegistries(principal.getOrganizationId());
    }

    @PostMapping
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public ArtifactDtos.RegistryDto create(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @Valid @RequestBody ArtifactDtos.CreateRegistryRequest request,
            HttpServletRequest servletRequest
    ) {
        return registryService.createRegistry(principal, request, servletRequest.getRemoteAddr());
    }

    @PostMapping("/{registryId}/test")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public ArtifactDtos.RegistryDto test(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID registryId,
            HttpServletRequest servletRequest
    ) {
        return registryService.testConnectivity(principal, registryId, servletRequest.getRemoteAddr());
    }

    @DeleteMapping("/{registryId}")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST')")
    public void delete(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID registryId,
            HttpServletRequest servletRequest
    ) {
        registryService.deleteRegistry(principal, registryId, servletRequest.getRemoteAddr());
    }
}

package com.deployshield.artifact.controller;

import com.deployshield.artifact.dto.ArtifactDtos;
import com.deployshield.artifact.model.*;
import com.deployshield.artifact.service.*;
import com.deployshield.auth.DeployShieldPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
public class ArtifactController {

    private final ArtifactScanService artifactScanService;
    private final ArtifactSbomService artifactSbomService;
    private final SignatureVerificationService signatureVerificationService;
    private final ProvenanceVerificationService provenanceVerificationService;
    private final ArtifactAuthorizationService authorizationService;

    public ArtifactController(
            ArtifactScanService artifactScanService,
            ArtifactSbomService artifactSbomService,
            SignatureVerificationService signatureVerificationService,
            ProvenanceVerificationService provenanceVerificationService,
            ArtifactAuthorizationService authorizationService
    ) {
        this.artifactScanService = artifactScanService;
        this.artifactSbomService = artifactSbomService;
        this.signatureVerificationService = signatureVerificationService;
        this.provenanceVerificationService = provenanceVerificationService;
        this.authorizationService = authorizationService;
    }

    @GetMapping("/api/v1/artifacts")
    @PreAuthorize("isAuthenticated()")
    public List<ArtifactDtos.ArtifactDto> listAll(@AuthenticationPrincipal DeployShieldPrincipal principal) {
        return artifactScanService.listOrganizationArtifacts(principal.getOrganizationId());
    }

    @GetMapping("/api/v1/projects/{projectId}/artifacts")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")
    public List<ArtifactDtos.ArtifactDto> listProjectArtifacts(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId
    ) {
        return artifactScanService.listProjectArtifacts(principal.getOrganizationId(), projectId);
    }

    @PostMapping("/api/v1/projects/{projectId}/artifacts")
    @PreAuthorize("@projectAccess.canAccess(#projectId, authentication) and hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'DEVELOPER')")
    public ArtifactDtos.ArtifactDto registerArtifact(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID projectId,
            @Valid @RequestBody ArtifactDtos.RegisterArtifactRequest request,
            HttpServletRequest servletRequest
    ) {
        return artifactScanService.registerArtifact(
                principal.getOrganizationId(), projectId, request, principal.getEmail(), servletRequest.getRemoteAddr());
    }

    @GetMapping("/api/v1/artifacts/{artifactId}")
    @PreAuthorize("isAuthenticated()")
    public Map<String, Object> getArtifactDetail(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID artifactId
    ) {
        ContainerArtifactEntity artifact = artifactScanService.requireArtifact(principal.getOrganizationId(), artifactId);
        List<ArtifactDtos.ArtifactScanDto> scans = artifactScanService.listScans(principal.getOrganizationId(), artifactId);
        ArtifactSignatureVerificationEntity sig = signatureVerificationService.getLatestOrNull(artifactId);
        ArtifactProvenanceVerificationEntity prov = provenanceVerificationService.getLatestOrNull(artifactId);
        List<ArtifactDtos.ArtifactAuthorizationDto> auths = authorizationService.listAuthorizations(principal.getOrganizationId(), artifactId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("artifact", ArtifactDtos.ArtifactDto.from(artifact));
        out.put("scans", scans);
        out.put("latestSignature", sig != null ? ArtifactDtos.SignatureVerificationDto.from(sig) : null);
        out.put("latestProvenance", prov != null ? ArtifactDtos.ProvenanceVerificationDto.from(prov) : null);
        out.put("authorizations", auths);
        try {
            out.put("latestRisk", artifactScanService.getLatestRisk(principal.getOrganizationId(), artifactId));
        } catch (Exception ex) {
            out.put("latestRisk", null);
        }
        return out;
    }

    @PostMapping("/api/v1/artifacts/{artifactId}/scans")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'DEVELOPER')")
    public ArtifactDtos.ArtifactScanDto triggerScan(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID artifactId,
            HttpServletRequest servletRequest
    ) {
        return artifactScanService.triggerScan(
                principal.getOrganizationId(), artifactId, principal.getEmail(), servletRequest.getRemoteAddr());
    }

    @GetMapping("/api/v1/artifacts/{artifactId}/scans")
    @PreAuthorize("isAuthenticated()")
    public List<ArtifactDtos.ArtifactScanDto> listScans(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID artifactId
    ) {
        return artifactScanService.listScans(principal.getOrganizationId(), artifactId);
    }

    @PostMapping("/api/v1/artifacts/{artifactId}/scans/{scanJobId}/cancel")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'DEVELOPER')")
    public ArtifactDtos.ArtifactScanDto cancelScan(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID artifactId,
            @PathVariable UUID scanJobId
    ) {
        return artifactScanService.cancelScan(principal.getOrganizationId(), artifactId, scanJobId);
    }

    @GetMapping("/api/v1/artifacts/{artifactId}/findings")
    @PreAuthorize("isAuthenticated()")
    public List<ArtifactDtos.ArtifactFindingDto> listFindings(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID artifactId
    ) {
        return artifactScanService.listFindings(principal.getOrganizationId(), artifactId);
    }

    @GetMapping("/api/v1/artifacts/{artifactId}/sbom")
    @PreAuthorize("isAuthenticated()")
    public ArtifactSbomRecordEntity getSbom(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID artifactId
    ) {
        return artifactScanService.getLatestSbom(principal.getOrganizationId(), artifactId);
    }

    @GetMapping("/api/v1/artifacts/{artifactId}/sbom/download")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<byte[]> downloadSbom(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID artifactId
    ) throws IOException {
        byte[] bytes = artifactSbomService.loadRawSbomBytes(principal.getOrganizationId(), artifactId);
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"image-" + artifactId + ".cdx.json\"")
                .body(bytes);
    }

    @PostMapping("/api/v1/artifacts/{artifactId}/verify-signature")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'REVIEWER')")
    public ArtifactDtos.SignatureVerificationDto verifySignature(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID artifactId,
            @RequestBody(required = false) ArtifactDtos.VerifyArtifactRequest request,
            HttpServletRequest servletRequest
    ) {
        return signatureVerificationService.verifySignature(
                principal.getOrganizationId(),
                artifactId,
                request != null ? request.trustPolicyId() : null,
                principal.getEmail(),
                servletRequest.getRemoteAddr()
        );
    }

    @PostMapping("/api/v1/artifacts/{artifactId}/verify-provenance")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'REVIEWER')")
    public ArtifactDtos.ProvenanceVerificationDto verifyProvenance(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID artifactId,
            @RequestBody(required = false) ArtifactDtos.VerifyArtifactRequest request,
            HttpServletRequest servletRequest
    ) {
        return provenanceVerificationService.verifyProvenance(
                principal.getOrganizationId(),
                artifactId,
                request != null ? request.trustPolicyId() : null,
                request != null ? request.predicateType() : null,
                principal.getEmail(),
                servletRequest.getRemoteAddr()
        );
    }

    @PostMapping("/api/v1/artifacts/{artifactId}/evaluate-gate")
    @PreAuthorize("hasAnyRole('ADMINISTRATOR', 'SECURITY_ANALYST', 'REVIEWER')")
    public ArtifactDtos.ArtifactAuthorizationDto evaluateGate(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID artifactId,
            @Valid @RequestBody ArtifactDtos.EvaluateArtifactGateRequest request,
            HttpServletRequest servletRequest
    ) {
        return authorizationService.evaluateArtifactDeploymentGate(
                principal.getOrganizationId(),
                artifactId,
                request,
                principal.getEmail(),
                servletRequest.getRemoteAddr()
        );
    }

    @GetMapping("/api/v1/artifacts/{artifactId}/authorizations")
    @PreAuthorize("isAuthenticated()")
    public List<ArtifactDtos.ArtifactAuthorizationDto> listAuthorizations(
            @AuthenticationPrincipal DeployShieldPrincipal principal,
            @PathVariable UUID artifactId
    ) {
        return authorizationService.listAuthorizations(principal.getOrganizationId(), artifactId);
    }
}

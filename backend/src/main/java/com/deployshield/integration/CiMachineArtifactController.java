package com.deployshield.integration;

import com.deployshield.artifact.dto.ArtifactDtos;
import com.deployshield.artifact.service.ArtifactAuthorizationService;
import com.deployshield.artifact.service.ArtifactScanService;
import com.deployshield.artifact.service.ProvenanceVerificationService;
import com.deployshield.artifact.service.SignatureVerificationService;
import com.deployshield.common.ForbiddenOperationException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.integration.security.MachinePrincipal;
import com.deployshield.integration.security.MachineScope;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

/**
 * Extended CI/CD machine-token endpoints for container artifact registration, isolated image scanning,
 * signature/provenance verification, and ARTIFACT_DEPLOYMENT authorization.
 */
@RestController
public class CiMachineArtifactController {

    private final CiPipelineExecutionRepository executionRepository;
    private final ArtifactScanService artifactScanService;
    private final SignatureVerificationService signatureVerificationService;
    private final ProvenanceVerificationService provenanceVerificationService;
    private final ArtifactAuthorizationService authorizationService;

    public CiMachineArtifactController(
            CiPipelineExecutionRepository executionRepository,
            ArtifactScanService artifactScanService,
            SignatureVerificationService signatureVerificationService,
            ProvenanceVerificationService provenanceVerificationService,
            ArtifactAuthorizationService authorizationService
    ) {
        this.executionRepository = executionRepository;
        this.artifactScanService = artifactScanService;
        this.signatureVerificationService = signatureVerificationService;
        this.provenanceVerificationService = provenanceVerificationService;
        this.authorizationService = authorizationService;
    }

    @PostMapping("/api/v1/ci/pipelines/{executionId}/artifacts")
    public ArtifactDtos.ArtifactDto registerPipelineArtifact(
            @AuthenticationPrincipal MachinePrincipal principal,
            @PathVariable UUID executionId,
            @Valid @RequestBody ArtifactDtos.RegisterArtifactRequest req,
            HttpServletRequest request
    ) {
        if (!principal.hasScope(MachineScope.ARTIFACT_REGISTER) && !principal.hasScope(MachineScope.PIPELINE_TRIGGER)) {
            throw new ForbiddenOperationException("Credential lacks artifact:register scope.");
        }
        CiPipelineExecutionEntity exec = executionRepository
                .findByIdAndOrganizationId(executionId, principal.organizationId())
                .filter(e -> e.getIntegrationId().equals(principal.integrationId()))
                .orElseThrow(() -> new ResourceNotFoundException("Pipeline execution not found."));

        ArtifactDtos.RegisterArtifactRequest boundReq = new ArtifactDtos.RegisterArtifactRequest(
                req.imageReference(),
                req.registryId(),
                exec.getId(),
                exec.getSourceId(),
                exec.getScanId(),
                req.sourceCommitSha() != null ? req.sourceCommitSha() : exec.getCommitSha(),
                req.sourceRepoUrl() != null ? req.sourceRepoUrl() : exec.getRepositoryIdentity()
        );
        return artifactScanService.registerArtifact(
                principal.organizationId(),
                exec.getProjectId(),
                boundReq,
                "machine:" + principal.publicCredentialId(),
                request.getRemoteAddr()
        );
    }

    @PostMapping("/api/v1/ci/artifacts/{artifactId}/scan")
    public ArtifactDtos.ArtifactScanDto triggerArtifactScan(
            @AuthenticationPrincipal MachinePrincipal principal,
            @PathVariable UUID artifactId,
            HttpServletRequest request
    ) {
        if (!principal.hasScope(MachineScope.ARTIFACT_SCAN) && !principal.hasScope(MachineScope.PIPELINE_TRIGGER)) {
            throw new ForbiddenOperationException("Credential lacks artifact:scan scope.");
        }
        verifyProjectOwnership(principal, artifactId);
        return artifactScanService.triggerScan(
                principal.organizationId(), artifactId, "machine:" + principal.publicCredentialId(), request.getRemoteAddr());
    }

    @GetMapping("/api/v1/ci/artifacts/{artifactId}")
    public Map<String, Object> getArtifactStatus(
            @AuthenticationPrincipal MachinePrincipal principal,
            @PathVariable UUID artifactId
    ) {
        if (!principal.hasScope(MachineScope.PIPELINE_READ) && !principal.hasScope(MachineScope.ARTIFACT_GATE_READ)) {
            throw new ForbiddenOperationException("Credential lacks read scope for artifacts.");
        }
        var art = artifactScanService.requireArtifact(principal.organizationId(), artifactId);
        if (!art.getProjectId().equals(principal.projectId())) {
            throw new ForbiddenOperationException("Artifact does not belong to credential's bound project.");
        }
        List<ArtifactDtos.ArtifactScanDto> scans = artifactScanService.listScans(principal.organizationId(), artifactId);
        List<ArtifactDtos.ArtifactAuthorizationDto> auths = authorizationService.listAuthorizations(principal.organizationId(), artifactId);
        return Map.of(
                "artifact", ArtifactDtos.ArtifactDto.from(art),
                "scans", scans,
                "authorizations", auths
        );
    }

    @PostMapping("/api/v1/ci/artifacts/{artifactId}/verify-signature")
    public ArtifactDtos.SignatureVerificationDto verifySignatureFromCi(
            @AuthenticationPrincipal MachinePrincipal principal,
            @PathVariable UUID artifactId,
            @RequestBody(required = false) ArtifactDtos.VerifyArtifactRequest req,
            HttpServletRequest request
    ) {
        if (!principal.hasScope(MachineScope.ARTIFACT_SCAN) && !principal.hasScope(MachineScope.PIPELINE_TRIGGER)) {
            throw new ForbiddenOperationException("Credential lacks artifact:scan scope.");
        }
        verifyProjectOwnership(principal, artifactId);
        return signatureVerificationService.verifySignature(
                principal.organizationId(), artifactId,
                req != null ? req.trustPolicyId() : null,
                "machine:" + principal.publicCredentialId(), request.getRemoteAddr());
    }

    @PostMapping("/api/v1/ci/artifacts/{artifactId}/verify-provenance")
    public ArtifactDtos.ProvenanceVerificationDto verifyProvenanceFromCi(
            @AuthenticationPrincipal MachinePrincipal principal,
            @PathVariable UUID artifactId,
            @RequestBody(required = false) ArtifactDtos.VerifyArtifactRequest req,
            HttpServletRequest request
    ) {
        if (!principal.hasScope(MachineScope.ARTIFACT_SCAN) && !principal.hasScope(MachineScope.PIPELINE_TRIGGER)) {
            throw new ForbiddenOperationException("Credential lacks artifact:scan scope.");
        }
        verifyProjectOwnership(principal, artifactId);
        return provenanceVerificationService.verifyProvenance(
                principal.organizationId(), artifactId,
                req != null ? req.trustPolicyId() : null,
                req != null ? req.predicateType() : null,
                "machine:" + principal.publicCredentialId(), request.getRemoteAddr());
    }

    @PostMapping("/api/v1/ci/artifacts/{artifactId}/gate")
    public ArtifactDtos.ArtifactAuthorizationDto evaluateArtifactGateFromCi(
            @AuthenticationPrincipal MachinePrincipal principal,
            @PathVariable UUID artifactId,
            @Valid @RequestBody ArtifactDtos.EvaluateArtifactGateRequest req,
            HttpServletRequest request
    ) {
        if (!principal.hasScope(MachineScope.ARTIFACT_GATE_READ) && !principal.hasScope(MachineScope.GATE_READ)) {
            throw new ForbiddenOperationException("Credential lacks artifact:gate:read scope.");
        }
        verifyProjectOwnership(principal, artifactId);
        return authorizationService.evaluateArtifactDeploymentGate(
                principal.organizationId(), artifactId, req,
                "machine:" + principal.publicCredentialId(), request.getRemoteAddr());
    }

    @GetMapping("/api/v1/ci/artifacts/{artifactId}/gate/revalidate")
    public ArtifactAuthorizationService.LiveAdmissionCheck revalidateFromCi(
            @AuthenticationPrincipal MachinePrincipal principal,
            @PathVariable UUID artifactId,
            @RequestParam(defaultValue = "PRODUCTION") String environment,
            @RequestParam(required = false) UUID clusterId,
            @RequestParam(required = false) String namespaceName
    ) {
        if (!principal.hasScope(MachineScope.ARTIFACT_GATE_READ) && !principal.hasScope(MachineScope.GATE_READ)) {
            throw new ForbiddenOperationException("Credential lacks artifact:gate:read scope.");
        }
        var art = artifactScanService.requireArtifact(principal.organizationId(), artifactId);
        if (!art.getProjectId().equals(principal.projectId())) {
            throw new ForbiddenOperationException("Artifact does not belong to credential's bound project.");
        }
        String ref = art.getImmutableReference() != null ? art.getImmutableReference() : art.getRequestedRef();
        return authorizationService.checkLiveDeploymentEligibility(
                principal.organizationId(), clusterId, art.getProjectId(), namespaceName, environment, ref);
    }

    private void verifyProjectOwnership(MachinePrincipal principal, UUID artifactId) {
        var art = artifactScanService.requireArtifact(principal.organizationId(), artifactId);
        if (!art.getProjectId().equals(principal.projectId())) {
            throw new ForbiddenOperationException("Artifact does not belong to credential's bound project.");
        }
    }
}

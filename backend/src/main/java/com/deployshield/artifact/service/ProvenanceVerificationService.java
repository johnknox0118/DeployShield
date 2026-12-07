package com.deployshield.artifact.service;

import com.deployshield.artifact.dto.ArtifactDtos;
import com.deployshield.artifact.model.*;
import com.deployshield.artifact.repository.ArtifactProvenanceVerificationRepository;
import com.deployshield.artifact.repository.ArtifactRegistryRepository;
import com.deployshield.artifact.repository.ContainerArtifactRepository;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.integration.CiPipelineExecutionRepository;
import com.deployshield.scanner.ScannerRunnerClient;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ProvenanceVerificationService {

    private final ContainerArtifactRepository artifactRepository;
    private final ArtifactRegistryRepository registryRepository;
    private final ArtifactProvenanceVerificationRepository provenanceRepository;
    private final CiPipelineExecutionRepository pipelineExecutionRepository;
    private final TrustPolicyService trustPolicyService;
    private final SignatureVerificationService signatureVerificationService;
    private final ScannerRunnerClient scannerRunnerClient;
    private final ObjectMapper objectMapper;
    private final AuditService auditService;

    public ProvenanceVerificationService(
            ContainerArtifactRepository artifactRepository,
            ArtifactRegistryRepository registryRepository,
            ArtifactProvenanceVerificationRepository provenanceRepository,
            CiPipelineExecutionRepository pipelineExecutionRepository,
            TrustPolicyService trustPolicyService,
            SignatureVerificationService signatureVerificationService,
            ScannerRunnerClient scannerRunnerClient,
            ObjectMapper objectMapper,
            AuditService auditService
    ) {
        this.artifactRepository = artifactRepository;
        this.registryRepository = registryRepository;
        this.provenanceRepository = provenanceRepository;
        this.pipelineExecutionRepository = pipelineExecutionRepository;
        this.trustPolicyService = trustPolicyService;
        this.signatureVerificationService = signatureVerificationService;
        this.scannerRunnerClient = scannerRunnerClient;
        this.objectMapper = objectMapper;
        this.auditService = auditService;
    }

    @Transactional
    public ArtifactDtos.ProvenanceVerificationDto verifyProvenance(
            UUID organizationId,
            UUID artifactId,
            UUID trustPolicyId,
            String predicateType,
            String actorEmail,
            String sourceIp
    ) {
        ContainerArtifactEntity artifact = artifactRepository.findByIdAndOrganizationId(artifactId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Container artifact not found."));
        if (artifact.getDigestVerificationStatus() != DigestVerificationStatus.VERIFIED
                || artifact.getImmutableReference() == null) {
            throw new BadRequestException("ARTIFACT_DIGEST_NOT_VERIFIED",
                    "Provenance verification requires an immutable verified artifact digest first.");
        }

        TrustPolicyService.ResolvedTrustPolicy resolved =
                trustPolicyService.resolveForArtifact(organizationId, artifact.getProjectId(), trustPolicyId);

        if (resolved == null || resolved.policy().getStatus() == TrustPolicyStatus.REVOKED
                || resolved.version() == null) {
            ArtifactProvenanceVerificationEntity entity = new ArtifactProvenanceVerificationEntity();
            entity.setOrganizationId(organizationId);
            entity.setProjectId(artifact.getProjectId());
            entity.setArtifactId(artifact.getId());
            entity.setVerificationStatus(ProvenanceVerificationStatus.MISSING);
            entity.setDiagnosticMessage("No active trust policy available to validate signed provenance attestation.");
            return ArtifactDtos.ProvenanceVerificationDto.from(provenanceRepository.saveAndFlush(entity));
        }

        ArtifactTrustPolicyEntity policy = resolved.policy();
        ArtifactTrustPolicyVersionEntity version = resolved.version();
        ArtifactRegistryEntity registry = artifact.getRegistryId() != null
                ? registryRepository.findByIdAndOrganizationId(artifact.getRegistryId(), organizationId).orElse(null)
                : null;

        Map<String, Object> payload = signatureVerificationService.buildCosignRunnerPayload(artifact, policy, version, registry);
        payload.put("predicateType", (predicateType != null && !predicateType.isBlank()) ? predicateType : "slsaprovenance1");

        ScannerRunnerClient.RunnerCosignAttestationResponse res = scannerRunnerClient.verifyCosignAttestation(payload);

        String sourceStageDecision = resolveSourceStageDecision(artifact);
        boolean subjectMatches = res.verified() && res.subjectDigest() != null
                && res.subjectDigest().equalsIgnoreCase(artifact.getManifestDigest());
        boolean commitMatches = computeCommitMatches(artifact, res.sourceCommitSha());
        boolean builderAllowed = checkBuilderAllowed(version.getAllowedBuilderIdsJson(), res.builderId());

        ProvenanceVerificationStatus status;
        String diagnostic = res.diagnosticMessage();
        if (!res.verified()) {
            status = mapAttestationFailure(res.statusHint());
        } else if (!subjectMatches) {
            status = ProvenanceVerificationStatus.DIGEST_MISMATCH;
            diagnostic = "Attestation subject digest (" + res.subjectDigest() + ") does not match artifact digest (" + artifact.getManifestDigest() + ").";
        } else if (!builderAllowed) {
            status = ProvenanceVerificationStatus.UNTRUSTED_BUILDER;
            diagnostic = "Provenance builder identity '" + res.builderId() + "' is not in trust policy allowedBuilderIds.";
        } else if (artifact.getSourceCommitSha() != null && !artifact.getSourceCommitSha().isBlank() && !commitMatches) {
            status = ProvenanceVerificationStatus.SOURCE_MISMATCH;
            diagnostic = "Provenance source commit (" + res.sourceCommitSha() + ") mismatches linked commit (" + artifact.getSourceCommitSha() + ").";
        } else {
            status = ProvenanceVerificationStatus.VERIFIED;
        }

        ArtifactProvenanceVerificationEntity entity = new ArtifactProvenanceVerificationEntity();
        entity.setOrganizationId(organizationId);
        entity.setProjectId(artifact.getProjectId());
        entity.setArtifactId(artifact.getId());
        entity.setTrustPolicyId(policy.getId());
        entity.setTrustPolicyVersionId(version.getId());
        entity.setVerificationStatus(status);
        entity.setPredicateType(res.predicateType());
        entity.setSubjectDigest(res.subjectDigest());
        entity.setSubjectMatchesArtifact(subjectMatches);
        entity.setBuilderId(res.builderId());
        entity.setSourceRepository(res.sourceRepository());
        entity.setSourceCommitSha(res.sourceCommitSha());
        entity.setSourceCommitMatches(commitMatches);
        entity.setSourceStageDecision(sourceStageDecision);
        entity.setVerifierVersion(res.verifierVersion());
        entity.setDiagnosticMessage(truncate(diagnostic, 390));
        entity.setRawPredicateJson(res.rawPredicateJson());
        entity = provenanceRepository.saveAndFlush(entity);

        auditService.record(organizationId, null, actorEmail, artifact.getId(),
                "ARTIFACT_PROVENANCE_VERIFIED", artifact.getImmutableReference(),
                artifact.getRepositoryName(),
                status == ProvenanceVerificationStatus.VERIFIED ? AuditResult.SUCCESS : AuditResult.DENIED,
                sourceIp, Map.of("status", status.name(), "sourceStageDecision", sourceStageDecision));
        return ArtifactDtos.ProvenanceVerificationDto.from(entity);
    }

    @Transactional(readOnly = true)
    public ArtifactProvenanceVerificationEntity getLatestOrNull(UUID artifactId) {
        return provenanceRepository.findFirstByArtifactIdOrderByVerifiedAtDesc(artifactId).orElse(null);
    }

    private String resolveSourceStageDecision(ContainerArtifactEntity artifact) {
        if (artifact.getPipelineExecutionId() != null) {
            return pipelineExecutionRepository.findByIdAndOrganizationId(artifact.getPipelineExecutionId(), artifact.getOrganizationId())
                    .map(exec -> exec.getGateDecision() != null ? exec.getGateDecision().name() : "PENDING")
                    .orElse("MISSING");
        }
        return "MISSING";
    }

    private static boolean computeCommitMatches(ContainerArtifactEntity artifact, String attCommit) {
        String expected = artifact.getSourceCommitSha();
        if (expected == null || expected.isBlank()) {
            return attCommit != null && !attCommit.isBlank();
        }
        if (attCommit == null || attCommit.isBlank()) {
            return false;
        }
        String a = expected.trim().toLowerCase(Locale.ROOT);
        String b = attCommit.trim().toLowerCase(Locale.ROOT);
        return a.equals(b) || b.endsWith(a) || a.endsWith(b);
    }

    private boolean checkBuilderAllowed(String allowedJson, String builderId) {
        if (allowedJson == null || allowedJson.isBlank() || "[]".equals(allowedJson.trim())) {
            return true;
        }
        if (builderId == null || builderId.isBlank()) {
            return false;
        }
        try {
            List<String> allowed = objectMapper.readValue(allowedJson, new TypeReference<>() {});
            return allowed.isEmpty() || allowed.stream().anyMatch(a -> a.equalsIgnoreCase(builderId.trim()));
        } catch (Exception ex) {
            return false;
        }
    }

    private static ProvenanceVerificationStatus mapAttestationFailure(String hint) {
        if (hint == null) return ProvenanceVerificationStatus.ERROR;
        return switch (hint) {
            case "MISSING" -> ProvenanceVerificationStatus.MISSING;
            case "INVALID_ATTESTATION" -> ProvenanceVerificationStatus.INVALID_ATTESTATION;
            default -> ProvenanceVerificationStatus.ERROR;
        };
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}

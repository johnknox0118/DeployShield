package com.deployshield.artifact.service;

import com.deployshield.artifact.dto.ArtifactDtos;
import com.deployshield.artifact.model.*;
import com.deployshield.artifact.repository.ArtifactRegistryRepository;
import com.deployshield.artifact.repository.ArtifactSignatureVerificationRepository;
import com.deployshield.artifact.repository.ContainerArtifactRepository;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.integration.security.WebhookSecretCryptoService;
import com.deployshield.scanner.ScannerRunnerClient;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class SignatureVerificationService {

    private final ContainerArtifactRepository artifactRepository;
    private final ArtifactRegistryRepository registryRepository;
    private final ArtifactSignatureVerificationRepository signatureRepository;
    private final TrustPolicyService trustPolicyService;
    private final ScannerRunnerClient scannerRunnerClient;
    private final WebhookSecretCryptoService cryptoService;
    private final AuditService auditService;

    public SignatureVerificationService(
            ContainerArtifactRepository artifactRepository,
            ArtifactRegistryRepository registryRepository,
            ArtifactSignatureVerificationRepository signatureRepository,
            TrustPolicyService trustPolicyService,
            ScannerRunnerClient scannerRunnerClient,
            WebhookSecretCryptoService cryptoService,
            AuditService auditService
    ) {
        this.artifactRepository = artifactRepository;
        this.registryRepository = registryRepository;
        this.signatureRepository = signatureRepository;
        this.trustPolicyService = trustPolicyService;
        this.scannerRunnerClient = scannerRunnerClient;
        this.cryptoService = cryptoService;
        this.auditService = auditService;
    }

    @Transactional
    public ArtifactDtos.SignatureVerificationDto verifySignature(
            UUID organizationId,
            UUID artifactId,
            UUID trustPolicyId,
            String actorEmail,
            String sourceIp
    ) {
        ContainerArtifactEntity artifact = artifactRepository.findByIdAndOrganizationId(artifactId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Container artifact not found."));

        if (artifact.getDigestVerificationStatus() != DigestVerificationStatus.VERIFIED
                || artifact.getImmutableReference() == null) {
            throw new BadRequestException("ARTIFACT_DIGEST_NOT_VERIFIED",
                    "Signature verification requires an immutable, SHA-256 verified artifact manifest digest first.");
        }

        TrustPolicyService.ResolvedTrustPolicy resolved =
                trustPolicyService.resolveForArtifact(organizationId, artifact.getProjectId(), trustPolicyId);

        if (resolved == null || resolved.policy().getStatus() == TrustPolicyStatus.REVOKED
                || resolved.version() == null) {
            ArtifactSignatureVerificationEntity sig = new ArtifactSignatureVerificationEntity();
            sig.setOrganizationId(organizationId);
            sig.setProjectId(artifact.getProjectId());
            sig.setArtifactId(artifact.getId());
            sig.setTrustPolicyId(resolved != null ? resolved.policy().getId() : null);
            sig.setVerificationStatus(resolved != null && resolved.policy().getStatus() == TrustPolicyStatus.REVOKED
                    ? SignatureVerificationStatus.REVOKED
                    : SignatureVerificationStatus.UNTRUSTED_SIGNER);
            sig.setDiagnosticMessage(resolved != null
                    ? "Configured trust policy is revoked or inactive."
                    : "No active trust policy exists for this artifact or organization.");
            sig = signatureRepository.saveAndFlush(sig);
            return ArtifactDtos.SignatureVerificationDto.from(sig);
        }

        ArtifactTrustPolicyEntity policy = resolved.policy();
        ArtifactTrustPolicyVersionEntity version = resolved.version();
        ArtifactRegistryEntity registry = artifact.getRegistryId() != null
                ? registryRepository.findByIdAndOrganizationId(artifact.getRegistryId(), organizationId).orElse(null)
                : null;

        Map<String, Object> payload = buildCosignRunnerPayload(artifact, policy, version, registry);
        ScannerRunnerClient.RunnerCosignVerifyResponse res = scannerRunnerClient.verifyCosignSignature(payload);

        SignatureVerificationStatus status = res.verified()
                ? SignatureVerificationStatus.VERIFIED
                : mapFailureStatus(res.statusHint());

        ArtifactSignatureVerificationEntity entity = new ArtifactSignatureVerificationEntity();
        entity.setOrganizationId(organizationId);
        entity.setProjectId(artifact.getProjectId());
        entity.setArtifactId(artifact.getId());
        entity.setTrustPolicyId(policy.getId());
        entity.setTrustPolicyVersionId(version.getId());
        entity.setVerificationStatus(status);
        entity.setSignerType(policy.getSignerType());
        entity.setSignerIdentity(res.signerIdentity());
        entity.setKeyFingerprintSha256(version.getKeyFingerprintSha256());
        entity.setSignatureDigest(artifact.getManifestDigest());
        entity.setRekorVerified(res.rekorVerified());
        entity.setVerifierVersion(res.verifierVersion());
        entity.setDiagnosticMessage(truncate(res.diagnosticMessage(), 390));
        entity.setRawEvidenceJson(res.rawEvidenceJson());
        entity = signatureRepository.saveAndFlush(entity);

        auditService.record(organizationId, null, actorEmail, artifact.getId(),
                "ARTIFACT_SIGNATURE_VERIFIED", artifact.getImmutableReference(),
                artifact.getRepositoryName(),
                status == SignatureVerificationStatus.VERIFIED ? AuditResult.SUCCESS : AuditResult.DENIED,
                sourceIp, Map.of("status", status.name(), "trustPolicy", policy.getName()));
        return ArtifactDtos.SignatureVerificationDto.from(entity);
    }

    @Transactional(readOnly = true)
    public ArtifactSignatureVerificationEntity getLatestOrNull(UUID artifactId) {
        return signatureRepository.findFirstByArtifactIdOrderByVerifiedAtDesc(artifactId).orElse(null);
    }

    Map<String, Object> buildCosignRunnerPayload(
            ContainerArtifactEntity artifact,
            ArtifactTrustPolicyEntity policy,
            ArtifactTrustPolicyVersionEntity version,
            ArtifactRegistryEntity registry
    ) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("jobId", UUID.randomUUID().toString());
        payload.put("imageRef", artifact.getImmutableReference());
        payload.put("signerType", policy.getSignerType().name());
        payload.put("publicKeyPem", version.getPublicKeyPem());
        payload.put("oidcIssuer", version.getOidcIssuer());
        payload.put("subjectPattern", version.getSubjectPattern());
        payload.put("requireRekor", version.isRequireRekor());
        if (registry != null) {
            boolean allowHttp = registry.getBaseUrl().toLowerCase().startsWith("http://") && !registry.isTlsVerify();
            payload.put("allowHttpRegistry", allowHttp);
            payload.put("allowInsecureTls", !registry.isTlsVerify());
            payload.put("caCertPem", registry.getCaCertificatePem());
            if (registry.getEncryptedUsername() != null) {
                payload.put("registryUsername", cryptoService.decrypt(registry.getEncryptedUsername()));
            }
            if (registry.getEncryptedSecret() != null) {
                payload.put("registrySecret", cryptoService.decrypt(registry.getEncryptedSecret()));
            }
        }
        return payload;
    }

    private static SignatureVerificationStatus mapFailureStatus(String hint) {
        if (hint == null) return SignatureVerificationStatus.ERROR;
        return switch (hint) {
            case "MISSING" -> SignatureVerificationStatus.MISSING;
            case "UNTRUSTED_SIGNER" -> SignatureVerificationStatus.UNTRUSTED_SIGNER;
            case "INVALID_SIGNATURE" -> SignatureVerificationStatus.INVALID_SIGNATURE;
            default -> SignatureVerificationStatus.ERROR;
        };
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}

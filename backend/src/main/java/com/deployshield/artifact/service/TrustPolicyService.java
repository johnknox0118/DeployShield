package com.deployshield.artifact.service;

import com.deployshield.artifact.dto.ArtifactDtos;
import com.deployshield.artifact.model.*;
import com.deployshield.artifact.repository.*;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.policy.DecisionValidityStatus;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class TrustPolicyService {

    private final ArtifactTrustPolicyRepository trustPolicyRepository;
    private final ArtifactTrustPolicyVersionRepository versionRepository;
    private final ArtifactDeploymentAuthorizationRepository authorizationRepository;
    private final ObjectMapper objectMapper;
    private final AuditService auditService;

    public TrustPolicyService(
            ArtifactTrustPolicyRepository trustPolicyRepository,
            ArtifactTrustPolicyVersionRepository versionRepository,
            ArtifactDeploymentAuthorizationRepository authorizationRepository,
            ObjectMapper objectMapper,
            AuditService auditService
    ) {
        this.trustPolicyRepository = trustPolicyRepository;
        this.versionRepository = versionRepository;
        this.authorizationRepository = authorizationRepository;
        this.objectMapper = objectMapper;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public List<ArtifactDtos.TrustPolicyDto> list(UUID organizationId) {
        return trustPolicyRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId)
                .stream()
                .map(this::toDto)
                .toList();
    }

    @Transactional
    public ArtifactDtos.TrustPolicyDto create(
            DeployShieldPrincipal principal,
            ArtifactDtos.CreateTrustPolicyRequest request,
            String sourceIp
    ) {
        if (trustPolicyRepository.existsByOrganizationIdAndNameIgnoreCase(principal.getOrganizationId(), request.name().trim())) {
            throw new ConflictException("TRUST_POLICY_EXISTS", "A trust policy with that name already exists.");
        }
        validateTrustPayload(request);

        ArtifactTrustPolicyEntity policy = new ArtifactTrustPolicyEntity();
        policy.setOrganizationId(principal.getOrganizationId());
        policy.setProjectId(request.projectId());
        policy.setName(request.name().trim());
        policy.setDescription(request.description());
        policy.setSignerType(request.signerType());
        policy.setStatus(TrustPolicyStatus.ACTIVE);
        policy.setCreatedByEmail(principal.getEmail());
        policy = trustPolicyRepository.saveAndFlush(policy);

        ArtifactTrustPolicyVersionEntity version = createVersion(policy, 1, request, principal.getEmail());
        policy.setActiveVersionId(version.getId());
        policy = trustPolicyRepository.saveAndFlush(policy);

        invalidateDriftAuthorizations(principal.getOrganizationId(), "Trust policy created/activated: " + policy.getName());
        auditService.record(principal.getOrganizationId(), principal.getUserId(), principal.getEmail(),
                policy.getId(), "TRUST_POLICY_CREATED", policy.getName(), "-", AuditResult.SUCCESS, sourceIp, null);
        return toDto(policy);
    }

    @Transactional
    public ArtifactDtos.TrustPolicyDto rotateVersion(
            DeployShieldPrincipal principal,
            UUID trustPolicyId,
            ArtifactDtos.CreateTrustPolicyRequest request,
            String sourceIp
    ) {
        ArtifactTrustPolicyEntity policy = trustPolicyRepository.findByIdAndOrganizationId(trustPolicyId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Artifact trust policy not found."));
        validateTrustPayload(request);

        List<ArtifactTrustPolicyVersionEntity> existing = versionRepository.findAllByTrustPolicyIdOrderByVersionNumberDesc(policy.getId());
        int nextVersion = existing.isEmpty() ? 1 : existing.get(0).getVersionNumber() + 1;
        for (ArtifactTrustPolicyVersionEntity v : existing) {
            if (v.getStatus() == TrustPolicyStatus.ACTIVE) {
                v.setStatus(TrustPolicyStatus.INACTIVE);
                versionRepository.save(v);
            }
        }
        policy.setSignerType(request.signerType());
        policy.setStatus(TrustPolicyStatus.ACTIVE);
        ArtifactTrustPolicyVersionEntity newVer = createVersion(policy, nextVersion, request, principal.getEmail());
        policy.setActiveVersionId(newVer.getId());
        policy = trustPolicyRepository.saveAndFlush(policy);

        invalidateDriftAuthorizations(principal.getOrganizationId(), "Trust policy rotated: " + policy.getName());
        auditService.record(principal.getOrganizationId(), principal.getUserId(), principal.getEmail(),
                policy.getId(), "TRUST_POLICY_ROTATED", policy.getName(), "-", AuditResult.SUCCESS, sourceIp, null);
        return toDto(policy);
    }

    @Transactional
    public ArtifactDtos.TrustPolicyDto revoke(DeployShieldPrincipal principal, UUID trustPolicyId, String sourceIp) {
        ArtifactTrustPolicyEntity policy = trustPolicyRepository.findByIdAndOrganizationId(trustPolicyId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Artifact trust policy not found."));
        policy.setStatus(TrustPolicyStatus.REVOKED);
        if (policy.getActiveVersionId() != null) {
            versionRepository.findById(policy.getActiveVersionId()).ifPresent(v -> {
                v.setStatus(TrustPolicyStatus.REVOKED);
                versionRepository.save(v);
            });
        }
        policy = trustPolicyRepository.saveAndFlush(policy);
        invalidateDriftAuthorizations(principal.getOrganizationId(), "Trust policy revoked: " + policy.getName());
        auditService.record(principal.getOrganizationId(), principal.getUserId(), principal.getEmail(),
                policy.getId(), "TRUST_POLICY_REVOKED", policy.getName(), "-", AuditResult.SUCCESS, sourceIp, null);
        return toDto(policy);
    }

    @Transactional(readOnly = true)
    public ResolvedTrustPolicy resolveForArtifact(UUID organizationId, UUID projectId, UUID explicitPolicyId) {
        if (explicitPolicyId != null) {
            ArtifactTrustPolicyEntity pol = trustPolicyRepository.findByIdAndOrganizationId(explicitPolicyId, organizationId)
                    .orElseThrow(() -> new ResourceNotFoundException("Specified trust policy not found."));
            ArtifactTrustPolicyVersionEntity ver = pol.getActiveVersionId() != null
                    ? versionRepository.findById(pol.getActiveVersionId()).orElse(null)
                    : null;
            return new ResolvedTrustPolicy(pol, ver);
        }
        List<ArtifactTrustPolicyEntity> candidates = trustPolicyRepository
                .findAllByOrganizationIdAndStatusOrderByCreatedAtDesc(organizationId, TrustPolicyStatus.ACTIVE);
        ArtifactTrustPolicyEntity matched = candidates.stream()
                .filter(p -> projectId != null && projectId.equals(p.getProjectId()))
                .findFirst()
                .orElseGet(() -> candidates.stream().filter(p -> p.getProjectId() == null).findFirst().orElse(null));
        if (matched == null) {
            return null;
        }
        ArtifactTrustPolicyVersionEntity ver = matched.getActiveVersionId() != null
                ? versionRepository.findById(matched.getActiveVersionId()).orElse(null)
                : null;
        return new ResolvedTrustPolicy(matched, ver);
    }

    @Transactional(readOnly = true)
    public String computeActiveTrustChecksum(UUID organizationId, UUID projectId) {
        List<ArtifactTrustPolicyEntity> active = trustPolicyRepository
                .findAllByOrganizationIdAndStatusOrderByCreatedAtDesc(organizationId, TrustPolicyStatus.ACTIVE)
                .stream()
                .filter(p -> p.getProjectId() == null || p.getProjectId().equals(projectId))
                .toList();
        if (active.isEmpty()) {
            return "NONE";
        }
        StringBuilder sb = new StringBuilder();
        for (ArtifactTrustPolicyEntity p : active) {
            sb.append(p.getId()).append(':').append(p.getActiveVersionId()).append(';');
        }
        return sha256Hex(sb.toString());
    }

    public record ResolvedTrustPolicy(ArtifactTrustPolicyEntity policy, ArtifactTrustPolicyVersionEntity version) {}

    private ArtifactTrustPolicyVersionEntity createVersion(
            ArtifactTrustPolicyEntity policy,
            int versionNum,
            ArtifactDtos.CreateTrustPolicyRequest req,
            String actorEmail
    ) {
        String pem = req.publicKeyPem() != null && !req.publicKeyPem().isBlank() ? req.publicKeyPem().trim() : null;
        String fingerprint = pem != null ? sha256Hex(pem) : null;
        String buildersJson;
        try {
            buildersJson = objectMapper.writeValueAsString(req.allowedBuilderIds() != null ? req.allowedBuilderIds() : List.of());
        } catch (Exception ex) {
            buildersJson = "[]";
        }
        String checksum = sha256Hex(policy.getId() + "|" + versionNum + "|" + policy.getSignerType()
                + "|" + Objects.toString(pem, "") + "|" + Objects.toString(req.oidcIssuer(), "")
                + "|" + Objects.toString(req.subjectPattern(), "") + "|" + buildersJson);

        ArtifactTrustPolicyVersionEntity v = new ArtifactTrustPolicyVersionEntity();
        v.setOrganizationId(policy.getOrganizationId());
        v.setTrustPolicyId(policy.getId());
        v.setVersionNumber(versionNum);
        v.setStatus(TrustPolicyStatus.ACTIVE);
        v.setPublicKeyPem(pem);
        v.setKeyFingerprintSha256(fingerprint);
        v.setOidcIssuer(req.oidcIssuer() != null ? req.oidcIssuer().trim() : null);
        v.setSubjectPattern(req.subjectPattern() != null ? req.subjectPattern().trim() : null);
        v.setAllowedBuilderIdsJson(buildersJson);
        v.setRequireRekor(Boolean.TRUE.equals(req.requireRekor()));
        v.setImmutableChecksum(checksum);
        v.setActivatedByEmail(actorEmail);
        v.setActivatedAt(Instant.now());
        return versionRepository.saveAndFlush(v);
    }

    private void invalidateDriftAuthorizations(UUID organizationId, String reason) {
        List<ArtifactDeploymentAuthorizationEntity> validAuths = authorizationRepository
                .findAllByOrganizationIdAndValidityStatus(organizationId, DecisionValidityStatus.VALID);
        for (ArtifactDeploymentAuthorizationEntity auth : validAuths) {
            auth.setValidityStatus(DecisionValidityStatus.INVALIDATED);
            auth.setEligible(false);
            auth.setInvalidationReason(reason);
        }
        authorizationRepository.saveAll(validAuths);
    }

    private static void validateTrustPayload(ArtifactDtos.CreateTrustPolicyRequest request) {
        if (request.signerType() == SignerType.COSIGN_KEY) {
            if (request.publicKeyPem() == null || !request.publicKeyPem().contains("BEGIN PUBLIC KEY")) {
                throw new BadRequestException("INVALID_PUBLIC_KEY", "COSIGN_KEY trust policy requires a PEM public key.");
            }
        } else {
            if (request.oidcIssuer() == null || request.oidcIssuer().isBlank()
                    || request.subjectPattern() == null || request.subjectPattern().isBlank()) {
                throw new BadRequestException("INVALID_KEYLESS_TRUST_RULE",
                        "COSIGN_KEYLESS trust policy requires oidcIssuer and subjectPattern.");
            }
        }
    }

    private ArtifactDtos.TrustPolicyDto toDto(ArtifactTrustPolicyEntity p) {
        ArtifactTrustPolicyVersionEntity v = p.getActiveVersionId() != null
                ? versionRepository.findById(p.getActiveVersionId()).orElse(null)
                : null;
        return new ArtifactDtos.TrustPolicyDto(
                p.getId(), p.getProjectId(), p.getName(), p.getDescription(),
                p.getSignerType(), p.getStatus(), p.getActiveVersionId(),
                v != null ? v.getVersionNumber() : 0,
                v != null ? v.getKeyFingerprintSha256() : null,
                v != null ? v.getOidcIssuer() : null,
                v != null ? v.getSubjectPattern() : null,
                v != null && v.isRequireRekor(),
                v != null ? v.getImmutableChecksum() : null,
                p.getCreatedAt(), p.getUpdatedAt()
        );
    }

    private static String sha256Hex(String val) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(val.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}

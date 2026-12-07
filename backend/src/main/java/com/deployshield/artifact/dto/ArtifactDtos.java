package com.deployshield.artifact.dto;

import com.deployshield.artifact.model.*;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.Severity;
import com.deployshield.integration.provider.AuthorizationScope;
import com.deployshield.policy.DecisionValidityStatus;
import com.deployshield.policy.GateDecisionType;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class ArtifactDtos {

    private ArtifactDtos() {
    }

    public record CreateRegistryRequest(
            @NotBlank String name,
            @NotBlank String baseUrl,
            @NotNull RegistryType registryType,
            RegistryAuthMode authMode,
            String username,
            String secret,
            Boolean tlsVerify,
            Boolean allowPrivateNetwork,
            String caCertificatePem
    ) {}

    public record RegistryDto(
            UUID id,
            String name,
            String registryHost,
            RegistryType registryType,
            String baseUrl,
            boolean tlsVerify,
            boolean allowPrivateNetwork,
            RegistryAuthMode authMode,
            boolean credentialsConfigured,
            boolean caCertificateConfigured,
            RegistryStatus status,
            RegistryConnectivityStatus connectivityStatus,
            String connectivityMessage,
            Instant lastVerifiedAt,
            String createdByEmail,
            Instant createdAt
    ) {
        public static RegistryDto from(ArtifactRegistryEntity e) {
            return new RegistryDto(
                    e.getId(), e.getName(), e.getRegistryHost(), e.getRegistryType(),
                    e.getBaseUrl(), e.isTlsVerify(), e.isAllowPrivateNetwork(), e.getAuthMode(),
                    e.getEncryptedSecret() != null && !e.getEncryptedSecret().isBlank(),
                    e.getCaCertificatePem() != null && !e.getCaCertificatePem().isBlank(),
                    e.getStatus(), e.getConnectivityStatus(), e.getConnectivityMessage(),
                    e.getLastVerifiedAt(), e.getCreatedByEmail(), e.getCreatedAt()
            );
        }
    }

    public record RegisterArtifactRequest(
            @NotBlank String imageReference,
            UUID registryId,
            UUID pipelineExecutionId,
            UUID sourceId,
            UUID sourceScanId,
            String sourceCommitSha,
            String sourceRepoUrl
    ) {}

    public record ArtifactDto(
            UUID id,
            UUID projectId,
            UUID registryId,
            UUID pipelineExecutionId,
            UUID sourceId,
            UUID sourceScanId,
            String registryHost,
            String repositoryName,
            String requestedTag,
            String requestedRef,
            String manifestDigest,
            String manifestMediaType,
            String architecture,
            String osName,
            boolean multiPlatformIndex,
            String configDigest,
            Long compressedSizeBytes,
            String sourceCommitSha,
            String sourceRepoUrl,
            DigestVerificationStatus digestVerificationStatus,
            String verificationError,
            String immutableReference,
            String createdByEmail,
            Instant createdAt,
            Instant updatedAt
    ) {
        public static ArtifactDto from(ContainerArtifactEntity e) {
            return new ArtifactDto(
                    e.getId(), e.getProjectId(), e.getRegistryId(), e.getPipelineExecutionId(),
                    e.getSourceId(), e.getSourceScanId(), e.getRegistryHost(), e.getRepositoryName(),
                    e.getRequestedTag(), e.getRequestedRef(), e.getManifestDigest(), e.getManifestMediaType(),
                    e.getArchitecture(), e.getOsName(), e.isMultiPlatformIndex(), e.getConfigDigest(),
                    e.getCompressedSizeBytes(), e.getSourceCommitSha(), e.getSourceRepoUrl(),
                    e.getDigestVerificationStatus(), e.getVerificationError(), e.getImmutableReference(),
                    e.getCreatedByEmail(), e.getCreatedAt(), e.getUpdatedAt()
            );
        }
    }

    public record ArtifactScanDto(
            UUID id,
            UUID artifactId,
            ArtifactScanStatus status,
            String scannerVersion,
            String trivyDbVersion,
            String archiveSha256,
            int findingCount,
            int criticalCount,
            int highCount,
            int mediumCount,
            int lowCount,
            int secretCount,
            int misconfigCount,
            String errorCode,
            String errorMessage,
            Instant queuedAt,
            Instant startedAt,
            Instant completedAt
    ) {
        public static ArtifactScanDto from(ArtifactScanJobEntity e) {
            return new ArtifactScanDto(
                    e.getId(), e.getArtifactId(), e.getStatus(), e.getScannerVersion(),
                    e.getTrivyDbVersion(), e.getArchiveSha256(), e.getFindingCount(),
                    e.getCriticalCount(), e.getHighCount(), e.getMediumCount(), e.getLowCount(),
                    e.getSecretCount(), e.getMisconfigCount(), e.getErrorCode(),
                    e.getErrorMessage(), e.getQueuedAt(), e.getStartedAt(), e.getCompletedAt()
            );
        }
    }

    public record ArtifactFindingDto(
            UUID id,
            UUID artifactScanId,
            String title,
            String description,
            FindingType type,
            Severity severity,
            String layerDigest,
            String target,
            String packageName,
            String installedVersion,
            String fixedVersion,
            String cve,
            String purl,
            boolean fixAvailable,
            boolean kevListed,
            Double epssScore,
            Double cvssScore,
            Double contextualScore,
            Double uncertaintyUpper,
            String evidenceRedacted,
            String rawSource
    ) {
        public static ArtifactFindingDto from(ArtifactFindingEntity e) {
            return new ArtifactFindingDto(
                    e.getId(), e.getArtifactScanId(), e.getTitle(), e.getDescription(),
                    e.getType(), e.getSeverity(), e.getLayerDigest(), e.getTarget(),
                    e.getPackageName(), e.getInstalledVersion(), e.getFixedVersion(),
                    e.getCve(), e.getPurl(), e.isFixAvailable(), e.isKevListed(),
                    e.getEpssScore(), e.getCvssScore(), e.getContextualScore(),
                    e.getUncertaintyUpper(), e.getEvidenceRedacted(), e.getRawSource()
            );
        }
    }

    public record CreateTrustPolicyRequest(
            @NotBlank String name,
            UUID projectId,
            String description,
            @NotNull SignerType signerType,
            String publicKeyPem,
            String oidcIssuer,
            String subjectPattern,
            List<String> allowedBuilderIds,
            Boolean requireRekor
    ) {}

    public record TrustPolicyDto(
            UUID id,
            UUID projectId,
            String name,
            String description,
            SignerType signerType,
            TrustPolicyStatus status,
            UUID activeVersionId,
            int activeVersionNumber,
            String keyFingerprintSha256,
            String oidcIssuer,
            String subjectPattern,
            boolean requireRekor,
            String immutableChecksum,
            Instant createdAt,
            Instant updatedAt
    ) {}

    public record VerifyArtifactRequest(
            UUID trustPolicyId,
            String predicateType
    ) {}

    public record SignatureVerificationDto(
            UUID id,
            UUID artifactId,
            UUID trustPolicyId,
            SignatureVerificationStatus verificationStatus,
            SignerType signerType,
            String signerIdentity,
            String keyFingerprintSha256,
            boolean rekorVerified,
            String verifierVersion,
            String diagnosticMessage,
            Instant verifiedAt
    ) {
        public static SignatureVerificationDto from(ArtifactSignatureVerificationEntity e) {
            return new SignatureVerificationDto(
                    e.getId(), e.getArtifactId(), e.getTrustPolicyId(),
                    e.getVerificationStatus(), e.getSignerType(), e.getSignerIdentity(),
                    e.getKeyFingerprintSha256(), e.isRekorVerified(),
                    e.getVerifierVersion(), e.getDiagnosticMessage(), e.getVerifiedAt()
            );
        }
    }

    public record ProvenanceVerificationDto(
            UUID id,
            UUID artifactId,
            UUID trustPolicyId,
            ProvenanceVerificationStatus verificationStatus,
            String predicateType,
            String subjectDigest,
            boolean subjectMatchesArtifact,
            String builderId,
            String sourceRepository,
            String sourceCommitSha,
            boolean sourceCommitMatches,
            String sourceStageDecision,
            String verifierVersion,
            String diagnosticMessage,
            Instant verifiedAt
    ) {
        public static ProvenanceVerificationDto from(ArtifactProvenanceVerificationEntity e) {
            return new ProvenanceVerificationDto(
                    e.getId(), e.getArtifactId(), e.getTrustPolicyId(),
                    e.getVerificationStatus(), e.getPredicateType(), e.getSubjectDigest(),
                    e.isSubjectMatchesArtifact(), e.getBuilderId(), e.getSourceRepository(),
                    e.getSourceCommitSha(), e.isSourceCommitMatches(), e.getSourceStageDecision(),
                    e.getVerifierVersion(), e.getDiagnosticMessage(), e.getVerifiedAt()
            );
        }
    }

    public record EvaluateArtifactGateRequest(
            @NotBlank String environment,
            UUID clusterId,
            String namespaceName,
            String workloadJson
    ) {}

    public record ArtifactAuthorizationDto(
            UUID id,
            UUID artifactId,
            UUID policyEvaluationId,
            String manifestDigest,
            String immutableReference,
            UUID clusterId,
            String namespaceName,
            String environment,
            AuthorizationScope authorizationScope,
            GateDecisionType decision,
            boolean eligible,
            DecisionValidityStatus validityStatus,
            String invalidationReason,
            Instant validUntil,
            Instant decidedAt
    ) {
        public static ArtifactAuthorizationDto from(ArtifactDeploymentAuthorizationEntity e) {
            return new ArtifactAuthorizationDto(
                    e.getId(), e.getArtifactId(), e.getPolicyEvaluationId(),
                    e.getManifestDigest(), e.getImmutableReference(),
                    e.getClusterId(), e.getNamespaceName(), e.getEnvironment(),
                    e.getAuthorizationScope(), e.getDecision(), e.isEligible(),
                    e.getValidityStatus(), e.getInvalidationReason(),
                    e.getValidUntil(), e.getDecidedAt()
            );
        }
    }
}

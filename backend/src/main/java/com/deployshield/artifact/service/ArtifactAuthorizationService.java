package com.deployshield.artifact.service;

import com.deployshield.artifact.dto.ArtifactDtos;
import com.deployshield.artifact.model.*;
import com.deployshield.artifact.oci.OciReferenceParser;
import com.deployshield.artifact.repository.*;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.config.ArtifactProperties;
import com.deployshield.config.KubernetesAdmissionProperties;
import com.deployshield.integration.provider.AuthorizationScope;
import com.deployshield.notification.NotificationService;
import com.deployshield.finding.Severity;
import com.deployshield.policy.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Evaluates container artifact deployment eligibility and manages ARTIFACT_DEPLOYMENT authorizations.
 * Strictly separated from Phase 9 SOURCE_STAGE_ONLY continuation decisions.
 */
@Service
public class ArtifactAuthorizationService {

    public record LiveAdmissionCheck(
            boolean allowed,
            UUID authorizationId,
            UUID projectId,
            UUID artifactId,
            String statusLabel,
            List<String> denialReasons
    ) {}

    private record RuleEvalOutcome(
            String ruleCode,
            String outcome,
            String mode,
            String explanation
    ) {}

    private final ContainerArtifactRepository artifactRepository;
    private final ArtifactRegistryRepository registryRepository;
    private final ArtifactScanJobRepository scanJobRepository;
    private final ArtifactSbomRecordRepository sbomRecordRepository;
    private final ArtifactSignatureVerificationRepository signatureRepository;
    private final ArtifactProvenanceVerificationRepository provenanceRepository;
    private final ArtifactRiskAssessmentRepository riskAssessmentRepository;
    private final ArtifactPolicyEvaluationRepository policyEvaluationRepository;
    private final ArtifactDeploymentAuthorizationRepository authorizationRepository;
    private final PolicyRuleLookupService policyRuleLookupService;
    private final TrustPolicyService trustPolicyService;
    private final ArtifactProperties artifactProperties;
    private final KubernetesAdmissionProperties admissionProperties;
    private final NotificationService notificationService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public ArtifactAuthorizationService(
            ContainerArtifactRepository artifactRepository,
            ArtifactRegistryRepository registryRepository,
            ArtifactScanJobRepository scanJobRepository,
            ArtifactSbomRecordRepository sbomRecordRepository,
            ArtifactSignatureVerificationRepository signatureRepository,
            ArtifactProvenanceVerificationRepository provenanceRepository,
            ArtifactRiskAssessmentRepository riskAssessmentRepository,
            ArtifactPolicyEvaluationRepository policyEvaluationRepository,
            ArtifactDeploymentAuthorizationRepository authorizationRepository,
            PolicyRuleLookupService policyRuleLookupService,
            TrustPolicyService trustPolicyService,
            ArtifactProperties artifactProperties,
            KubernetesAdmissionProperties admissionProperties,
            NotificationService notificationService,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.artifactRepository = artifactRepository;
        this.registryRepository = registryRepository;
        this.scanJobRepository = scanJobRepository;
        this.sbomRecordRepository = sbomRecordRepository;
        this.signatureRepository = signatureRepository;
        this.provenanceRepository = provenanceRepository;
        this.riskAssessmentRepository = riskAssessmentRepository;
        this.policyEvaluationRepository = policyEvaluationRepository;
        this.authorizationRepository = authorizationRepository;
        this.policyRuleLookupService = policyRuleLookupService;
        this.trustPolicyService = trustPolicyService;
        this.artifactProperties = artifactProperties;
        this.admissionProperties = admissionProperties;
        this.notificationService = notificationService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public ArtifactDtos.ArtifactAuthorizationDto evaluateArtifactDeploymentGate(
            UUID organizationId,
            UUID artifactId,
            ArtifactDtos.EvaluateArtifactGateRequest request,
            String actorEmail,
            String sourceIp
    ) {
        ContainerArtifactEntity artifact = artifactRepository.findByIdAndOrganizationId(artifactId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Container artifact not found."));

        String env = request.environment() != null ? request.environment().trim().toUpperCase(Locale.ROOT) : "PRODUCTION";
        if (!Set.of("DEVELOPMENT", "TESTING", "STAGING", "PRODUCTION").contains(env)) {
            throw new BadRequestException("INVALID_ENVIRONMENT", "Unsupported environment: " + env);
        }

        ArtifactScanJobEntity latestScan = scanJobRepository
                .findFirstByArtifactIdAndStatusOrderByCompletedAtDesc(artifactId, ArtifactScanStatus.COMPLETED)
                .orElse(null);
        ArtifactSbomRecordEntity latestSbom = sbomRecordRepository
                .findFirstByArtifactIdOrderByGeneratedAtDesc(artifactId)
                .orElse(null);
        ArtifactSignatureVerificationEntity latestSig = signatureRepository
                .findFirstByArtifactIdOrderByVerifiedAtDesc(artifactId)
                .orElse(null);
        ArtifactProvenanceVerificationEntity latestProv = provenanceRepository
                .findFirstByArtifactIdOrderByVerifiedAtDesc(artifactId)
                .orElse(null);
        ArtifactRiskAssessmentEntity latestRisk = riskAssessmentRepository
                .findFirstByArtifactIdOrderByAssessedAtDesc(artifactId)
                .orElse(null);
        ArtifactRegistryEntity registry = artifact.getRegistryId() != null
                ? registryRepository.findByIdAndOrganizationId(artifact.getRegistryId(), organizationId).orElse(null)
                : null;

        List<RuleEvalOutcome> outcomes = new ArrayList<>();
        int blockingViolations = 0;
        int reviewReqCount = 0;
        int advisoryCount = 0;
        int unknownCount = 0;

        // 1. Mandatory immutable digest guardrail
        if (artifact.getDigestVerificationStatus() != DigestVerificationStatus.VERIFIED
                || artifact.getManifestDigest() == null) {
            blockingViolations++;
            outcomes.add(new RuleEvalOutcome("REQUIRE_VERIFIED_IMAGE_DIGEST", "VIOLATED", "ENFORCE",
                    "Artifact does not have a cryptographically verified SHA-256 manifest digest (status="
                            + artifact.getDigestVerificationStatus() + ")."));
        } else {
            outcomes.add(new RuleEvalOutcome("REQUIRE_VERIFIED_IMAGE_DIGEST", "SATISFIED", "ENFORCE",
                    "Verified immutable manifest digest " + artifact.getManifestDigest()));
        }

        // 2. Completed & fresh image scan
        Instant scanCutoff = Instant.now().minus(Duration.ofHours(artifactProperties.scanMaxAgeHours()));
        if (latestScan == null || latestScan.getCompletedAt() == null || latestScan.getCompletedAt().isBefore(scanCutoff)) {
            blockingViolations++;
            outcomes.add(new RuleEvalOutcome("REQUIRE_COMPLETED_IMAGE_SCAN", "VIOLATED", "ENFORCE",
                    latestScan == null ? "No completed isolated Trivy image scan exists."
                            : "Latest completed image scan expired past " + artifactProperties.scanMaxAgeHours() + "h window."));
        } else {
            outcomes.add(new RuleEvalOutcome("REQUIRE_COMPLETED_IMAGE_SCAN", "SATISFIED", "ENFORCE",
                    "Fresh completed image scan from " + latestScan.getCompletedAt()));
            if (latestScan.getSecretCount() > 0) {
                blockingViolations++;
                outcomes.add(new RuleEvalOutcome("BLOCK_CONFIRMED_SECRETS", "VIOLATED", "ENFORCE",
                        "Container image layers contain " + latestScan.getSecretCount() + " exposed secret finding(s)."));
            }
        }

        // 3. Image SBOM requirement
        if (latestSbom == null) {
            reviewReqCount++;
            unknownCount++;
            outcomes.add(new RuleEvalOutcome("REQUIRE_IMAGE_SBOM", "UNKNOWN", "ENFORCE",
                    "Container image CycloneDX SBOM has not been generated yet."));
        } else {
            outcomes.add(new RuleEvalOutcome("REQUIRE_IMAGE_SBOM", "SATISFIED", "ENFORCE",
                    "Image CycloneDX SBOM verified (" + latestSbom.getComponentCount() + " components)."));
        }

        // 4. Approved active registry in Staging/Prod
        boolean prodOrStaging = "PRODUCTION".equals(env) || "STAGING".equals(env);
        if (prodOrStaging && (registry == null || registry.getStatus() != RegistryStatus.ACTIVE)) {
            blockingViolations++;
            outcomes.add(new RuleEvalOutcome("REQUIRE_APPROVED_REGISTRY", "VIOLATED", "ENFORCE",
                    "Target environment " + env + " requires an active registered OCI registry."));
        }

        // 5. Cryptographic Cosign signature check (always enforced in Production or if trust policy exists)
        boolean hasActiveTrustPolicy = trustPolicyService.resolveForArtifact(organizationId, artifact.getProjectId(), null) != null;
        if (("PRODUCTION".equals(env) && admissionProperties.requireVerifiedSignatureInProd()) || hasActiveTrustPolicy) {
            if (latestSig == null || latestSig.getVerificationStatus() != SignatureVerificationStatus.VERIFIED) {
                blockingViolations++;
                outcomes.add(new RuleEvalOutcome("REQUIRE_TRUSTED_SIGNATURE", "VIOLATED", "ENFORCE",
                        latestSig == null ? "Missing Cosign signature verification record."
                                : "Cosign signature verification failed: " + latestSig.getVerificationStatus()
                                + " (" + latestSig.getDiagnosticMessage() + ")."));
            } else {
                outcomes.add(new RuleEvalOutcome("REQUIRE_TRUSTED_SIGNATURE", "SATISFIED", "ENFORCE",
                        "Trusted Cosign signature verified against trust policy."));
            }
        }

        // 6. Signed Provenance / Source-Artifact binding in Production
        if ("PRODUCTION".equals(env) && admissionProperties.requireVerifiedProvenanceInProd()) {
            if (latestProv == null || latestProv.getVerificationStatus() != ProvenanceVerificationStatus.VERIFIED
                    || !latestProv.isSubjectMatchesArtifact()) {
                blockingViolations++;
                outcomes.add(new RuleEvalOutcome("REQUIRE_VERIFIED_PROVENANCE", "VIOLATED", "ENFORCE",
                        latestProv == null ? "Signed SLSA/in-toto provenance attestation is missing."
                                : "Provenance verification failed: " + latestProv.getVerificationStatus()));
            } else if ("BLOCK".equals(latestProv.getSourceStageDecision())
                    || "REVIEW_REQUIRED".equals(latestProv.getSourceStageDecision())) {
                blockingViolations++;
                outcomes.add(new RuleEvalOutcome("REQUIRE_SOURCE_ARTIFACT_BINDING", "VIOLATED", "ENFORCE",
                        "Linked source-stage security gate decision was " + latestProv.getSourceStageDecision() + " (PASS required)."));
            } else {
                outcomes.add(new RuleEvalOutcome("REQUIRE_VERIFIED_PROVENANCE", "SATISFIED", "ENFORCE",
                        "Signed provenance verified and bound to verified manifest digest."));
            }
        }

        // 7. Apply organization/project custom SecurityPolicy artifact rules (`pr-v2.0`)
        List<SecurityPolicyRuleEntity> customRules = policyRuleLookupService.loadActiveRules(organizationId, artifact.getProjectId(), env);
        for (SecurityPolicyRuleEntity rule : customRules) {
            RuleEvalOutcome customOutcome = evaluateCustomArtifactRule(rule, artifact, latestScan, latestSig, latestProv, latestRisk);
            if (customOutcome != null) {
                outcomes.add(customOutcome);
                if ("VIOLATED".equals(customOutcome.outcome())) {
                    if ("ADVISORY".equals(customOutcome.mode())) {
                        advisoryCount++;
                    } else {
                        blockingViolations++;
                    }
                } else if ("UNKNOWN".equals(customOutcome.outcome())) {
                    unknownCount++;
                    reviewReqCount++;
                }
            }
        }

        // Default vulnerability cap if no custom MAX_IMAGE_CRITICAL_VULNERABILITIES configured and env is STAGING/PRODUCTION
        boolean customCritPresent = customRules.stream().anyMatch(r -> "MAX_IMAGE_CRITICAL_VULNERABILITIES".equals(r.getRuleType()));
        if (!customCritPresent && prodOrStaging && latestScan != null && latestScan.getCriticalCount() > 0) {
            blockingViolations++;
            outcomes.add(new RuleEvalOutcome("MAX_IMAGE_CRITICAL_VULNERABILITIES", "VIOLATED", "ENFORCE",
                    "Detected " + latestScan.getCriticalCount() + " critical vulnerabilities in container image for " + env + "."));
        }

        GateDecisionType decision;
        if (blockingViolations > 0) {
            decision = GateDecisionType.BLOCK;
        } else if (reviewReqCount > 0) {
            decision = GateDecisionType.REVIEW_REQUIRED;
        } else {
            decision = GateDecisionType.PASS;
        }
        boolean eligible = decision == GateDecisionType.PASS;
        String trustChecksum = trustPolicyService.computeActiveTrustChecksum(organizationId, artifact.getProjectId());

        ArtifactPolicyEvaluationEntity eval = new ArtifactPolicyEvaluationEntity();
        eval.setOrganizationId(organizationId);
        eval.setProjectId(artifact.getProjectId());
        eval.setArtifactId(artifact.getId());
        eval.setArtifactScanId(latestScan != null ? latestScan.getId() : null);
        eval.setEnvironment(env);
        eval.setClusterId(request.clusterId());
        eval.setNamespaceName(request.namespaceName());
        eval.setEngineVersion("pe-art-v2.0");
        eval.setDecision(decision);
        eval.setEligible(eligible);
        eval.setBlockingViolationCount(blockingViolations);
        eval.setReviewRequirementCount(reviewReqCount);
        eval.setAdvisoryCount(advisoryCount);
        eval.setUnknownEvidenceCount(unknownCount);
        eval.setPolicyVersionsJson(serializeJson(Map.of(
                "registryVersion", "pr-v2.0",
                "trustPolicyChecksum", trustChecksum
        )));
        eval.setRuleResultsJson(serializeJson(outcomes));
        eval.setExplanation(eligible
                ? "Artifact passed all ARTIFACT_DEPLOYMENT security, signature, and provenance controls for " + env + "."
                : "Artifact deployment authorization denied (" + decision + "): "
                        + outcomes.stream().filter(o -> !"SATISFIED".equals(o.outcome()))
                        .map(RuleEvalOutcome::explanation).findFirst().orElse("Policy check failed."));
        eval.setEvaluatedByEmail(actorEmail);
        eval = policyEvaluationRepository.saveAndFlush(eval);

        // Supersede previous VALID authorizations for same digest & target scope
        if (artifact.getManifestDigest() != null) {
            List<ArtifactDeploymentAuthorizationEntity> prevs = authorizationRepository
                    .findAllByOrganizationIdAndManifestDigestAndEnvironmentOrderByDecidedAtDesc(
                            organizationId, artifact.getManifestDigest(), env);
            for (ArtifactDeploymentAuthorizationEntity prev : prevs) {
                if (prev.getValidityStatus() == DecisionValidityStatus.VALID
                        && Objects.equals(prev.getClusterId(), request.clusterId())
                        && Objects.equals(prev.getNamespaceName(), request.namespaceName())) {
                    prev.setValidityStatus(DecisionValidityStatus.STALE);
                    prev.setEligible(false);
                    prev.setInvalidationReason("Superseded by newer ARTIFACT_DEPLOYMENT evaluation.");
                    authorizationRepository.save(prev);
                }
            }
        }

        ArtifactDeploymentAuthorizationEntity auth = new ArtifactDeploymentAuthorizationEntity();
        auth.setOrganizationId(organizationId);
        auth.setProjectId(artifact.getProjectId());
        auth.setArtifactId(artifact.getId());
        auth.setPolicyEvaluationId(eval.getId());
        auth.setArtifactScanId(latestScan != null ? latestScan.getId() : null);
        auth.setSignatureVerificationId(latestSig != null ? latestSig.getId() : null);
        auth.setProvenanceVerificationId(latestProv != null ? latestProv.getId() : null);
        auth.setManifestDigest(artifact.getManifestDigest());
        auth.setImmutableReference(artifact.getImmutableReference());
        auth.setClusterId(request.clusterId());
        auth.setNamespaceName(request.namespaceName());
        auth.setEnvironment(env);
        auth.setAuthorizationScope(AuthorizationScope.ARTIFACT_DEPLOYMENT);
        auth.setDecision(decision);
        auth.setEligible(eligible);
        auth.setValidityStatus(DecisionValidityStatus.VALID);
        auth.setPolicyVersionsJson(eval.getPolicyVersionsJson());
        auth.setTrustPolicyVersionChecksum(trustChecksum);
        auth.setValidUntil(Instant.now().plus(Duration.ofHours(artifactProperties.authorizationMaxAgeHours())));
        auth = authorizationRepository.saveAndFlush(auth);

        auditService.record(organizationId, null, actorEmail, auth.getId(),
                "ARTIFACT_GATE_EVALUATED",
                artifact.getImmutableReference() != null ? artifact.getImmutableReference() : artifact.getRequestedRef(),
                artifact.getRepositoryName(),
                eligible ? AuditResult.SUCCESS : AuditResult.DENIED,
                sourceIp,
                Map.of("environment", env, "decision", decision.name(), "scope", "ARTIFACT_DEPLOYMENT"));

        if (!eligible && "PRODUCTION".equals(env)) {
            notificationService.notifyProjectStakeholders(organizationId, artifact.getProjectId(),
                    "ARTIFACT_GATE_BLOCKED", Severity.HIGH,
                    "Deployment authorization blocked for artifact " + artifact.getRepositoryName()
                            + " in " + env + " (" + decision + ").");
        }
        return ArtifactDtos.ArtifactAuthorizationDto.from(auth);
    }

    /**
     * Bounded real-time live verification check executed by the Kubernetes ValidatingAdmissionWebhook.
     * Enforces strict ARTIFACT_DEPLOYMENT scope, digest match, cluster/namespace/environment binding,
     * and fresh policy/trust state without trusting stale cached booleans.
     */
    @Transactional
    public LiveAdmissionCheck checkLiveDeploymentEligibility(
            UUID organizationId,
            UUID clusterId,
            UUID boundProjectId,
            String namespaceName,
            String environment,
            String imageRef
    ) {
        List<String> reasons = new ArrayList<>();
        OciReferenceParser.ParsedOciRef parsed;
        try {
            parsed = OciReferenceParser.parse(imageRef);
        } catch (BadRequestException ex) {
            return new LiveAdmissionCheck(false, null, boundProjectId, null, "INVALID_IMAGE_REF",
                    List.of("Container image reference is malformed: " + imageRef));
        }

        if (!parsed.digestPinned() || parsed.explicitDigest() == null) {
            return new LiveAdmissionCheck(false, null, boundProjectId, null, "UNPINNED_MUTABLE_TAG",
                    List.of("Mutable image tags are denied (" + imageRef + "); immutable @sha256 digest pin is required."));
        }

        String digest = parsed.explicitDigest();
        List<ArtifactDeploymentAuthorizationEntity> candidates = authorizationRepository
                .findAllByOrganizationIdAndManifestDigestAndEnvironmentOrderByDecidedAtDesc(
                        organizationId, digest, environment);

        ArtifactDeploymentAuthorizationEntity matched = candidates.stream()
                .filter(a -> boundProjectId == null || boundProjectId.equals(a.getProjectId()))
                .filter(a -> a.getClusterId() == null || a.getClusterId().equals(clusterId))
                .filter(a -> a.getNamespaceName() == null || a.getNamespaceName().equalsIgnoreCase(namespaceName))
                .findFirst()
                .orElse(null);

        if (matched == null) {
            return new LiveAdmissionCheck(false, null, boundProjectId, null, "NO_AUTHORIZATION",
                    List.of("No DeployShield ARTIFACT_DEPLOYMENT authorization exists for digest " + digest + " in " + environment + "."));
        }

        if (matched.getAuthorizationScope() != AuthorizationScope.ARTIFACT_DEPLOYMENT) {
            reasons.add("Authorization scope mismatch (" + matched.getAuthorizationScope() + "); SOURCE_STAGE_ONLY cannot deploy.");
        }
        if (matched.getDecision() != GateDecisionType.PASS || !matched.isEligible()) {
            reasons.add("Artifact authorization decision is " + matched.getDecision() + " (PASS required).");
        }
        if (matched.getValidityStatus() != DecisionValidityStatus.VALID) {
            reasons.add("Artifact authorization is no longer valid (" + matched.getValidityStatus()
                    + (matched.getInvalidationReason() != null ? ": " + matched.getInvalidationReason() : "") + ").");
        }
        if (matched.getValidUntil().isBefore(Instant.now())) {
            matched.setValidityStatus(DecisionValidityStatus.EXPIRED);
            matched.setEligible(false);
            matched.setInvalidationReason("Authorization TTL expired before Kubernetes admission.");
            authorizationRepository.save(matched);
            reasons.add("Artifact deployment authorization expired at " + matched.getValidUntil());
        }

        String currentTrustChecksum = trustPolicyService.computeActiveTrustChecksum(organizationId, matched.getProjectId());
        if (matched.getTrustPolicyVersionChecksum() != null
                && !matched.getTrustPolicyVersionChecksum().equals(currentTrustChecksum)) {
            matched.setValidityStatus(DecisionValidityStatus.INVALIDATED);
            matched.setEligible(false);
            matched.setInvalidationReason("Active trust policy changed since authorization was issued.");
            authorizationRepository.save(matched);
            reasons.add("Trust policy drifted since authorization was issued; re-evaluation required.");
        }

        if (matched.getArtifactScanId() != null) {
            ArtifactScanJobEntity scan = scanJobRepository.findById(matched.getArtifactScanId()).orElse(null);
            Instant cutoff = Instant.now().minus(Duration.ofHours(artifactProperties.scanMaxAgeHours()));
            if (scan == null || scan.getStatus() != ArtifactScanStatus.COMPLETED
                    || scan.getCompletedAt() == null || scan.getCompletedAt().isBefore(cutoff)) {
                reasons.add("Underlying container scan evidence is missing or stale.");
            }
        } else {
            reasons.add("Authorization lacks linked completed container scan.");
        }

        if (!reasons.isEmpty()) {
            return new LiveAdmissionCheck(false, matched.getId(), matched.getProjectId(), matched.getArtifactId(),
                    "AUTHORIZATION_DENIED", reasons);
        }

        return new LiveAdmissionCheck(true, matched.getId(), matched.getProjectId(), matched.getArtifactId(),
                "AUTHORIZED_ARTIFACT_DEPLOYMENT", List.of());
    }

    @Transactional(readOnly = true)
    public List<ArtifactDtos.ArtifactAuthorizationDto> listAuthorizations(UUID organizationId, UUID artifactId) {
        artifactRepository.findByIdAndOrganizationId(artifactId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Container artifact not found."));
        return authorizationRepository.findAllByArtifactIdOrderByDecidedAtDesc(artifactId)
                .stream().map(ArtifactDtos.ArtifactAuthorizationDto::from).toList();
    }

    private RuleEvalOutcome evaluateCustomArtifactRule(
            SecurityPolicyRuleEntity rule,
            ContainerArtifactEntity artifact,
            ArtifactScanJobEntity scan,
            ArtifactSignatureVerificationEntity sig,
            ArtifactProvenanceVerificationEntity prov,
            ArtifactRiskAssessmentEntity risk
    ) {
        String rt = rule.getRuleType();
        String mode = rule.getEnforcementMode().name();
        try {
            return switch (rt) {
                case "MAX_IMAGE_CRITICAL_VULNERABILITIES" -> {
                    if (scan == null) yield new RuleEvalOutcome(rule.getRuleCode(), "UNKNOWN", mode, "No completed image scan.");
                    int max = Integer.parseInt(rule.getThresholdJson().replaceAll("[^0-9]", "").isEmpty() ? "0" : rule.getThresholdJson().replaceAll("[^0-9]", ""));
                    yield scan.getCriticalCount() <= max
                            ? new RuleEvalOutcome(rule.getRuleCode(), "SATISFIED", mode, "Critical vulns " + scan.getCriticalCount() + " <= " + max)
                            : new RuleEvalOutcome(rule.getRuleCode(), "VIOLATED", mode, "Critical vulns " + scan.getCriticalCount() + " exceeded limit " + max);
                }
                case "MAX_IMAGE_HIGH_VULNERABILITIES" -> {
                    if (scan == null) yield new RuleEvalOutcome(rule.getRuleCode(), "UNKNOWN", mode, "No completed image scan.");
                    int max = Integer.parseInt(rule.getThresholdJson().replaceAll("[^0-9]", "").isEmpty() ? "0" : rule.getThresholdJson().replaceAll("[^0-9]", ""));
                    yield scan.getHighCount() <= max
                            ? new RuleEvalOutcome(rule.getRuleCode(), "SATISFIED", mode, "High vulns " + scan.getHighCount() + " <= " + max)
                            : new RuleEvalOutcome(rule.getRuleCode(), "VIOLATED", mode, "High vulns " + scan.getHighCount() + " exceeded limit " + max);
                }
                case "MAX_ARTIFACT_CONTEXTUAL_RISK" -> {
                    if (risk == null) yield new RuleEvalOutcome(rule.getRuleCode(), "UNKNOWN", mode, "Missing artifact DCRS score.");
                    double max = Double.parseDouble(rule.getThresholdJson().replaceAll("[^0-9.]", ""));
                    yield risk.getRiskIndex() <= max
                            ? new RuleEvalOutcome(rule.getRuleCode(), "SATISFIED", mode, "Artifact risk index " + risk.getRiskIndex() + " <= " + max)
                            : new RuleEvalOutcome(rule.getRuleCode(), "VIOLATED", mode, "Artifact risk index " + risk.getRiskIndex() + " exceeded " + max);
                }
                case "REQUIRE_TRUSTED_SIGNATURE" -> {
                    boolean ok = sig != null && sig.getVerificationStatus() == SignatureVerificationStatus.VERIFIED;
                    yield new RuleEvalOutcome(rule.getRuleCode(), ok ? "SATISFIED" : "VIOLATED", mode,
                            ok ? "Trusted Cosign signature verified." : "Trusted Cosign signature required by policy.");
                }
                case "REQUIRE_VERIFIED_PROVENANCE" -> {
                    boolean ok = prov != null && prov.getVerificationStatus() == ProvenanceVerificationStatus.VERIFIED && prov.isSubjectMatchesArtifact();
                    yield new RuleEvalOutcome(rule.getRuleCode(), ok ? "SATISFIED" : "VIOLATED", mode,
                            ok ? "Verified provenance attestation bound to digest." : "Verified SLSA/in-toto provenance required by policy.");
                }
                default -> null;
            };
        } catch (Exception ex) {
            return new RuleEvalOutcome(rule.getRuleCode(), "UNKNOWN", mode, "Unable to parse threshold for " + rt);
        }
    }

    private String serializeJson(Object obj) {
        try {
            return objectMapper.writeValueAsString(obj);
        } catch (Exception ex) {
            return "{}";
        }
    }
}

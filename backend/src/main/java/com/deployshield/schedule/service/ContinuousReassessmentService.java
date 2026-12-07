package com.deployshield.schedule.service;

import com.deployshield.artifact.model.*;
import com.deployshield.artifact.repository.*;
import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.config.ArtifactProperties;
import com.deployshield.finding.Severity;
import com.deployshield.notification.NotificationService;
import com.deployshield.policy.DecisionValidityStatus;
import com.deployshield.schedule.model.ReassessmentJobEntity;
import com.deployshield.schedule.repository.ReassessmentJobRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Evaluates validity drift across artifact deployment authorizations after intel updates,
 * policy/trust mutations, or schedule executions without overwriting historical scans/decisions.
 */
@Service
public class ContinuousReassessmentService {

    private final ArtifactDeploymentAuthorizationRepository authorizationRepository;
    private final ArtifactScanJobRepository scanJobRepository;
    private final ArtifactSignatureVerificationRepository signatureRepository;
    private final ReassessmentJobRepository reassessmentJobRepository;
    private final ArtifactProperties artifactProperties;
    private final NotificationService notificationService;
    private final AuditService auditService;

    public ContinuousReassessmentService(
            ArtifactDeploymentAuthorizationRepository authorizationRepository,
            ArtifactScanJobRepository scanJobRepository,
            ArtifactSignatureVerificationRepository signatureRepository,
            ReassessmentJobRepository reassessmentJobRepository,
            ArtifactProperties artifactProperties,
            NotificationService notificationService,
            AuditService auditService
    ) {
        this.authorizationRepository = authorizationRepository;
        this.scanJobRepository = scanJobRepository;
        this.signatureRepository = signatureRepository;
        this.reassessmentJobRepository = reassessmentJobRepository;
        this.artifactProperties = artifactProperties;
        this.notificationService = notificationService;
        this.auditService = auditService;
    }

    @Transactional
    public ReassessmentJobEntity reassessOrganization(
            UUID organizationId,
            UUID projectIdFilter,
            String triggerReason,
            String triggerRef,
            String actorEmail
    ) {
        List<ArtifactDeploymentAuthorizationEntity> activeAuths = authorizationRepository
                .findAllByOrganizationIdAndValidityStatus(organizationId, DecisionValidityStatus.VALID);

        int evaluated = 0;
        int invalidated = 0;
        int notifications = 0;
        Instant scanCutoff = Instant.now().minus(Duration.ofHours(artifactProperties.scanMaxAgeHours()));

        for (ArtifactDeploymentAuthorizationEntity auth : activeAuths) {
            if (projectIdFilter != null && !projectIdFilter.equals(auth.getProjectId())) {
                continue;
            }
            evaluated++;
            String reason = null;
            if (auth.getValidUntil().isBefore(Instant.now())) {
                reason = "Authorization TTL expired (" + triggerReason + ").";
            } else if (auth.getArtifactScanId() != null) {
                ArtifactScanJobEntity scan = scanJobRepository.findById(auth.getArtifactScanId()).orElse(null);
                if (scan == null || scan.getStatus() != ArtifactScanStatus.COMPLETED
                        || scan.getCompletedAt() == null || scan.getCompletedAt().isBefore(scanCutoff)) {
                    reason = "Underlying container image scan exceeded freshness window (" + triggerReason + ").";
                }
            }
            if (reason == null && auth.getSignatureVerificationId() != null) {
                ArtifactSignatureVerificationEntity sig = signatureRepository.findById(auth.getSignatureVerificationId()).orElse(null);
                if (sig != null && sig.getVerificationStatus() != SignatureVerificationStatus.VERIFIED) {
                    reason = "Signature verification status is no longer VERIFIED.";
                }
            }
            if (reason != null) {
                auth.setValidityStatus(DecisionValidityStatus.STALE);
                auth.setEligible(false);
                auth.setInvalidationReason(reason);
                authorizationRepository.save(auth);
                invalidated++;
                notificationService.notifyProjectStakeholders(organizationId, auth.getProjectId(),
                        "AUTHORIZATION_INVALIDATED", Severity.HIGH,
                        "Reassessment marked ARTIFACT_DEPLOYMENT authorization " + auth.getId() + " STALE: " + reason);
                notifications++;
            }
        }

        ReassessmentJobEntity job = new ReassessmentJobEntity();
        job.setOrganizationId(organizationId);
        job.setProjectId(projectIdFilter);
        job.setTriggerReason(triggerReason);
        job.setTriggerRef(triggerRef);
        job.setArtifactsEvaluated(evaluated);
        job.setAuthorizationsInvalidated(invalidated);
        job.setNotificationsEmitted(notifications);
        job.setStatus("COMPLETED");
        job.setSummary("Evaluated " + evaluated + " active artifact authorizations; marked "
                + invalidated + " stale/expired (" + triggerReason + ").");
        job = reassessmentJobRepository.saveAndFlush(job);

        auditService.record(organizationId, null, actorEmail != null ? actorEmail : "system-scheduler",
                job.getId(), "CONTINUOUS_REASSESSMENT_EXECUTED", triggerReason, "-",
                AuditResult.SUCCESS, null, Map.of("evaluated", evaluated, "invalidated", invalidated));
        return job;
    }

    @Transactional(readOnly = true)
    public List<ReassessmentJobEntity> listRecent(UUID organizationId) {
        return reassessmentJobRepository.findTop50ByOrganizationIdOrderByExecutedAtDesc(organizationId);
    }
}

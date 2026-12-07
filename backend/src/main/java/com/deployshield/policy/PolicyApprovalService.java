package com.deployshield.policy;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages candidate-bound authorized manual review requests & approvals.
 * Approval resolves REVIEW_REQUIRED conditions ONLY when permitted; never bypasses mandatory BLOCK violations.
 */
@Service
public class PolicyApprovalService {

    public static final int DEFAULT_DURATION_HOURS = 48;
    public static final int MAX_DURATION_HOURS = 168;

    private final PolicyApprovalRequestRepository requestRepository;
    private final PolicyApprovalDecisionRepository decisionRepository;
    private final DeploymentCandidateRepository candidateRepository;
    private final DeploymentGateDecisionRepository gateDecisionRepository;
    private final DeploymentDecisionHistoryRepository gateHistoryRepository;
    private final AuditService auditService;
    private final Clock clock;

    public PolicyApprovalService(
            PolicyApprovalRequestRepository requestRepository,
            PolicyApprovalDecisionRepository decisionRepository,
            DeploymentCandidateRepository candidateRepository,
            DeploymentGateDecisionRepository gateDecisionRepository,
            DeploymentDecisionHistoryRepository gateHistoryRepository,
            AuditService auditService,
            Clock clock
    ) {
        this.requestRepository = requestRepository;
        this.decisionRepository = decisionRepository;
        this.candidateRepository = candidateRepository;
        this.gateDecisionRepository = gateDecisionRepository;
        this.gateHistoryRepository = gateHistoryRepository;
        this.auditService = auditService;
        this.clock = clock;
    }

    @Transactional
    public PolicyDtos.PolicyApprovalDto createApprovalRequest(
            DeployShieldPrincipal principal,
            PolicyDtos.CreateApprovalRequest req,
            String policyVersionsSnapshot,
            String clientIp
    ) {
        if (req == null || req.candidateId() == null || req.reason() == null || req.reason().trim().length() < 5) {
            throw new BadRequestException("INVALID_REVIEW_REQUEST", "candidateId and reason (>= 5 chars) are required.");
        }
        DeploymentCandidateEntity cand = candidateRepository.findByIdAndOrganizationId(req.candidateId(), principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Deployment candidate not found."));

        int hours = req.durationHours() != null ? req.durationHours() : DEFAULT_DURATION_HOURS;
        if (hours < 1 || hours > MAX_DURATION_HOURS) {
            throw new BadRequestException("INVALID_REVIEW_WINDOW", "Approval window must be 1.." + MAX_DURATION_HOURS + " hours.");
        }

        Instant now = clock.instant();
        Instant expiresAt = now.plus(hours, ChronoUnit.HOURS);

        PolicyApprovalRequestEntity entity = requestRepository.save(new PolicyApprovalRequestEntity(
                principal.getOrganizationId(), cand.getProjectId(), cand.getId(), req.evaluationRunId(),
                policyVersionsSnapshot != null ? policyVersionsSnapshot : "[]",
                req.reason().trim(), principal.getUserId(), principal.getEmail(), expiresAt, now
        ));

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), entity.getId(),
                "REVIEW_REQUESTED", "/api/v1/policy-reviews", cand.getSourceLabel(),
                AuditResult.SUCCESS, clientIp, Map.of("candidateId", cand.getId().toString())
        );

        return toDto(entity, null);
    }

    @Transactional
    public PolicyDtos.PolicyApprovalDto decideReview(
            DeployShieldPrincipal principal,
            UUID reviewId,
            boolean approve,
            PolicyDtos.ApprovalDecisionRequest req,
            String clientIp
    ) {
        PolicyApprovalRequestEntity ar = requestRepository.findByIdAndOrganizationId(reviewId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Policy review request not found."));

        if (ar.getRequestedByUserId().equals(principal.getUserId()) && approve) {
            throw new BadRequestException("SELF_APPROVAL_FORBIDDEN", "Requester cannot approve their own manual review request.");
        }
        if (ar.getStatus() != ApprovalRequestStatus.PENDING) {
            throw new ConflictException("INVALID_REVIEW_STATE", "Only PENDING reviews can be decided.");
        }
        Instant now = clock.instant();
        if (approve && !ar.getExpiresAt().isAfter(now)) {
            ar.setStatus(ApprovalRequestStatus.EXPIRED);
            ar.setUpdatedAt(now);
            requestRepository.save(ar);
            throw new BadRequestException("REVIEW_EXPIRED", "Review request has already expired.");
        }

        ApprovalRequestStatus next = approve ? ApprovalRequestStatus.APPROVED : ApprovalRequestStatus.REJECTED;
        ar.setStatus(next);
        ar.setUpdatedAt(now);
        requestRepository.save(ar);

        PolicyApprovalDecisionEntity dec = decisionRepository.save(new PolicyApprovalDecisionEntity(
                ar.getId(), principal.getOrganizationId(), next.name(),
                principal.getUserId(), principal.getEmail(), req != null ? req.comment() : null, now
        ));

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), ar.getId(),
                approve ? "REVIEW_APPROVED" : "REVIEW_REJECTED",
                "/api/v1/policy-reviews/" + reviewId + (approve ? "/approve" : "/reject"),
                ar.getCandidateId().toString(), AuditResult.SUCCESS, clientIp,
                Map.of("candidateId", ar.getCandidateId().toString())
        );

        return toDto(ar, dec);
    }

    @Transactional
    public PolicyDtos.PolicyApprovalDto revokeApproval(DeployShieldPrincipal principal, UUID reviewId, String clientIp) {
        PolicyApprovalRequestEntity ar = requestRepository.findByIdAndOrganizationId(reviewId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Policy review request not found."));
        Instant now = clock.instant();
        ar.setStatus(ApprovalRequestStatus.REVOKED);
        ar.setUpdatedAt(now);
        requestRepository.save(ar);

        for (var d : gateDecisionRepository.findAllByCandidateIdAndOrganizationIdOrderByDecidedAtDesc(
                ar.getCandidateId(), principal.getOrganizationId())) {
            if (d.getValidityStatus() == DecisionValidityStatus.VALID && d.isEligible()) {
                d.setValidityStatus(DecisionValidityStatus.INVALIDATED);
                d.setEligible(false);
                d.setInvalidationReason("Bound manual review approval " + reviewId + " was revoked.");
                d.setUpdatedAt(now);
                gateDecisionRepository.save(d);
                gateHistoryRepository.save(new DeploymentDecisionHistoryEntity(
                        d.getId(), principal.getOrganizationId(), DecisionValidityStatus.VALID.name(),
                        DecisionValidityStatus.INVALIDATED.name(), principal.getEmail(), "Approval revoked", now
                ));
            }
        }
        return toDto(ar, decisionRepository.findAllByApprovalRequestIdOrderByDecidedAtDesc(ar.getId()).stream().findFirst().orElse(null));
    }

    public boolean hasValidApproval(UUID organizationId, UUID candidateId, String activeVersionIdsJson, Instant now) {
        for (PolicyApprovalRequestEntity ar : requestRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId)) {
            if (!ar.getCandidateId().equals(candidateId)) continue;
            if (ar.getStatus() != ApprovalRequestStatus.APPROVED) continue;
            if (!ar.getExpiresAt().isAfter(now)) continue;
            if (activeVersionIdsJson != null && !activeVersionIdsJson.equals(ar.getPolicyVersionsSnapshot())) continue;
            return true;
        }
        return false;
    }

    @Transactional(readOnly = true)
    public List<PolicyDtos.PolicyApprovalDto> listReviews(UUID organizationId, UUID projectId) {
        List<PolicyApprovalRequestEntity> raw = projectId != null
                ? requestRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId)
                : requestRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId);
        return raw.stream().map(ar -> toDto(
                ar,
                decisionRepository.findAllByApprovalRequestIdOrderByDecidedAtDesc(ar.getId()).stream().findFirst().orElse(null)
        )).toList();
    }

    private PolicyDtos.PolicyApprovalDto toDto(PolicyApprovalRequestEntity ar, PolicyApprovalDecisionEntity dec) {
        return new PolicyDtos.PolicyApprovalDto(
                ar.getId().toString(), ar.getProjectId().toString(), ar.getCandidateId().toString(),
                ar.getEvaluationRunId() != null ? ar.getEvaluationRunId().toString() : null,
                ar.getReason(), ar.getStatus().name(), ar.getRequestedByEmail(),
                dec != null ? dec.getReviewerEmail() : null,
                dec != null ? dec.getComment() : null,
                dec != null ? dec.getDecidedAt().toString() : null,
                ar.getExpiresAt().toString(), ar.getCreatedAt().toString()
        );
    }
}

package com.deployshield.policy;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.project.ProjectRepository;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages temporary, bounded, non-self-approvable policy exceptions with audit history.
 * Exceptions cannot override non-exceptionable mandatory controls or alter underlying findings.
 */
@Service
public class PolicyExceptionService {

    public static final int DEFAULT_DURATION_DAYS = 14;
    public static final int MAX_DURATION_DAYS = 90;

    private final PolicyExceptionRepository exceptionRepository;
    private final PolicyExceptionHistoryRepository historyRepository;
    private final ProjectRepository projectRepository;
    private final SecurityPolicyRepository policyRepository;
    private final PolicyRuleRegistry ruleRegistry;
    private final DeploymentGateDecisionRepository decisionRepository;
    private final DeploymentDecisionHistoryRepository decisionHistoryRepository;
    private final AuditService auditService;
    private final Clock clock;

    public PolicyExceptionService(
            PolicyExceptionRepository exceptionRepository,
            PolicyExceptionHistoryRepository historyRepository,
            ProjectRepository projectRepository,
            SecurityPolicyRepository policyRepository,
            PolicyRuleRegistry ruleRegistry,
            DeploymentGateDecisionRepository decisionRepository,
            DeploymentDecisionHistoryRepository decisionHistoryRepository,
            AuditService auditService,
            Clock clock
    ) {
        this.exceptionRepository = exceptionRepository;
        this.historyRepository = historyRepository;
        this.projectRepository = projectRepository;
        this.policyRepository = policyRepository;
        this.ruleRegistry = ruleRegistry;
        this.decisionRepository = decisionRepository;
        this.decisionHistoryRepository = decisionHistoryRepository;
        this.auditService = auditService;
        this.clock = clock;
    }

    @Transactional
    public PolicyDtos.PolicyExceptionDto requestException(
            DeployShieldPrincipal principal,
            PolicyDtos.CreateExceptionRequest req,
            String clientIp
    ) {
        if (req == null || req.projectId() == null || req.ruleCode() == null || req.ruleCode().isBlank()) {
            throw new BadRequestException("INVALID_EXCEPTION_REQUEST", "projectId and ruleCode are required.");
        }
        if (req.justification() == null || req.justification().trim().length() < 8) {
            throw new BadRequestException("JUSTIFICATION_REQUIRED", "Justification (>= 8 chars) is required.");
        }

        projectRepository.findByIdAndOrganizationId(req.projectId(), principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));

        if (req.policyId() != null) {
            policyRepository.findByIdAndOrganizationId(req.policyId(), principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Referenced policy not found."));
        }

        // Prevent exceptions on explicitly non-exceptionable rules in the registry
        for (var def : ruleRegistry.allDefinitions()) {
            if (!def.defaultExceptionEligible()
                    && (def.defaultRuleCode().equalsIgnoreCase(req.ruleCode()) || def.ruleType().equalsIgnoreCase(req.ruleCode()))) {
                throw new BadRequestException("NON_EXCEPTIONABLE_RULE",
                        "Rule '" + req.ruleCode() + "' (" + def.title() + ") is mandatory and cannot receive an exception.");
            }
        }

        int days = req.durationDays() != null ? req.durationDays() : DEFAULT_DURATION_DAYS;
        if (days < 1 || days > MAX_DURATION_DAYS) {
            throw new BadRequestException("INVALID_EXCEPTION_DURATION",
                    "Temporary exceptions must expire between 1 and " + MAX_DURATION_DAYS + " days.");
        }

        Instant now = clock.instant();
        Instant expiresAt = now.plus(days, ChronoUnit.DAYS);
        String scopeLabel = (req.scopeLabel() != null && !req.scopeLabel().isBlank()) ? req.scopeLabel().trim() : req.ruleCode().trim();

        PolicyExceptionEntity entity = exceptionRepository.save(new PolicyExceptionEntity(
                principal.getOrganizationId(), req.projectId(), req.policyId(), req.ruleCode().trim(),
                req.candidateId(), req.findingId(), scopeLabel, req.justification().trim(),
                req.compensatingControls(), req.supportingEvidence(),
                principal.getUserId(), principal.getEmail(), expiresAt, now
        ));

        historyRepository.save(new PolicyExceptionHistoryEntity(
                entity.getId(), principal.getOrganizationId(), null, PolicyExceptionStatus.REQUESTED.name(),
                principal.getEmail(), "Exception requested (expires " + expiresAt + ")", now
        ));

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), entity.getId(),
                "EXCEPTION_REQUESTED", "/api/v1/policy-exceptions", scopeLabel,
                AuditResult.SUCCESS, clientIp, Map.of("ruleCode", entity.getRuleCode(), "expiresAt", expiresAt.toString())
        );

        return toDto(entity, now);
    }

    @Transactional
    public PolicyDtos.PolicyExceptionDto approveException(
            DeployShieldPrincipal principal,
            UUID exceptionId,
            PolicyDtos.ExceptionDecisionRequest req,
            String clientIp
    ) {
        PolicyExceptionEntity exc = exceptionRepository.findByIdAndOrganizationId(exceptionId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Policy exception not found."));

        // Separation of duties: prevent self-approval
        if (exc.getRequestedByUserId().equals(principal.getUserId())) {
            throw new BadRequestException("SELF_APPROVAL_FORBIDDEN",
                    "Separation of duties: requester cannot approve their own policy exception.");
        }
        if (exc.getStatus() != PolicyExceptionStatus.REQUESTED) {
            throw new ConflictException("INVALID_EXCEPTION_STATE",
                    "Only REQUESTED exceptions can be approved (current: " + exc.getStatus() + ").");
        }
        Instant now = clock.instant();
        if (!exc.getExpiresAt().isAfter(now)) {
            exc.setStatus(PolicyExceptionStatus.EXPIRED);
            exc.setUpdatedAt(now);
            exceptionRepository.save(exc);
            throw new BadRequestException("EXCEPTION_ALREADY_EXPIRED", "Exception expiration window has already elapsed.");
        }

        exc.setStatus(PolicyExceptionStatus.APPROVED);
        exc.setApprovedByUserId(principal.getUserId());
        exc.setApprovedByEmail(principal.getEmail());
        exc.setDecisionComment(req != null ? req.comment() : null);
        exc.setUpdatedAt(now);
        exceptionRepository.save(exc);

        historyRepository.save(new PolicyExceptionHistoryEntity(
                exc.getId(), principal.getOrganizationId(), PolicyExceptionStatus.REQUESTED.name(),
                PolicyExceptionStatus.APPROVED.name(), principal.getEmail(),
                req != null && req.comment() != null ? req.comment() : "Approved", now
        ));

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), exc.getId(),
                "EXCEPTION_APPROVED", "/api/v1/policy-exceptions/" + exceptionId + "/approve", exc.getRuleCode(),
                AuditResult.SUCCESS, clientIp, Map.of("ruleCode", exc.getRuleCode())
        );
        return toDto(exc, now);
    }

    @Transactional
    public PolicyDtos.PolicyExceptionDto revokeOrRejectException(
            DeployShieldPrincipal principal,
            UUID exceptionId,
            boolean reject,
            PolicyDtos.ExceptionDecisionRequest req,
            String clientIp
    ) {
        PolicyExceptionEntity exc = exceptionRepository.findByIdAndOrganizationId(exceptionId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Policy exception not found."));
        String prev = exc.getStatus().name();
        Instant now = clock.instant();

        PolicyExceptionStatus next = reject ? PolicyExceptionStatus.REJECTED : PolicyExceptionStatus.REVOKED;
        exc.setStatus(next);
        exc.setDecisionComment(req != null ? req.comment() : exc.getDecisionComment());
        exc.setUpdatedAt(now);
        exceptionRepository.save(exc);

        historyRepository.save(new PolicyExceptionHistoryEntity(
                exc.getId(), principal.getOrganizationId(), prev, next.name(),
                principal.getEmail(), req != null ? req.comment() : next.name(), now
        ));

        // Invalidate existing VALID decisions in project that might depend on revoked exceptions
        if (next == PolicyExceptionStatus.REVOKED) {
            List<DeploymentGateDecisionEntity> decisions = decisionRepository
                    .findAllByProjectIdAndOrganizationIdOrderByDecidedAtDesc(exc.getProjectId(), exc.getOrganizationId());
            for (DeploymentGateDecisionEntity d : decisions) {
                if (d.getValidityStatus() == DecisionValidityStatus.VALID && d.isEligible()) {
                    d.setValidityStatus(DecisionValidityStatus.INVALIDATED);
                    d.setEligible(false);
                    d.setInvalidationReason("Applied or project policy exception " + exc.getRuleCode() + " was revoked.");
                    d.setUpdatedAt(now);
                    decisionRepository.save(d);
                    decisionHistoryRepository.save(new DeploymentDecisionHistoryEntity(
                            d.getId(), exc.getOrganizationId(), DecisionValidityStatus.VALID.name(),
                            DecisionValidityStatus.INVALIDATED.name(), principal.getEmail(),
                            "Exception revoked: " + exc.getId(), now
                    ));
                }
            }
        }

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), exc.getId(),
                reject ? "EXCEPTION_REJECTED" : "EXCEPTION_REVOKED",
                "/api/v1/policy-exceptions/" + exceptionId, exc.getRuleCode(),
                AuditResult.SUCCESS, clientIp, Map.of("newStatus", next.name())
        );
        return toDto(exc, now);
    }

    @Transactional(readOnly = true)
    public List<PolicyDtos.PolicyExceptionDto> listExceptions(UUID organizationId, UUID projectId) {
        Instant now = clock.instant();
        List<PolicyExceptionEntity> list = projectId != null
                ? exceptionRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId)
                : exceptionRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId);
        return list.stream().map(e -> toDto(e, now)).toList();
    }

    public PolicyExceptionEntity findValidActiveException(
            UUID organizationId,
            UUID projectId,
            String ruleCode,
            String ruleType,
            UUID candidateId,
            Instant referenceTime
    ) {
        List<PolicyExceptionEntity> all = exceptionRepository
                .findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId);
        for (PolicyExceptionEntity e : all) {
            if (e.getStatus() != PolicyExceptionStatus.APPROVED) continue;
            if (!e.getExpiresAt().isAfter(referenceTime)) continue;
            boolean ruleMatch = e.getRuleCode().equalsIgnoreCase(ruleCode) || e.getRuleCode().equalsIgnoreCase(ruleType);
            if (!ruleMatch) continue;
            if (e.getCandidateId() != null && candidateId != null && !e.getCandidateId().equals(candidateId)) continue;
            return e;
        }
        return null;
    }

    public PolicyDtos.PolicyExceptionDto toDto(PolicyExceptionEntity e, Instant now) {
        boolean expired = !e.getExpiresAt().isAfter(now);
        String effStatus = (e.getStatus() == PolicyExceptionStatus.APPROVED && expired)
                ? PolicyExceptionStatus.EXPIRED.name()
                : e.getStatus().name();
        return new PolicyDtos.PolicyExceptionDto(
                e.getId().toString(), e.getProjectId().toString(),
                e.getPolicyId() != null ? e.getPolicyId().toString() : null,
                e.getRuleCode(),
                e.getCandidateId() != null ? e.getCandidateId().toString() : null,
                e.getFindingId() != null ? e.getFindingId().toString() : null,
                e.getScopeLabel(), e.getJustification(), e.getCompensatingControls(), e.getSupportingEvidence(),
                effStatus, e.getRequestedByEmail(), e.getApprovedByEmail(), e.getDecisionComment(),
                e.getExpiresAt().toString(), e.getCreatedAt().toString(), e.getUpdatedAt().toString(), expired
        );
    }
}

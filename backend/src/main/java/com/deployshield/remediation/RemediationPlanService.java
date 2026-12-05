package com.deployshield.remediation;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages persistent remediation plans, item ordering, organization-scoped assignments,
 * status transitions, and immutable status history records.
 */
@Service
public class RemediationPlanService {

    private final ProjectRepository projectRepository;
    private final ScanRepository scanRepository;
    private final UserRepository userRepository;
    private final RemediationRecommendationRepository recommendationRepository;
    private final RemediationSimulationRepository simulationRepository;
    private final RemediationPlanRepository planRepository;
    private final RemediationPlanItemRepository planItemRepository;
    private final RemediationVerificationRunRepository verificationRepository;
    private final RemediationStatusHistoryRepository historyRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public RemediationPlanService(
            ProjectRepository projectRepository,
            ScanRepository scanRepository,
            UserRepository userRepository,
            RemediationRecommendationRepository recommendationRepository,
            RemediationSimulationRepository simulationRepository,
            RemediationPlanRepository planRepository,
            RemediationPlanItemRepository planItemRepository,
            RemediationVerificationRunRepository verificationRepository,
            RemediationStatusHistoryRepository historyRepository,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.projectRepository = projectRepository;
        this.scanRepository = scanRepository;
        this.userRepository = userRepository;
        this.recommendationRepository = recommendationRepository;
        this.simulationRepository = simulationRepository;
        this.planRepository = planRepository;
        this.planItemRepository = planItemRepository;
        this.verificationRepository = verificationRepository;
        this.historyRepository = historyRepository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public RemediationDtos.RemediationPlanDto createPlan(
            DeployShieldPrincipal principal,
            UUID projectId,
            RemediationDtos.CreatePlanRequest req,
            String clientIp
    ) {
        Project project = requireProject(projectId, principal.getOrganizationId());
        if (req == null || req.title() == null || req.title().isBlank()) {
            throw new BadRequestException("INVALID_PLAN_TITLE", "Remediation plan title is required.");
        }

        UUID baselineScanId = null;
        if (req.sourceSimulationId() != null) {
            var sim = simulationRepository.findByIdAndOrganizationId(req.sourceSimulationId(), principal.getOrganizationId())
                    .filter(s -> s.getProjectId().equals(projectId))
                    .orElseThrow(() -> new ResourceNotFoundException("Source simulation not found in project."));
            baselineScanId = sim.getBaselineScanId();
        } else {
            Scan latest = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(projectId, principal.getOrganizationId())
                    .stream().filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED).findFirst().orElse(null);
            if (latest != null) baselineScanId = latest.getId();
        }

        Instant now = Instant.now();
        RemediationPlanEntity plan = new RemediationPlanEntity(
                principal.getOrganizationId(), projectId, baselineScanId, req.sourceSimulationId(),
                req.title().trim(), req.notes(), RemediationPlanStatus.PLANNED, req.targetDate(),
                principal.getUserId(), principal.getEmail(), now
        );
        plan = planRepository.save(plan);

        List<RemediationPlanItemEntity> items = new ArrayList<>();
        if (req.recommendationIds() != null) {
            int order = 1;
            for (UUID recId : req.recommendationIds()) {
                RemediationRecommendationEntity rec = recommendationRepository.findByIdAndOrganizationId(recId, principal.getOrganizationId())
                        .filter(r -> r.getProjectId().equals(projectId))
                        .orElseThrow(() -> new ResourceNotFoundException("Recommendation not found in project: " + recId));
                if (items.stream().anyMatch(x -> x.getRecommendationId().equals(recId))) continue;
                rec.setStatus(RemediationPlanStatus.PLANNED);
                recommendationRepository.save(rec);

                items.add(planItemRepository.save(new RemediationPlanItemEntity(
                        plan.getId(), principal.getOrganizationId(), rec.getId(), order++,
                        RemediationPlanStatus.PLANNED, null, null, null, req.targetDate(), now
                )));
            }
        }

        historyRepository.save(new RemediationStatusHistoryEntity(
                principal.getOrganizationId(), projectId, plan.getId(), null, null,
                null, RemediationPlanStatus.PLANNED.name(),
                principal.getUserId(), principal.getEmail(), "Remediation plan created", now
        ));

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), projectId,
                "REMEDIATION_PLAN_CREATED", "/api/v1/projects/" + projectId + "/remediation-plans",
                project.getName(), AuditResult.SUCCESS, clientIp,
                Map.of("planId", plan.getId().toString(), "items", items.size())
        );

        return toPlanDto(plan, items, List.of());
    }

    @Transactional
    public RemediationDtos.RemediationPlanDto addItem(
            DeployShieldPrincipal principal,
            UUID planId,
            RemediationDtos.AddPlanItemRequest req,
            String clientIp
    ) {
        RemediationPlanEntity plan = planRepository.findByIdAndOrganizationId(planId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Remediation plan not found."));
        RemediationRecommendationEntity rec = recommendationRepository
                .findByIdAndOrganizationId(req.recommendationId(), principal.getOrganizationId())
                .filter(r -> r.getProjectId().equals(plan.getProjectId()))
                .orElseThrow(() -> new ResourceNotFoundException("Recommendation not found in project."));

        List<RemediationPlanItemEntity> current = planItemRepository.findAllByPlanIdOrderByDisplayOrderAsc(planId);
        if (current.stream().anyMatch(i -> i.getRecommendationId().equals(rec.getId()))) {
            return getPlan(principal.getOrganizationId(), planId);
        }

        User assignee = resolveOrgUser(principal.getOrganizationId(), req.assignedToUserId());
        Instant now = Instant.now();
        int nextOrder = current.size() + 1;
        planItemRepository.save(new RemediationPlanItemEntity(
                planId, principal.getOrganizationId(), rec.getId(), nextOrder,
                RemediationPlanStatus.PLANNED,
                assignee != null ? assignee.getId() : null,
                assignee != null ? assignee.getEmail() : null,
                req.notes(), req.targetDate(), now
        ));
        rec.setStatus(RemediationPlanStatus.PLANNED);
        recommendationRepository.save(rec);
        plan.setUpdatedAt(now);
        planRepository.save(plan);

        historyRepository.save(new RemediationStatusHistoryEntity(
                principal.getOrganizationId(), plan.getProjectId(), planId, null, rec.getId(),
                RemediationPlanStatus.PROPOSED.name(), RemediationPlanStatus.PLANNED.name(),
                principal.getUserId(), principal.getEmail(), "Added recommendation to plan", now
        ));
        return getPlan(principal.getOrganizationId(), planId);
    }

    @Transactional
    public RemediationDtos.RemediationPlanDto updateItem(
            DeployShieldPrincipal principal,
            UUID planId,
            UUID itemId,
            RemediationDtos.UpdatePlanItemRequest req,
            String clientIp
    ) {
        RemediationPlanEntity plan = planRepository.findByIdAndOrganizationId(planId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Remediation plan not found."));
        RemediationPlanItemEntity item = planItemRepository
                .findByIdAndPlanIdAndOrganizationId(itemId, planId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Remediation plan item not found."));

        // Guard against blindly self-marking VERIFIED without actual verification scan
        if (req.status() == RemediationPlanStatus.VERIFIED) {
            throw new BadRequestException("VERIFICATION_REQUIRED", "Items cannot be manually set to VERIFIED without running rescan verification.");
        }

        Instant now = Instant.now();
        String prevStatus = item.getStatus().name();
        if (req.status() != null && req.status() != item.getStatus()) {
            item.setStatus(req.status());
            recommendationRepository.findByIdAndOrganizationId(item.getRecommendationId(), principal.getOrganizationId())
                    .ifPresent(r -> {
                        r.setStatus(req.status());
                        recommendationRepository.save(r);
                    });
            historyRepository.save(new RemediationStatusHistoryEntity(
                    principal.getOrganizationId(), plan.getProjectId(), planId, item.getId(), item.getRecommendationId(),
                    prevStatus, req.status().name(), principal.getUserId(), principal.getEmail(),
                    req.notes() != null ? req.notes() : "Status updated", now
            ));
        }
        if (req.displayOrder() != null) item.setDisplayOrder(Math.max(1, req.displayOrder()));
        if (req.assignedToUserId() != null) {
            User assignee = resolveOrgUser(principal.getOrganizationId(), req.assignedToUserId());
            item.setAssignedToUserId(assignee.getId());
            item.setAssignedToEmail(assignee.getEmail());
        }
        if (req.targetDate() != null) item.setTargetDate(req.targetDate());
        if (req.notes() != null) item.setNotes(req.notes());
        item.setUpdatedAt(now);
        planItemRepository.save(item);

        plan.setUpdatedAt(now);
        planRepository.save(plan);
        return getPlan(principal.getOrganizationId(), planId);
    }

    @Transactional
    public RemediationDtos.RemediationPlanDto archivePlan(DeployShieldPrincipal principal, UUID planId) {
        RemediationPlanEntity plan = planRepository.findByIdAndOrganizationId(planId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Remediation plan not found."));
        String prev = plan.getStatus().name();
        Instant now = Instant.now();
        plan.setStatus(RemediationPlanStatus.ARCHIVED);
        plan.setUpdatedAt(now);
        planRepository.save(plan);
        historyRepository.save(new RemediationStatusHistoryEntity(
                principal.getOrganizationId(), plan.getProjectId(), planId, null, null,
                prev, RemediationPlanStatus.ARCHIVED.name(), principal.getUserId(), principal.getEmail(),
                "Plan archived", now
        ));
        return getPlan(principal.getOrganizationId(), planId);
    }

    @Transactional(readOnly = true)
    public List<RemediationDtos.RemediationPlanDto> listProjectPlans(UUID organizationId, UUID projectId) {
        requireProject(projectId, organizationId);
        return planRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId).stream()
                .map(p -> toPlanDto(
                        p,
                        planItemRepository.findAllByPlanIdOrderByDisplayOrderAsc(p.getId()),
                        verificationRepository.findAllByPlanIdOrderByVerifiedAtDesc(p.getId())
                ))
                .toList();
    }

    @Transactional(readOnly = true)
    public RemediationDtos.RemediationPlanDto getPlan(UUID organizationId, UUID planId) {
        RemediationPlanEntity plan = planRepository.findByIdAndOrganizationId(planId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Remediation plan not found."));
        return toPlanDto(
                plan,
                planItemRepository.findAllByPlanIdOrderByDisplayOrderAsc(planId),
                verificationRepository.findAllByPlanIdOrderByVerifiedAtDesc(planId)
        );
    }

    @Transactional(readOnly = true)
    public List<RemediationDtos.StatusHistoryDto> getHistory(UUID organizationId, UUID projectId) {
        requireProject(projectId, organizationId);
        return historyRepository.findAllByProjectIdAndOrganizationIdOrderByChangedAtDesc(projectId, organizationId).stream()
                .map(h -> new RemediationDtos.StatusHistoryDto(
                        h.getId().toString(),
                        h.getPlanId() != null ? h.getPlanId().toString() : null,
                        h.getPlanItemId() != null ? h.getPlanItemId().toString() : null,
                        h.getRecommendationId() != null ? h.getRecommendationId().toString() : null,
                        h.getFromStatus(), h.getToStatus(), h.getChangedByEmail(), h.getNote(), h.getChangedAt().toString()
                )).toList();
    }

    public RemediationDtos.RemediationPlanDto toPlanDto(
            RemediationPlanEntity p,
            List<RemediationPlanItemEntity> items,
            List<RemediationVerificationRunEntity> verifications
    ) {
        Map<UUID, RemediationRecommendationEntity> recs = new HashMap<>();
        if (!items.isEmpty()) {
            List<UUID> recIds = items.stream().map(RemediationPlanItemEntity::getRecommendationId).toList();
            recommendationRepository.findAllById(recIds).forEach(r -> recs.put(r.getId(), r));
        }

        List<RemediationDtos.PlanItemDto> itemDtos = items.stream().map(i -> {
            var r = recs.get(i.getRecommendationId());
            return new RemediationDtos.PlanItemDto(
                    i.getId().toString(), i.getPlanId().toString(), i.getRecommendationId().toString(),
                    r != null ? r.getTitle() : "Recommendation",
                    r != null ? r.getActionType().name() : "REVIEW_CONFIGURATION",
                    r != null ? r.getEffort().name() : "MEDIUM",
                    i.getDisplayOrder(), i.getStatus().name(),
                    i.getAssignedToUserId() != null ? i.getAssignedToUserId().toString() : null,
                    i.getAssignedToEmail(), i.getNotes(),
                    i.getTargetDate() != null ? i.getTargetDate().toString() : null,
                    r != null && r.isManualReviewRequired(),
                    r != null ? r.getAffectedFile() : null,
                    i.getCreatedAt().toString(), i.getUpdatedAt().toString()
            );
        }).toList();

        List<RemediationDtos.VerificationRunDto> verDtos = verifications.stream().map(this::toVerificationDto).toList();

        return new RemediationDtos.RemediationPlanDto(
                p.getId().toString(), p.getProjectId().toString(),
                p.getBaselineScanId() != null ? p.getBaselineScanId().toString() : null,
                p.getSourceSimulationId() != null ? p.getSourceSimulationId().toString() : null,
                p.getTitle(), p.getNotes(), p.getStatus().name(),
                p.getTargetDate() != null ? p.getTargetDate().toString() : null,
                p.getCreatedByEmail(), p.getCreatedAt().toString(), p.getUpdatedAt().toString(),
                itemDtos, verDtos
        );
    }

    public RemediationDtos.VerificationRunDto toVerificationDto(RemediationVerificationRunEntity v) {
        return new RemediationDtos.VerificationRunDto(
                v.getId().toString(), v.getPlanId().toString(), v.getBaselineScanId().toString(),
                v.getVerificationScanId().toString(), v.getOverallOutcome().name(), v.isScopeCompatible(),
                parseStringList(v.getMissingFilesJson()), v.getVerifiedResolvedCount(), v.getStillPresentCount(),
                v.getPartiallyAddressedCount(), v.getInconclusiveCount(), v.getManualRequiredCount(),
                v.getBaselineRiskIndex(), v.getVerifiedRiskIndex(), v.getVerifiedDeltaRisk(),
                v.getProjectedDeltaRisk(), parseItemOutcomes(v.getItemOutcomesJson()),
                v.getSummary(), v.getTriggeredByEmail(), v.getVerifiedAt().toString()
        );
    }

    private User resolveOrgUser(UUID organizationId, UUID userId) {
        if (userId == null) return null;
        return userRepository.findById(userId)
                .filter(u -> u.getOrganization().getId().equals(organizationId))
                .orElseThrow(() -> new ResourceNotFoundException("Assignee user not found in organization."));
    }

    private Project requireProject(UUID projectId, UUID organizationId) {
        return projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
    }

    private List<String> parseStringList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try { return objectMapper.readValue(json, new TypeReference<>() {}); } catch (Exception ex) { return List.of(); }
    }

    private List<RemediationDtos.VerificationItemOutcomeDto> parseItemOutcomes(String json) {
        if (json == null || json.isBlank()) return List.of();
        try { return objectMapper.readValue(json, new TypeReference<>() {}); } catch (Exception ex) { return List.of(); }
    }
}

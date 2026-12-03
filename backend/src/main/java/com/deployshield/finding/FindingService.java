package com.deployshield.finding;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.ResourceNotFoundException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.criteria.Predicate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class FindingService {

    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final TransactionTemplate transactionTemplate;

    public FindingService(
            FindingRepository findingRepository,
            AuditService auditService,
            ObjectMapper objectMapper,
            PlatformTransactionManager transactionManager
    ) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    @Transactional(readOnly = true)
    public List<FindingDto> listFindings(
            DeployShieldPrincipal principal,
            UUID projectId,
            UUID scanId,
            Severity severity,
            FindingType type,
            FindingStatus status
    ) {
        Specification<Finding> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(cb.equal(root.get("organization").get("id"), principal.getOrganizationId()));
            if (projectId != null) {
                predicates.add(cb.equal(root.get("project").get("id"), projectId));
            }
            if (scanId != null) {
                predicates.add(cb.equal(root.get("scan").get("id"), scanId));
            }
            if (severity != null) {
                predicates.add(cb.equal(root.get("severity"), severity));
            }
            if (type != null) {
                predicates.add(cb.equal(root.get("type"), type));
            }
            if (status != null) {
                predicates.add(cb.equal(root.get("status"), status));
            }
            return cb.and(predicates.toArray(Predicate[]::new));
        };
        return findingRepository.findAll(spec, Sort.by(Sort.Direction.DESC, "lastSeenAt"))
                .stream()
                .map(f -> FindingDto.from(f, objectMapper))
                .toList();
    }

    @Transactional(readOnly = true)
    public FindingDto getFinding(DeployShieldPrincipal principal, UUID findingId) {
        Finding finding = findingRepository.findByIdAndOrganizationId(findingId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Finding not found."));
        return FindingDto.from(finding, objectMapper);
    }

    public FindingDto updateFindingStatus(
            DeployShieldPrincipal principal,
            UUID findingId,
            FindingStatus newStatus,
            String clientIp
    ) {
        record UpdateOutcome(FindingDto dto, UUID projectId, String projectName, String prevStatus) {}

        UpdateOutcome outcome = transactionTemplate.execute(tx -> {
            Finding finding = findingRepository.findByIdAndOrganizationId(findingId, principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Finding not found."));
            String prev = finding.getStatus().name();
            finding.setStatus(newStatus);
            Finding saved = findingRepository.saveAndFlush(finding);
            return new UpdateOutcome(
                    FindingDto.from(saved, objectMapper),
                    saved.getProjectId(),
                    saved.getProject().getName(),
                    prev
            );
        });
        if (outcome == null) {
            throw new IllegalStateException("Finding status update failed");
        }

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                findingId,
                "FINDING_STATUS_UPDATED",
                "/api/v1/findings/" + findingId,
                outcome.projectName(),
                AuditResult.SUCCESS,
                clientIp,
                Map.of(
                        "projectId", outcome.projectId().toString(),
                        "fromStatus", outcome.prevStatus(),
                        "toStatus", newStatus.name()
                )
        );
        return outcome.dto();
    }
}

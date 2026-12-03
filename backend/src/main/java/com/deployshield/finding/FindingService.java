package com.deployshield.finding;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.intelligence.FirstEpssProvider;
import com.deployshield.intelligence.KevCatalogEntryRepository;
import com.deployshield.intelligence.VulnerabilityMetadataEntity;
import com.deployshield.intelligence.VulnerabilityMetadataRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.criteria.Predicate;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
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
    private final FindingReviewHistoryRepository reviewHistoryRepository;
    private final VulnerabilityMetadataRepository vulnMetadataRepository;
    private final KevCatalogEntryRepository kevCatalogRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final TransactionTemplate transactionTemplate;

    public FindingService(
            FindingRepository findingRepository,
            FindingReviewHistoryRepository reviewHistoryRepository,
            VulnerabilityMetadataRepository vulnMetadataRepository,
            KevCatalogEntryRepository kevCatalogRepository,
            AuditService auditService,
            ObjectMapper objectMapper,
            PlatformTransactionManager transactionManager
    ) {
        this.findingRepository = findingRepository;
        this.reviewHistoryRepository = reviewHistoryRepository;
        this.vulnMetadataRepository = vulnMetadataRepository;
        this.kevCatalogRepository = kevCatalogRepository;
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

        List<Finding> findings = findingRepository.findAll(spec, Sort.by(Sort.Direction.DESC, "lastSeenAt"));
        if (findings.isEmpty()) {
            return List.of();
        }

        List<String> cves = findings.stream()
                .map(Finding::getCve)
                .filter(c -> c != null && !c.isBlank())
                .map(c -> c.trim().toUpperCase(Locale.ROOT))
                .distinct()
                .toList();

        Map<String, VulnerabilityMetadataEntity> epssByCve = new HashMap<>();
        Set<String> kevCves = new HashSet<>();
        boolean kevLoaded = kevCatalogRepository.count() > 0;
        if (!cves.isEmpty()) {
            vulnMetadataRepository.findAllByCveIdIn(cves).stream()
                    .filter(m -> FirstEpssProvider.KEY.equals(m.getProvider()))
                    .forEach(m -> epssByCve.put(m.getCveId().toUpperCase(Locale.ROOT), m));
            kevCatalogRepository.findAllByCveIdIn(cves)
                    .forEach(k -> kevCves.add(k.getCveId().toUpperCase(Locale.ROOT)));
        }

        return findings.stream()
                .map(f -> {
                    String cve = f.getCve() != null ? f.getCve().trim().toUpperCase(Locale.ROOT) : null;
                    VulnerabilityMetadataEntity epss = cve != null ? epssByCve.get(cve) : null;
                    BigDecimal prob = epss != null ? epss.getEpssScore() : null;
                    BigDecimal pct = epss != null ? epss.getEpssPercentile() : null;
                    Boolean kevListed = (cve != null && kevLoaded) ? kevCves.contains(cve) : null;
                    return FindingDto.from(f, objectMapper, prob, pct, kevListed);
                })
                .toList();
    }

    @Transactional(readOnly = true)
    public FindingDto getFinding(DeployShieldPrincipal principal, UUID findingId) {
        Finding finding = findingRepository.findByIdAndOrganizationId(findingId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Finding not found."));
        return FindingDto.from(finding, objectMapper);
    }

    @Transactional(readOnly = true)
    public List<FindingReviewHistoryDto> getFindingHistory(DeployShieldPrincipal principal, UUID findingId) {
        Finding finding = findingRepository.findByIdAndOrganizationId(findingId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Finding not found."));
        return reviewHistoryRepository
                .findAllByFindingIdAndOrganizationIdOrderByReviewedAtDesc(finding.getId(), principal.getOrganizationId())
                .stream()
                .map(FindingReviewHistoryDto::from)
                .toList();
    }

    public FindingDto updateFindingStatus(
            DeployShieldPrincipal principal,
            UUID findingId,
            UpdateFindingStatusRequest req,
            String clientIp
    ) {
        return reviewFinding(
                principal,
                findingId,
                new ReviewFindingRequest(req.status(), req.justification(), req.scope(), req.expiresAt()),
                clientIp
        );
    }

    public FindingDto reviewFinding(
            DeployShieldPrincipal principal,
            UUID findingId,
            ReviewFindingRequest req,
            String clientIp
    ) {
        FindingStatus newStatus = req.status();
        String justification = req.justification() != null ? req.justification().trim() : "";
        if ((newStatus == FindingStatus.FALSE_POSITIVE || newStatus == FindingStatus.ACCEPTED)
                && justification.length() < 8) {
            throw new BadRequestException(
                    "JUSTIFICATION_REQUIRED",
                    "A documented justification (at least 8 characters) is required for False Positive or Accepted Risk decisions."
            );
        }
        String effectiveJustification = !justification.isEmpty()
                ? justification
                : "Status updated to " + newStatus.name();

        Instant parsedExpiry = null;
        if (req.expiresAt() != null && !req.expiresAt().isBlank()) {
            try {
                parsedExpiry = Instant.parse(req.expiresAt().trim());
            } catch (Exception ex) {
                throw new BadRequestException("INVALID_EXPIRY", "expiresAt must be a valid ISO-8601 timestamp.");
            }
        }
        final Instant expiresAt = parsedExpiry;
        final String scope = (req.scope() != null && !req.scope().isBlank()) ? req.scope().trim() : null;

        record ReviewOutcome(FindingDto dto, UUID projectId, String projectName, String prevStatus) {}

        ReviewOutcome outcome = transactionTemplate.execute(tx -> {
            Finding finding = findingRepository.findByIdAndOrganizationId(findingId, principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Finding not found."));
            String prev = finding.getStatus().name();
            finding.setStatus(newStatus);
            Finding saved = findingRepository.saveAndFlush(finding);

            Instant now = Instant.now();
            reviewHistoryRepository.save(new FindingReviewHistoryEntity(
                    principal.getOrganizationId(),
                    saved.getProjectId(),
                    saved.getId(),
                    principal.getUserId(),
                    principal.getEmail(),
                    prev,
                    newStatus.name(),
                    effectiveJustification,
                    scope,
                    expiresAt,
                    now
            ));

            return new ReviewOutcome(
                    FindingDto.from(saved, objectMapper),
                    saved.getProjectId(),
                    saved.getProject().getName(),
                    prev
            );
        });
        if (outcome == null) {
            throw new IllegalStateException("Finding review failed");
        }

        Map<String, Object> auditDetails = new LinkedHashMap<>();
        auditDetails.put("projectId", outcome.projectId().toString());
        auditDetails.put("fromStatus", outcome.prevStatus());
        auditDetails.put("toStatus", newStatus.name());
        auditDetails.put("justification", effectiveJustification);
        if (scope != null) auditDetails.put("scope", scope);

        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                findingId,
                "FINDING_STATUS_UPDATED",
                "/api/v1/findings/" + findingId + "/review",
                outcome.projectName(),
                AuditResult.SUCCESS,
                clientIp,
                auditDetails
        );
        return outcome.dto();
    }
}

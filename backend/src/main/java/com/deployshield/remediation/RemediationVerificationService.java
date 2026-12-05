package com.deployshield.remediation;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.finding.FindingType;
import com.deployshield.project.SourceFile;
import com.deployshield.project.SourceFileRepository;
import com.deployshield.risk.ProjectRiskSummaryEntity;
import com.deployshield.risk.ProjectRiskSummaryRepository;
import com.deployshield.risk.RiskEvaluationRunRepository;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.sbom.SbomComponentRepository;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Verifies planned remediation items strictly against subsequent real completed scans.
 * Prevents false resolution claims when source files vanish, scanner scope changes,
 * dependency trees are absent, or secrets require external provider revocation.
 */
@Service
public class RemediationVerificationService {

    private final RemediationPlanRepository planRepository;
    private final RemediationPlanItemRepository planItemRepository;
    private final RemediationRecommendationRepository recommendationRepository;
    private final RemediationSimulationRepository simulationRepository;
    private final RemediationVerificationRunRepository verificationRepository;
    private final RemediationStatusHistoryRepository historyRepository;
    private final ScanRepository scanRepository;
    private final FindingRepository findingRepository;
    private final SbomComponentRepository sbomComponentRepository;
    private final SourceFileRepository sourceFileRepository;
    private final RiskEvaluationRunRepository riskRunRepository;
    private final ProjectRiskSummaryRepository riskSummaryRepository;
    private final RemediationPlanService planService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public RemediationVerificationService(
            RemediationPlanRepository planRepository,
            RemediationPlanItemRepository planItemRepository,
            RemediationRecommendationRepository recommendationRepository,
            RemediationSimulationRepository simulationRepository,
            RemediationVerificationRunRepository verificationRepository,
            RemediationStatusHistoryRepository historyRepository,
            ScanRepository scanRepository,
            FindingRepository findingRepository,
            SbomComponentRepository sbomComponentRepository,
            SourceFileRepository sourceFileRepository,
            RiskEvaluationRunRepository riskRunRepository,
            ProjectRiskSummaryRepository riskSummaryRepository,
            RemediationPlanService planService,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.planRepository = planRepository;
        this.planItemRepository = planItemRepository;
        this.recommendationRepository = recommendationRepository;
        this.simulationRepository = simulationRepository;
        this.verificationRepository = verificationRepository;
        this.historyRepository = historyRepository;
        this.scanRepository = scanRepository;
        this.findingRepository = findingRepository;
        this.sbomComponentRepository = sbomComponentRepository;
        this.sourceFileRepository = sourceFileRepository;
        this.riskRunRepository = riskRunRepository;
        this.riskSummaryRepository = riskSummaryRepository;
        this.planService = planService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public RemediationDtos.VerificationRunDto verifyPlan(
            DeployShieldPrincipal principal,
            UUID planId,
            UUID requestedVerificationScanId,
            String clientIp
    ) {
        RemediationPlanEntity plan = planRepository.findByIdAndOrganizationId(planId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Remediation plan not found."));
        List<RemediationPlanItemEntity> items = planItemRepository.findAllByPlanIdOrderByDisplayOrderAsc(planId);
        if (items.isEmpty()) {
            throw new BadRequestException("EMPTY_REMEDIATION_PLAN", "Add at least one corrective action before verifying remediation.");
        }

        List<Scan> scans = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(
                plan.getProjectId(), principal.getOrganizationId());
        Scan baselineScan = plan.getBaselineScanId() != null
                ? scans.stream().filter(s -> s.getId().equals(plan.getBaselineScanId())).findFirst().orElse(null)
                : null;
        if (baselineScan == null) {
            throw new BadRequestException("MISSING_BASELINE_SCAN", "Remediation plan has no baseline scan to verify against.");
        }

        Scan verificationScan;
        if (requestedVerificationScanId != null) {
            verificationScan = scans.stream()
                    .filter(s -> s.getId().equals(requestedVerificationScanId))
                    .findFirst()
                    .orElseThrow(() -> new ResourceNotFoundException("Verification scan not found in project."));
        } else {
            verificationScan = scans.stream()
                    .filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED && !s.getId().equals(baselineScan.getId()))
                    .findFirst()
                    .orElseThrow(() -> new BadRequestException(
                            "NO_SUBSEQUENT_SCAN",
                            "Submit an updated source revision and complete a new security scan before verifying remediation."));
        }

        if (verificationScan.getId().equals(baselineScan.getId())) {
            throw new BadRequestException("SAME_SCAN_VERIFICATION", "Verification scan must differ from baseline scan.");
        }
        if (verificationScan.getLifecycleState() != ScanLifecycleState.COMPLETED) {
            throw new BadRequestException("INCOMPLETE_VERIFICATION_SCAN",
                    "Verification scan must be COMPLETED (current status: " + verificationScan.getLifecycleState() + ").");
        }

        List<Finding> baselineFindings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(plan.getProjectId(), baselineScan.getId());
        List<Finding> verifiedFindings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(plan.getProjectId(), verificationScan.getId());
        List<SbomComponent> verifiedComponents = sbomComponentRepository.findAllByScanIdOrderByNameAsc(verificationScan.getId());

        Map<UUID, Finding> baseFindingById = new HashMap<>();
        for (Finding f : baselineFindings) baseFindingById.put(f.getId(), f);

        Set<String> verifiedFingerprints = new LinkedHashSet<>();
        Set<String> verifiedCves = new LinkedHashSet<>();
        for (Finding vf : verifiedFindings) {
            if (vf.getFingerprint() != null) verifiedFingerprints.add(vf.getFingerprint());
            if (vf.getComparisonKey() != null) verifiedFingerprints.add(vf.getComparisonKey());
            if (vf.getCve() != null) verifiedCves.add(vf.getCve().toUpperCase(Locale.ROOT));
        }

        Map<String, List<String>> verifiedVersionsByPkg = new HashMap<>();
        for (SbomComponent c : verifiedComponents) {
            verifiedVersionsByPkg.computeIfAbsent(c.getName().toLowerCase(Locale.ROOT), k -> new ArrayList<>()).add(c.getVersion());
        }

        Set<String> verifiedFiles = new LinkedHashSet<>();
        if (verificationScan.getSource() != null) {
            for (SourceFile sf : sourceFileRepository.findAllBySourceIdAndProjectIdOrderByRelativePathAsc(
                    verificationScan.getSource().getId(), plan.getProjectId())) {
                verifiedFiles.add(sf.getRelativePath().replace('\\', '/').toLowerCase(Locale.ROOT));
            }
        }

        boolean scannerScopeOk = verificationScan.getScannersCsv() != null
                && (!baselineScan.getScannersCsv().contains("Vulnerabilities") || verificationScan.getScannersCsv().contains("Vulnerabilities"))
                && (!baselineScan.getScannersCsv().contains("Misconfigurations") || verificationScan.getScannersCsv().contains("Misconfigurations"));

        List<String> missingFiles = new ArrayList<>();
        List<RemediationDtos.VerificationItemOutcomeDto> outcomes = new ArrayList<>();
        int resolved = 0, stillPresent = 0, partial = 0, inconclusive = 0, manual = 0;

        List<UUID> recIds = items.stream().map(RemediationPlanItemEntity::getRecommendationId).toList();
        Map<UUID, RemediationRecommendationEntity> recMap = new HashMap<>();
        recommendationRepository.findAllById(recIds).forEach(r -> recMap.put(r.getId(), r));

        Instant now = Instant.now();

        for (RemediationPlanItemEntity item : items) {
            RemediationRecommendationEntity rec = recMap.get(item.getRecommendationId());
            if (rec == null) continue;
            Finding baseFinding = baseFindingById.get(rec.getFindingId());

            String affected = rec.getAffectedFile() != null ? rec.getAffectedFile().replace('\\', '/').toLowerCase(Locale.ROOT) : null;
            boolean fileMissing = affected != null && !verifiedFiles.isEmpty() && !verifiedFiles.contains(affected);
            if (fileMissing && !missingFiles.contains(rec.getAffectedFile())) {
                missingFiles.add(rec.getAffectedFile());
            }

            RemediationVerificationOutcome itemOutcome;
            String reason;

            if (!scannerScopeOk) {
                itemOutcome = RemediationVerificationOutcome.INCONCLUSIVE;
                reason = "Subsequent scan enabled fewer scanner categories than baseline; cannot confirm resolution.";
                inconclusive++;
            } else if (rec.getActionType() == RemediationActionType.ROTATE_CREDENTIAL
                    || rec.getActionType() == RemediationActionType.REMOVE_HARDCODED_SECRET
                    || (baseFinding != null && baseFinding.getType() == FindingType.SECRET)) {
                boolean literalStillFound = baseFinding != null && baseFinding.getFingerprint() != null
                        && verifiedFingerprints.contains(baseFinding.getFingerprint());
                if (literalStillFound) {
                    itemOutcome = RemediationVerificationOutcome.STILL_PRESENT;
                    reason = "Secret finding fingerprint remains present in verification scan.";
                    stillPresent++;
                } else {
                    itemOutcome = RemediationVerificationOutcome.MANUAL_VERIFICATION_REQUIRED;
                    reason = "Secret literal no longer detected in current source, but external provider revocation cannot be verified statically.";
                    manual++;
                }
            } else if (fileMissing) {
                itemOutcome = RemediationVerificationOutcome.INCONCLUSIVE;
                reason = "Target file '" + rec.getAffectedFile() + "' was absent from subsequent source archive; disappearance may reflect missing file rather than verified remediation.";
                inconclusive++;
            } else if (baseFinding == null) {
                itemOutcome = RemediationVerificationOutcome.INCONCLUSIVE;
                reason = "Baseline finding missing from audit history.";
                inconclusive++;
            } else {
                boolean fingerprintPresent = (baseFinding.getFingerprint() != null && verifiedFingerprints.contains(baseFinding.getFingerprint()))
                        || (baseFinding.getComparisonKey() != null && verifiedFingerprints.contains(baseFinding.getComparisonKey()));
                boolean matchingVulnRuleStillPresent = "VULNERABILITY".equalsIgnoreCase(rec.getFindingCategory())
                        && !fingerprintPresent && rec.getComponentName() != null
                        && verifiedFindings.stream().anyMatch(vf ->
                                rec.getComponentName().equalsIgnoreCase(vf.getPackageName())
                                && rec.getCveId() != null && rec.getCveId().equalsIgnoreCase(vf.getCve()));

                if (fingerprintPresent || matchingVulnRuleStillPresent) {
                    itemOutcome = RemediationVerificationOutcome.STILL_PRESENT;
                    reason = "Target finding remains present in completed verification scan.";
                    stillPresent++;
                } else if ("VULNERABILITY".equalsIgnoreCase(rec.getFindingCategory()) && rec.getComponentName() != null) {
                    List<String> newVers = verifiedVersionsByPkg.getOrDefault(rec.getComponentName().toLowerCase(Locale.ROOT), List.of());
                    if (!newVers.isEmpty() && rec.getInstalledVersion() != null && newVers.contains(rec.getInstalledVersion())) {
                        itemOutcome = RemediationVerificationOutcome.PARTIALLY_ADDRESSED;
                        reason = "Finding cleared or altered, though installed component version remains " + rec.getInstalledVersion() + ".";
                        partial++;
                    } else {
                        itemOutcome = RemediationVerificationOutcome.VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE;
                        reason = "Vulnerability finding no longer present and component inventory updated (" + (newVers.isEmpty() ? "removed/upgraded" : String.join(", ", newVers)) + ").";
                        resolved++;
                    }
                } else {
                    itemOutcome = RemediationVerificationOutcome.VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE;
                    reason = "Configuration finding cleared within unchanged file scope '" + rec.getAffectedFile() + "'.";
                    resolved++;
                }
            }

            RemediationPlanStatus newStatus = switch (itemOutcome) {
                case VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE -> RemediationPlanStatus.VERIFIED;
                case STILL_PRESENT -> RemediationPlanStatus.VERIFICATION_FAILED;
                case PARTIALLY_ADDRESSED -> RemediationPlanStatus.IN_PROGRESS;
                case INCONCLUSIVE, MANUAL_VERIFICATION_REQUIRED -> RemediationPlanStatus.READY_FOR_VERIFICATION;
            };
            String prevItemStatus = item.getStatus().name();
            if (!prevItemStatus.equals(newStatus.name())) {
                item.setStatus(newStatus);
                item.setUpdatedAt(now);
                planItemRepository.save(item);
                rec.setStatus(newStatus);
                recommendationRepository.save(rec);
                historyRepository.save(new RemediationStatusHistoryEntity(
                        principal.getOrganizationId(), plan.getProjectId(), planId, item.getId(), rec.getId(),
                        prevItemStatus, newStatus.name(), principal.getUserId(), principal.getEmail(), reason, now
                ));
            }

            outcomes.add(new RemediationDtos.VerificationItemOutcomeDto(
                    rec.getId().toString(), rec.getTitle(), rec.getFindingId().toString(),
                    rec.getActionType().name(), itemOutcome.name(), reason
            ));
        }

        boolean scopeCompatible = scannerScopeOk && missingFiles.isEmpty();
        RemediationVerificationOutcome overall;
        if (!scopeCompatible || (inconclusive > 0 && resolved == 0 && stillPresent == 0)) {
            overall = RemediationVerificationOutcome.INCONCLUSIVE;
        } else if (stillPresent > 0 && resolved == 0) {
            overall = RemediationVerificationOutcome.STILL_PRESENT;
        } else if (manual > 0 && resolved == 0 && stillPresent == 0) {
            overall = RemediationVerificationOutcome.MANUAL_VERIFICATION_REQUIRED;
        } else if (stillPresent > 0 || partial > 0 || manual > 0 || inconclusive > 0) {
            overall = RemediationVerificationOutcome.PARTIALLY_ADDRESSED;
        } else {
            overall = RemediationVerificationOutcome.VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE;
        }

        BigDecimal baseIndex = latestScanRiskIndex(plan.getProjectId(), principal.getOrganizationId(), baselineScan.getId());
        BigDecimal verifiedIndex = latestScanRiskIndex(plan.getProjectId(), principal.getOrganizationId(), verificationScan.getId());
        BigDecimal verifiedDelta = (baseIndex != null && verifiedIndex != null)
                ? baseIndex.subtract(verifiedIndex).setScale(2, RoundingMode.HALF_UP)
                : null;

        BigDecimal projectedDelta = null;
        if (plan.getSourceSimulationId() != null) {
            projectedDelta = simulationRepository.findByIdAndOrganizationId(plan.getSourceSimulationId(), principal.getOrganizationId())
                    .map(RemediationSimulationEntity::getDeltaRisk).orElse(null);
        }

        RemediationPlanStatus nextPlanStatus = switch (overall) {
            case VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE -> RemediationPlanStatus.VERIFIED;
            case STILL_PRESENT -> RemediationPlanStatus.VERIFICATION_FAILED;
            default -> RemediationPlanStatus.IN_PROGRESS;
        };
        String prevPlanStatus = plan.getStatus().name();
        plan.setStatus(nextPlanStatus);
        plan.setUpdatedAt(now);
        planRepository.save(plan);
        historyRepository.save(new RemediationStatusHistoryEntity(
                principal.getOrganizationId(), plan.getProjectId(), planId, null, null,
                prevPlanStatus, nextPlanStatus.name(), principal.getUserId(), principal.getEmail(),
                "Verification completed: " + overall.name(), now
        ));

        String summary = "Verified against scan " + verificationScan.getId() + ": " + overall.name()
                + " (resolved=" + resolved + ", stillPresent=" + stillPresent
                + ", partial=" + partial + ", inconclusive=" + inconclusive + ", manual=" + manual + ").";

        RemediationVerificationRunEntity verRun = verificationRepository.save(new RemediationVerificationRunEntity(
                principal.getOrganizationId(), plan.getProjectId(), planId, baselineScan.getId(), verificationScan.getId(),
                overall, scopeCompatible, toJson(missingFiles),
                resolved, stillPresent, partial, inconclusive, manual,
                baseIndex, verifiedIndex, verifiedDelta, projectedDelta,
                toJson(outcomes), summary, principal.getEmail(), now
        ));

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), plan.getProjectId(),
                "REMEDIATION_VERIFIED", "/api/v1/remediation-plans/" + planId + "/verify",
                plan.getTitle(), AuditResult.SUCCESS, clientIp,
                Map.of("verificationId", verRun.getId().toString(), "outcome", overall.name(), "resolved", resolved)
        );

        return planService.toVerificationDto(verRun);
    }

    private BigDecimal latestScanRiskIndex(UUID projectId, UUID orgId, UUID scanId) {
        return riskRunRepository.findFirstByScanIdAndOrganizationIdOrderByCreatedAtDesc(scanId, orgId)
                .flatMap(r -> riskSummaryRepository.findByRunIdAndOrganizationId(r.getId(), orgId))
                .map(ProjectRiskSummaryEntity::getProjectRiskIndex)
                .orElse(null);
    }

    private String toJson(Object obj) {
        try { return objectMapper.writeValueAsString(obj); } catch (Exception ex) { return "[]"; }
    }
}

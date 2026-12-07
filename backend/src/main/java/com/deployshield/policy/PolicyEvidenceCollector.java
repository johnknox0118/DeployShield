package com.deployshield.policy;

import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.finding.FindingStatus;
import com.deployshield.graph.PathRiskAssessmentEntity;
import com.deployshield.graph.PathRiskAssessmentRepository;
import com.deployshield.graph.PotentialSecurityPathEntity;
import com.deployshield.graph.PotentialSecurityPathRepository;
import com.deployshield.graph.SecurityGraphEdgeEntity;
import com.deployshield.graph.SecurityGraphEdgeRepository;
import com.deployshield.graph.SecurityGraphNodeEntity;
import com.deployshield.graph.SecurityGraphNodeRepository;
import com.deployshield.graph.SecurityGraphSnapshotEntity;
import com.deployshield.graph.SecurityGraphSnapshotRepository;
import com.deployshield.intelligence.IntelligenceProviderStatusEntity;
import com.deployshield.intelligence.IntelligenceProviderStatusRepository;
import com.deployshield.intelligence.KevCatalogEntryEntity;
import com.deployshield.intelligence.KevCatalogEntryRepository;
import com.deployshield.intelligence.VulnerabilityMetadataEntity;
import com.deployshield.intelligence.VulnerabilityMetadataRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.ProjectSourceRepository;
import com.deployshield.remediation.RemediationVerificationRunEntity;
import com.deployshield.remediation.RemediationVerificationRunRepository;
import com.deployshield.risk.AssetContextEntity;
import com.deployshield.risk.AssetContextService;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import com.deployshield.risk.FindingRiskAssessmentRepository;
import com.deployshield.risk.ProjectRiskSummaryEntity;
import com.deployshield.risk.ProjectRiskSummaryRepository;
import com.deployshield.risk.RiskEvaluationRunEntity;
import com.deployshield.risk.RiskEvaluationRunRepository;
import com.deployshield.sbom.DependencyGraphDto;
import com.deployshield.sbom.DependencyGraphService;
import com.deployshield.sbom.SbomArtifact;
import com.deployshield.sbom.SbomArtifactRepository;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.sbom.SbomComponentRepository;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Collects canonical, tenant-verified Phases 3-7 security evidence for policy evaluation.
 * Never combines unrelated scans/assessments and tracks explicit freshness & completeness state.
 */
@Component
public class PolicyEvidenceCollector {

    public record CollectedEvidence(
            UUID organizationId,
            UUID projectId,
            String environment,
            Instant evaluatedAt,
            Scan scan,
            ProjectSource source,
            String expectedSourceChecksum,
            EvidenceFreshnessState freshnessState,
            String freshnessReason,
            Long scanAgeHours,
            boolean coreScannersComplete,
            List<Finding> allScanFindings,
            List<Finding> activeFindings,
            Map<String, List<VulnerabilityMetadataEntity>> vulnMetaByCve,
            Map<String, KevCatalogEntryEntity> kevByCve,
            boolean kevFeedPopulated,
            boolean epssFeedPopulated,
            SbomArtifact sbomArtifact,
            List<SbomComponent> sbomComponents,
            DependencyGraphDto dependencyGraph,
            RiskEvaluationRunEntity riskRun,
            ProjectRiskSummaryEntity riskSummary,
            Map<UUID, FindingRiskAssessmentEntity> riskByFindingId,
            AssetContextEntity assetContext,
            SecurityGraphSnapshotEntity graphSnapshot,
            List<PotentialSecurityPathEntity> graphPaths,
            List<PathRiskAssessmentEntity> pathAssessments,
            List<SecurityGraphNodeEntity> graphNodes,
            List<SecurityGraphEdgeEntity> graphEdges,
            List<RemediationVerificationRunEntity> verificationRuns
    ) {
        public Map<String, Object> toSummaryMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("scanId", scan != null ? scan.getId().toString() : null);
            m.put("scanStatus", scan != null ? scan.getLifecycleState().name() : "NONE");
            m.put("scanAgeHours", scanAgeHours);
            m.put("sourceChecksum", source != null ? source.getSha256Digest() : expectedSourceChecksum);
            m.put("freshnessState", freshnessState.name());
            m.put("freshnessReason", freshnessReason);
            m.put("coreScannersComplete", coreScannersComplete);
            m.put("activeFindingsCount", activeFindings.size());
            m.put("kevFeedPopulated", kevFeedPopulated);
            m.put("epssFeedPopulated", epssFeedPopulated);
            m.put("hasSbom", sbomArtifact != null);
            m.put("dependencyGraphIncomplete", dependencyGraph == null || dependencyGraph.incompleteGraph());
            m.put("hasRiskAssessment", riskRun != null && riskSummary != null);
            m.put("projectRiskIndex", riskSummary != null ? riskSummary.getProjectRiskIndex() : null);
            m.put("averageEvidenceCoverage", riskSummary != null ? riskSummary.getAverageEvidenceCoverage() : null);
            m.put("hasGraphSnapshot", graphSnapshot != null);
            m.put("graphCompleteness", graphSnapshot != null ? graphSnapshot.getCompletenessStatus().name() : "UNAVAILABLE");
            m.put("evaluatedAt", evaluatedAt.toString());
            return m;
        }
    }

    private final ScanRepository scanRepository;
    private final ProjectSourceRepository sourceRepository;
    private final FindingRepository findingRepository;
    private final VulnerabilityMetadataRepository metadataRepository;
    private final KevCatalogEntryRepository kevRepository;
    private final IntelligenceProviderStatusRepository providerStatusRepository;
    private final SbomArtifactRepository sbomArtifactRepository;
    private final SbomComponentRepository sbomComponentRepository;
    private final DependencyGraphService dependencyGraphService;
    private final RiskEvaluationRunRepository riskRunRepository;
    private final ProjectRiskSummaryRepository riskSummaryRepository;
    private final FindingRiskAssessmentRepository findingRiskRepository;
    private final AssetContextService assetContextService;
    private final SecurityGraphSnapshotRepository graphSnapshotRepository;
    private final PotentialSecurityPathRepository graphPathRepository;
    private final PathRiskAssessmentRepository pathAssessmentRepository;
    private final SecurityGraphNodeRepository graphNodeRepository;
    private final SecurityGraphEdgeRepository graphEdgeRepository;
    private final RemediationVerificationRunRepository verificationRepository;
    private final Clock clock;

    public PolicyEvidenceCollector(
            ScanRepository scanRepository,
            ProjectSourceRepository sourceRepository,
            FindingRepository findingRepository,
            VulnerabilityMetadataRepository metadataRepository,
            KevCatalogEntryRepository kevRepository,
            IntelligenceProviderStatusRepository providerStatusRepository,
            SbomArtifactRepository sbomArtifactRepository,
            SbomComponentRepository sbomComponentRepository,
            DependencyGraphService dependencyGraphService,
            RiskEvaluationRunRepository riskRunRepository,
            ProjectRiskSummaryRepository riskSummaryRepository,
            FindingRiskAssessmentRepository findingRiskRepository,
            AssetContextService assetContextService,
            SecurityGraphSnapshotRepository graphSnapshotRepository,
            PotentialSecurityPathRepository graphPathRepository,
            PathRiskAssessmentRepository pathAssessmentRepository,
            SecurityGraphNodeRepository graphNodeRepository,
            SecurityGraphEdgeRepository graphEdgeRepository,
            RemediationVerificationRunRepository verificationRepository,
            Clock clock
    ) {
        this.scanRepository = scanRepository;
        this.sourceRepository = sourceRepository;
        this.findingRepository = findingRepository;
        this.metadataRepository = metadataRepository;
        this.kevRepository = kevRepository;
        this.providerStatusRepository = providerStatusRepository;
        this.sbomArtifactRepository = sbomArtifactRepository;
        this.sbomComponentRepository = sbomComponentRepository;
        this.dependencyGraphService = dependencyGraphService;
        this.riskRunRepository = riskRunRepository;
        this.riskSummaryRepository = riskSummaryRepository;
        this.findingRiskRepository = findingRiskRepository;
        this.assetContextService = assetContextService;
        this.graphSnapshotRepository = graphSnapshotRepository;
        this.graphPathRepository = graphPathRepository;
        this.pathAssessmentRepository = pathAssessmentRepository;
        this.graphNodeRepository = graphNodeRepository;
        this.graphEdgeRepository = graphEdgeRepository;
        this.verificationRepository = verificationRepository;
        this.clock = clock;
    }

    public CollectedEvidence collect(
            UUID organizationId,
            UUID projectId,
            UUID requestedScanId,
            String environment,
            String expectedSourceChecksum,
            int maxScanAgeHours
    ) {
        Instant now = clock.instant();
        List<Scan> scans = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(projectId, organizationId);
        Scan scan = requestedScanId != null
                ? scans.stream().filter(s -> s.getId().equals(requestedScanId)).findFirst().orElse(null)
                : scans.stream().filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED).findFirst()
                        .orElse(scans.isEmpty() ? null : scans.get(0));

        ProjectSource source = (scan != null && scan.getSourceId() != null)
                ? sourceRepository.findByIdAndProjectId(scan.getSourceId(), projectId).orElse(null)
                : null;

        EvidenceFreshnessState freshness = EvidenceFreshnessState.CURRENT;
        String freshnessReason = "Completed scan and evidence verified within scan window.";
        Long ageHours = null;
        boolean coreScanners = false;

        if (scan == null) {
            freshness = EvidenceFreshnessState.UNAVAILABLE;
            freshnessReason = "No scan exists for project.";
        } else {
            Instant refTime = scan.getCompletedAt() != null ? scan.getCompletedAt() : scan.getStartedAt();
            if (refTime != null) {
                ageHours = Math.max(0L, Duration.between(refTime, now).toHours());
            }
            String csv = scan.getScannersCsv() != null ? scan.getScannersCsv() : "";
            coreScanners = csv.contains("Vulnerabilities") && csv.contains("Misconfigurations")
                    && csv.contains("Secrets") && csv.contains("SBOM");

            if (scan.getLifecycleState() == ScanLifecycleState.FAILED
                    || scan.getLifecycleState() == ScanLifecycleState.CANCELLED
                    || scan.getLifecycleState() == ScanLifecycleState.TIMED_OUT) {
                freshness = EvidenceFreshnessState.FAILED;
                freshnessReason = "Scan ended in non-passing terminal state: " + scan.getLifecycleState();
            } else if (scan.getLifecycleState() != ScanLifecycleState.COMPLETED) {
                freshness = EvidenceFreshnessState.INCOMPLETE;
                freshnessReason = "Scan is not yet completed (state=" + scan.getLifecycleState() + ").";
            } else if (expectedSourceChecksum != null && !expectedSourceChecksum.isBlank()
                    && source != null && source.getSha256Digest() != null
                    && !expectedSourceChecksum.equalsIgnoreCase(source.getSha256Digest())) {
                freshness = EvidenceFreshnessState.INCOMPATIBLE;
                freshnessReason = "Candidate source checksum does not match scanned source checksum.";
            } else if (ageHours != null && maxScanAgeHours > 0 && ageHours > maxScanAgeHours) {
                freshness = EvidenceFreshnessState.STALE;
                freshnessReason = "Scan age (" + ageHours + "h) exceeds maximum allowed window (" + maxScanAgeHours + "h).";
            } else if (!coreScanners) {
                freshness = EvidenceFreshnessState.INCOMPLETE;
                freshnessReason = "Scan did not include all four core analyzers (Vulnerabilities, Misconfigurations, Secrets, SBOM).";
            }
        }

        if (scan == null || scan.getLifecycleState() != ScanLifecycleState.COMPLETED) {
            return new CollectedEvidence(
                    organizationId, projectId, environment, now, scan, source, expectedSourceChecksum,
                    freshness, freshnessReason, ageHours, coreScanners,
                    List.of(), List.of(), Map.of(), Map.of(), false, false,
                    null, List.of(), null, null, null, Map.of(), null,
                    null, List.of(), List.of(), List.of(), List.of(), List.of()
            );
        }

        // Deduplicated findings bounded strictly to this scan
        List<Finding> allFindings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projectId, scan.getId());
        List<Finding> active = new ArrayList<>();
        Set<String> seenFp = new LinkedHashSet<>();
        Set<String> cves = new LinkedHashSet<>();
        for (Finding f : allFindings) {
            if (f.getStatus() == FindingStatus.FALSE_POSITIVE
                    || f.getStatus() == FindingStatus.ACCEPTED
                    || f.getStatus() == FindingStatus.RESOLVED) {
                continue;
            }
            String key = f.getFingerprint() != null ? f.getFingerprint() : f.getId().toString();
            if (seenFp.add(key)) {
                active.add(f);
            }
            if (f.getCve() != null && !f.getCve().isBlank()) {
                cves.add(f.getCve().trim().toUpperCase(Locale.ROOT));
            }
        }

        Map<String, List<VulnerabilityMetadataEntity>> metaByCve = new HashMap<>();
        Map<String, KevCatalogEntryEntity> kevByCve = new HashMap<>();
        if (!cves.isEmpty()) {
            for (var m : metadataRepository.findAllByCveIdIn(cves)) {
                metaByCve.computeIfAbsent(m.getCveId().toUpperCase(Locale.ROOT), k -> new ArrayList<>()).add(m);
            }
            for (var k : kevRepository.findAllByCveIdIn(cves)) {
                kevByCve.put(k.getCveId().toUpperCase(Locale.ROOT), k);
            }
        }

        boolean kevPopulated = false;
        boolean epssPopulated = false;
        for (IntelligenceProviderStatusEntity ps : providerStatusRepository.findAllByOrderByProviderKeyAsc()) {
            if ("CISA_KEV".equalsIgnoreCase(ps.getProviderKey()) && ps.getLastSyncSucceededAt() != null) kevPopulated = true;
            if ("FIRST_EPSS".equalsIgnoreCase(ps.getProviderKey()) && ps.getLastSyncSucceededAt() != null) epssPopulated = true;
        }
        if (!kevByCve.isEmpty()) kevPopulated = true;
        for (var list : metaByCve.values()) {
            if (list.stream().anyMatch(m -> m.getEpssScore() != null)) epssPopulated = true;
        }

        SbomArtifact sbomArtifact = sbomArtifactRepository.findByScanIdAndOrganizationId(scan.getId(), organizationId).orElse(null);
        List<SbomComponent> sbomComponents = sbomComponentRepository.findAllByScanIdOrderByNameAsc(scan.getId());
        DependencyGraphDto depGraph = null;
        try {
            depGraph = dependencyGraphService.buildGraph(organizationId, projectId, null, false, null, 250);
        } catch (Exception ignored) {
        }

        RiskEvaluationRunEntity riskRun = riskRunRepository.findFirstByScanIdAndOrganizationIdOrderByCreatedAtDesc(scan.getId(), organizationId).orElse(null);
        ProjectRiskSummaryEntity riskSummary = riskRun != null
                ? riskSummaryRepository.findByRunIdAndOrganizationId(riskRun.getId(), organizationId).orElse(null)
                : null;
        Map<UUID, FindingRiskAssessmentEntity> riskByFinding = new HashMap<>();
        if (riskRun != null) {
            for (var a : findingRiskRepository.findAllByRunIdOrderByContextualRiskScoreDesc(riskRun.getId())) {
                riskByFinding.put(a.getFindingId(), a);
            }
        }
        AssetContextEntity assetCtx = assetContextService.findRaw(organizationId, projectId);

        SecurityGraphSnapshotEntity snap = graphSnapshotRepository.findFirstByScanIdAndOrganizationIdOrderByGeneratedAtDesc(scan.getId(), organizationId).orElse(null);
        List<PotentialSecurityPathEntity> paths = snap != null ? graphPathRepository.findAllBySnapshotId(snap.getId()) : List.of();
        List<PathRiskAssessmentEntity> pathAssessments = snap != null ? pathAssessmentRepository.findAllBySnapshotIdOrderByPriorityScoreDesc(snap.getId()) : List.of();
        List<SecurityGraphNodeEntity> nodes = snap != null ? graphNodeRepository.findAllBySnapshotIdOrderByNodeTypeAscDisplayLabelAsc(snap.getId()) : List.of();
        List<SecurityGraphEdgeEntity> edges = snap != null ? graphEdgeRepository.findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(snap.getId()) : List.of();
        List<RemediationVerificationRunEntity> verRuns = verificationRepository.findAllByProjectIdAndOrganizationIdOrderByVerifiedAtDesc(projectId, organizationId);

        return new CollectedEvidence(
                organizationId, projectId, environment, now, scan, source, expectedSourceChecksum,
                freshness, freshnessReason, ageHours, coreScanners, allFindings, active,
                metaByCve, kevByCve, kevPopulated, epssPopulated,
                sbomArtifact, sbomComponents, depGraph, riskRun, riskSummary, riskByFinding, assetCtx,
                snap, paths, pathAssessments, nodes, edges, verRuns
        );
    }
}

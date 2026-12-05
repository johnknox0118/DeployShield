package com.deployshield.remediation;

import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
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
import com.deployshield.risk.AssetContextEntity;
import com.deployshield.risk.AssetContextService;
import com.deployshield.risk.DeploymentEvidenceEntity;
import com.deployshield.risk.DeploymentEvidenceRepository;
import com.deployshield.risk.FindingContextCorrelationEntity;
import com.deployshield.risk.FindingContextCorrelationRepository;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import com.deployshield.risk.FindingRiskAssessmentRepository;
import com.deployshield.risk.ProjectRiskSummaryEntity;
import com.deployshield.risk.ProjectRiskSummaryRepository;
import com.deployshield.risk.RiskDtos;
import com.deployshield.risk.RiskEvaluationRunEntity;
import com.deployshield.risk.RiskEvaluationRunRepository;
import com.deployshield.risk.RiskProfileService;
import com.deployshield.sbom.DependencyGraphDto;
import com.deployshield.sbom.DependencyGraphService;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Loads an immutable read-only snapshot of baseline scan findings, DCRS configuration,
 * deployment evidence, intelligence cache, and Phase 6 security graph without mutating any persisted baseline records.
 */
@Component
public class SimulationContextBuilder {

    public record ImmutableBaselineContext(
            UUID organizationId,
            UUID projectId,
            Scan baselineScan,
            boolean staleBaseline,
            RiskEvaluationRunEntity riskRun,
            ProjectRiskSummaryEntity riskSummary,
            RiskDtos.ParsedProfileConfig profile,
            List<Finding> findings,
            Map<UUID, FindingRiskAssessmentEntity> assessmentsByFinding,
            List<DeploymentEvidenceEntity> evidence,
            Map<UUID, List<FindingContextCorrelationEntity>> correlationsByFinding,
            Map<String, List<VulnerabilityMetadataEntity>> metadataByCve,
            Map<String, KevCatalogEntryEntity> kevByCve,
            IntelligenceProviderStatusEntity kevProvider,
            IntelligenceProviderStatusEntity epssProvider,
            AssetContextEntity assetContext,
            DependencyGraphDto dependencyGraph,
            SecurityGraphSnapshotEntity graphSnapshot,
            List<SecurityGraphNodeEntity> graphNodes,
            List<SecurityGraphEdgeEntity> graphEdges
    ) {
    }

    private final ScanRepository scanRepository;
    private final FindingRepository findingRepository;
    private final RiskEvaluationRunRepository riskRunRepository;
    private final ProjectRiskSummaryRepository riskSummaryRepository;
    private final FindingRiskAssessmentRepository findingRiskRepository;
    private final DeploymentEvidenceRepository evidenceRepository;
    private final FindingContextCorrelationRepository correlationRepository;
    private final VulnerabilityMetadataRepository metadataRepository;
    private final KevCatalogEntryRepository kevRepository;
    private final IntelligenceProviderStatusRepository providerStatusRepository;
    private final RiskProfileService profileService;
    private final AssetContextService assetContextService;
    private final DependencyGraphService dependencyGraphService;
    private final SecurityGraphSnapshotRepository snapshotRepository;
    private final SecurityGraphNodeRepository graphNodeRepository;
    private final SecurityGraphEdgeRepository graphEdgeRepository;

    public SimulationContextBuilder(
            ScanRepository scanRepository,
            FindingRepository findingRepository,
            RiskEvaluationRunRepository riskRunRepository,
            ProjectRiskSummaryRepository riskSummaryRepository,
            FindingRiskAssessmentRepository findingRiskRepository,
            DeploymentEvidenceRepository evidenceRepository,
            FindingContextCorrelationRepository correlationRepository,
            VulnerabilityMetadataRepository metadataRepository,
            KevCatalogEntryRepository kevRepository,
            IntelligenceProviderStatusRepository providerStatusRepository,
            RiskProfileService profileService,
            AssetContextService assetContextService,
            DependencyGraphService dependencyGraphService,
            SecurityGraphSnapshotRepository snapshotRepository,
            SecurityGraphNodeRepository graphNodeRepository,
            SecurityGraphEdgeRepository graphEdgeRepository
    ) {
        this.scanRepository = scanRepository;
        this.findingRepository = findingRepository;
        this.riskRunRepository = riskRunRepository;
        this.riskSummaryRepository = riskSummaryRepository;
        this.findingRiskRepository = findingRiskRepository;
        this.evidenceRepository = evidenceRepository;
        this.correlationRepository = correlationRepository;
        this.metadataRepository = metadataRepository;
        this.kevRepository = kevRepository;
        this.providerStatusRepository = providerStatusRepository;
        this.profileService = profileService;
        this.assetContextService = assetContextService;
        this.dependencyGraphService = dependencyGraphService;
        this.snapshotRepository = snapshotRepository;
        this.graphNodeRepository = graphNodeRepository;
        this.graphEdgeRepository = graphEdgeRepository;
    }

    public ImmutableBaselineContext build(UUID organizationId, UUID projectId, UUID requestedBaselineScanId) {
        List<Scan> scans = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(projectId, organizationId);
        Scan latestCompleted = scans.stream()
                .filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED)
                .findFirst()
                .orElse(null);

        Scan baselineScan;
        if (requestedBaselineScanId != null) {
            baselineScan = scans.stream()
                    .filter(s -> s.getId().equals(requestedBaselineScanId)
                            && s.getLifecycleState() != ScanLifecycleState.FAILED
                            && s.getLifecycleState() != ScanLifecycleState.CANCELLED
                            && s.getLifecycleState() != ScanLifecycleState.TIMED_OUT)
                    .findFirst()
                    .orElseThrow(() -> new ResourceNotFoundException("Baseline scan not found in project."));
        } else {
            if (latestCompleted == null) {
                throw new ResourceNotFoundException("No completed scan available as baseline for simulation.");
            }
            baselineScan = latestCompleted;
        }

        boolean stale = latestCompleted != null && !latestCompleted.getId().equals(baselineScan.getId());

        RiskEvaluationRunEntity riskRun = riskRunRepository
                .findFirstByScanIdAndOrganizationIdOrderByCreatedAtDesc(baselineScan.getId(), organizationId)
                .orElse(null);
        ProjectRiskSummaryEntity riskSummary = riskRun != null
                ? riskSummaryRepository.findByRunIdAndOrganizationId(riskRun.getId(), organizationId).orElse(null)
                : null;
        Map<UUID, FindingRiskAssessmentEntity> assessments = new HashMap<>();
        if (riskRun != null) {
            for (var a : findingRiskRepository.findAllByRunIdOrderByContextualRiskScoreDesc(riskRun.getId())) {
                assessments.put(a.getFindingId(), a);
            }
        }

        RiskDtos.ParsedProfileConfig profile = profileService.resolveActiveProfile(organizationId, null);
        List<Finding> findings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projectId, baselineScan.getId());
        List<DeploymentEvidenceEntity> evidence = evidenceRepository.findAllByScanIdOrderByFilePathAscLineStartAsc(baselineScan.getId());
        List<FindingContextCorrelationEntity> correlations = correlationRepository.findAllByScanId(baselineScan.getId());
        Map<UUID, List<FindingContextCorrelationEntity>> corrByFinding = new HashMap<>();
        for (var c : correlations) {
            corrByFinding.computeIfAbsent(c.getFindingId(), k -> new ArrayList<>()).add(c);
        }

        Set<String> cves = new LinkedHashSet<>();
        for (Finding f : findings) {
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

        IntelligenceProviderStatusEntity kevProvider = null;
        IntelligenceProviderStatusEntity epssProvider = null;
        for (var p : providerStatusRepository.findAllByOrderByProviderKeyAsc()) {
            if ("CISA_KEV".equalsIgnoreCase(p.getProviderKey())) kevProvider = p;
            if ("FIRST_EPSS".equalsIgnoreCase(p.getProviderKey())) epssProvider = p;
        }

        AssetContextEntity assetContext = assetContextService.findRaw(organizationId, projectId);
        DependencyGraphDto depGraph = dependencyGraphService.buildGraph(organizationId, projectId, null, false, null, 200);

        SecurityGraphSnapshotEntity snap = snapshotRepository
                .findFirstByScanIdAndOrganizationIdOrderByGeneratedAtDesc(baselineScan.getId(), organizationId)
                .orElse(null);
        List<SecurityGraphNodeEntity> nodes = snap != null
                ? graphNodeRepository.findAllBySnapshotIdOrderByNodeTypeAscDisplayLabelAsc(snap.getId())
                : List.of();
        List<SecurityGraphEdgeEntity> edges = snap != null
                ? graphEdgeRepository.findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(snap.getId())
                : List.of();

        return new ImmutableBaselineContext(
                organizationId, projectId, baselineScan, stale, riskRun, riskSummary, profile,
                findings, assessments, evidence, corrByFinding, metaByCve, kevByCve,
                kevProvider, epssProvider, assetContext, depGraph, snap, nodes, edges
        );
    }
}

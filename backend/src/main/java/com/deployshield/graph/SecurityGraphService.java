package com.deployshield.graph;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.ProjectSourceRepository;
import com.deployshield.risk.AssetContextEntity;
import com.deployshield.risk.AssetContextService;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import com.deployshield.risk.FindingRiskAssessmentRepository;
import com.deployshield.risk.RiskEvaluationRunEntity;
import com.deployshield.risk.RiskEvaluationRunRepository;
import com.deployshield.sbom.ComponentVulnerabilityEntity;
import com.deployshield.sbom.ComponentVulnerabilityRepository;
import com.deployshield.sbom.DependencyGraphService;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.sbom.SbomComponentRepository;
import com.deployshield.sbom.SbomDependencyEdgeEntity;
import com.deployshield.sbom.SbomDependencyEdgeRepository;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Orchestrates immutable Phase 6 security graph generation, concurrency locking, snapshot retrieval,
 * bounded subgraph projection, node/edge/path drill-down, and legacy /graph endpoint compatibility.
 */
@Service
public class SecurityGraphService {

    private final ProjectRepository projectRepository;
    private final ProjectSourceRepository projectSourceRepository;
    private final ScanRepository scanRepository;
    private final FindingRepository findingRepository;
    private final SbomComponentRepository sbomComponentRepository;
    private final SbomDependencyEdgeRepository sbomEdgeRepository;
    private final ComponentVulnerabilityRepository compVulnRepository;
    private final RiskEvaluationRunRepository riskRunRepository;
    private final FindingRiskAssessmentRepository riskAssessmentRepository;
    private final AssetContextService assetContextService;
    private final DependencyGraphService dependencyGraphService;
    private final GraphTopologyExtractor topologyExtractor;
    private final SecurityGraphBuilder graphBuilder;
    private final PotentialPathAnalysisService pathAnalysisService;
    private final GraphValidationService validationService;
    private final GraphGenerationRunRepository runRepository;
    private final SecurityGraphSnapshotRepository snapshotRepository;
    private final SecurityGraphNodeRepository nodeRepository;
    private final SecurityGraphEdgeRepository edgeRepository;
    private final SecurityGraphEvidenceRepository evidenceRepository;
    private final PotentialSecurityPathRepository pathRepository;
    private final PotentialSecurityPathStepRepository stepRepository;
    private final PathRiskAssessmentRepository pathRiskRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final ConcurrentHashMap<UUID, Boolean> activeProjectGenerations = new ConcurrentHashMap<>();

    public SecurityGraphService(
            ProjectRepository projectRepository,
            ProjectSourceRepository projectSourceRepository,
            ScanRepository scanRepository,
            FindingRepository findingRepository,
            SbomComponentRepository sbomComponentRepository,
            SbomDependencyEdgeRepository sbomEdgeRepository,
            ComponentVulnerabilityRepository compVulnRepository,
            RiskEvaluationRunRepository riskRunRepository,
            FindingRiskAssessmentRepository riskAssessmentRepository,
            AssetContextService assetContextService,
            DependencyGraphService dependencyGraphService,
            GraphTopologyExtractor topologyExtractor,
            SecurityGraphBuilder graphBuilder,
            PotentialPathAnalysisService pathAnalysisService,
            GraphValidationService validationService,
            GraphGenerationRunRepository runRepository,
            SecurityGraphSnapshotRepository snapshotRepository,
            SecurityGraphNodeRepository nodeRepository,
            SecurityGraphEdgeRepository edgeRepository,
            SecurityGraphEvidenceRepository evidenceRepository,
            PotentialSecurityPathRepository pathRepository,
            PotentialSecurityPathStepRepository stepRepository,
            PathRiskAssessmentRepository pathRiskRepository,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.projectRepository = projectRepository;
        this.projectSourceRepository = projectSourceRepository;
        this.scanRepository = scanRepository;
        this.findingRepository = findingRepository;
        this.sbomComponentRepository = sbomComponentRepository;
        this.sbomEdgeRepository = sbomEdgeRepository;
        this.compVulnRepository = compVulnRepository;
        this.riskRunRepository = riskRunRepository;
        this.riskAssessmentRepository = riskAssessmentRepository;
        this.assetContextService = assetContextService;
        this.dependencyGraphService = dependencyGraphService;
        this.topologyExtractor = topologyExtractor;
        this.graphBuilder = graphBuilder;
        this.pathAnalysisService = pathAnalysisService;
        this.validationService = validationService;
        this.runRepository = runRepository;
        this.snapshotRepository = snapshotRepository;
        this.nodeRepository = nodeRepository;
        this.edgeRepository = edgeRepository;
        this.evidenceRepository = evidenceRepository;
        this.pathRepository = pathRepository;
        this.stepRepository = stepRepository;
        this.pathRiskRepository = pathRiskRepository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public GraphDtos.SecurityGraphResponseDto generateForScan(
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            UUID sourceId,
            String triggerType,
            String triggeredByEmail
    ) {
        if (activeProjectGenerations.putIfAbsent(projectId, Boolean.TRUE) != null) {
            throw new ConflictException("GRAPH_GENERATION_IN_PROGRESS", "Security graph generation is already running for this project.");
        }
        long startNs = System.nanoTime();
        Instant now = Instant.now();

        try {
            Project project = requireProject(projectId, organizationId);
            ProjectSource source = sourceId != null
                    ? projectSourceRepository.findByIdAndProjectId(sourceId, projectId).orElse(null)
                    : null;
            Scan scan = scanRepository.findByIdAndOrganizationId(scanId, organizationId)
                    .orElseThrow(() -> new ResourceNotFoundException("Scan not found."));

            RiskEvaluationRunEntity riskRun = riskRunRepository
                    .findFirstByScanIdAndOrganizationIdOrderByCreatedAtDesc(scanId, organizationId)
                    .orElse(null);

            Map<UUID, FindingRiskAssessmentEntity> riskByFinding = new HashMap<>();
            if (riskRun != null) {
                for (FindingRiskAssessmentEntity a : riskAssessmentRepository.findAllByRunIdOrderByContextualRiskScoreDesc(riskRun.getId())) {
                    riskByFinding.put(a.getFindingId(), a);
                }
            }

            GraphGenerationRunEntity run = runRepository.save(new GraphGenerationRunEntity(
                    organizationId, projectId, scanId,
                    riskRun != null ? riskRun.getId() : null,
                    normalizeTrigger(triggerType),
                    "RUNNING",
                    triggeredByEmail,
                    GraphEdgeFactory.GRAPH_ALGORITHM_VERSION
            ));

            UUID snapshotId = UUID.randomUUID();
            GraphTopologyExtractor.ExtractedTopology topology = topologyExtractor.extract(organizationId, projectId, sourceId);
            AssetContextEntity assetContext = assetContextService.findRaw(organizationId, projectId);
            List<SbomComponent> components = sbomComponentRepository.findAllByScanIdOrderByNameAsc(scanId);
            List<SbomDependencyEdgeEntity> sbomEdges = sbomEdgeRepository.findAllByScanId(scanId);
            List<ComponentVulnerabilityEntity> compVulns = compVulnRepository.findAllByScanId(scanId);
            List<Finding> findings = findingRepository.findAllByProjectIdAndScanIdOrderByCreatedAtAsc(projectId, scanId);
            var depGraph = dependencyGraphService.buildGraph(organizationId, projectId, project.getName(), false, null, 500);

            SecurityGraphBuilder.BuiltGraph built = graphBuilder.build(
                    snapshotId, project, source, scan, topology, assetContext,
                    components, sbomEdges, compVulns, findings, riskByFinding, now
            );

            String assetCritTier = assetContext != null ? assetContext.getBusinessCriticality() : null;
            PotentialPathAnalysisService.AnalyzedPaths analyzedPaths = pathAnalysisService.analyze(
                    snapshotId, organizationId, projectId, scanId, built.nodes(), built.edges(), assetCritTier
            );

            GraphValidationService.ValidationSummary validation = validationService.validate(
                    topology, built.nodes(), built.edges(),
                    assetContext != null && assetContext.getConfiguredAt() != null,
                    depGraph.incompleteGraph(), analyzedPaths.truncated(),
                    built.unresolvedSelectorCount(), built.missingRiskAssessments()
            );

            String srcName = source != null
                    ? (source.getOriginalFilename() != null && !source.getOriginalFilename().isBlank()
                            ? source.getOriginalFilename() : source.getLabel())
                    : null;
            String sourceRev = srcName != null
                    ? (srcName + (source.getSha256Digest() != null ? " @" + source.getSha256Digest().substring(0, 8) : ""))
                    : scanId.toString();

            SecurityGraphSnapshotEntity snapshot = new SecurityGraphSnapshotEntity(
                    run.getId(), organizationId, projectId, scanId,
                    riskRun != null ? riskRun.getId() : null,
                    sourceRev,
                    GraphEdgeFactory.GRAPH_ALGORITHM_VERSION,
                    PathPriorityService.PATH_ALGORITHM_VERSION,
                    validation.completenessStatus(),
                    validation.evidenceCoveragePercent(),
                    built.nodes().size(),
                    built.edges().size(),
                    analyzedPaths.paths().size(),
                    validation.ambiguousEdgeCount(),
                    analyzedPaths.truncated(),
                    toJson(validation.missingContextReasons()),
                    null,
                    now
            );
            snapshot.setId(snapshotId);
            snapshot = snapshotRepository.save(snapshot);

            if (!built.nodes().isEmpty()) nodeRepository.saveAll(built.nodes());
            if (!built.edges().isEmpty()) edgeRepository.saveAll(built.edges());
            if (!built.evidence().isEmpty()) evidenceRepository.saveAll(built.evidence());
            if (!analyzedPaths.paths().isEmpty()) pathRepository.saveAll(analyzedPaths.paths());
            if (!analyzedPaths.steps().isEmpty()) stepRepository.saveAll(analyzedPaths.steps());
            if (!analyzedPaths.assessments().isEmpty()) pathRiskRepository.saveAll(analyzedPaths.assessments());

            long durationMs = Math.max(1L, (System.nanoTime() - startNs) / 1_000_000L);
            run.setStatus(validation.completenessStatus() == GraphCompletenessStatus.COMPLETE_WITHIN_SUPPORTED_SCOPE ? "COMPLETED" : "PARTIAL");
            run.setDurationMs(durationMs);
            runRepository.save(run);

            return assembleGraphResponse(snapshot, run, built.nodes(), built.edges(),
                    analyzedPaths.paths(), analyzedPaths.steps(), analyzedPaths.assessments(), 500);
        } finally {
            activeProjectGenerations.remove(projectId);
        }
    }

    @Transactional
    public GraphDtos.SecurityGraphResponseDto regenerateLatestGraph(
            DeployShieldPrincipal principal,
            UUID projectId,
            String clientIp
    ) {
        Project project = requireProject(projectId, principal.getOrganizationId());
        Scan latestCompleted = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(
                        projectId, principal.getOrganizationId()).stream()
                .filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED)
                .findFirst()
                .orElseThrow(() -> new BadRequestException(
                        "NO_COMPLETED_SCAN", "At least one completed scan is required before generating a security graph."));

        GraphDtos.SecurityGraphResponseDto dto = generateForScan(
                principal.getOrganizationId(),
                projectId,
                latestCompleted.getId(),
                latestCompleted.getSource() != null ? latestCompleted.getSource().getId() : null,
                "MANUAL_REGENERATE",
                principal.getEmail()
        );

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), projectId,
                "SECURITY_GRAPH_REGENERATED", "/api/v1/projects/" + projectId + "/security-graph/regenerate",
                project.getName(), AuditResult.SUCCESS, clientIp,
                Map.of("snapshotId", dto.snapshot().id(), "nodes", dto.totalNodesInSnapshot(), "paths", dto.paths().size())
        );

        return dto;
    }

    @Transactional(readOnly = true)
    public GraphDtos.SecurityGraphResponseDto getLatestProjectGraph(UUID organizationId, UUID projectId, int maxNodes) {
        requireProject(projectId, organizationId);
        SecurityGraphSnapshotEntity snap = snapshotRepository
                .findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(projectId, organizationId)
                .orElse(null);
        if (snap == null) {
            return emptyResponse(projectId, null);
        }
        return loadSnapshotResponse(snap, maxNodes);
    }

    @Transactional(readOnly = true)
    public GraphDtos.SecurityGraphResponseDto getScanGraph(UUID organizationId, UUID scanId, int maxNodes) {
        Scan scan = scanRepository.findByIdAndOrganizationId(scanId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Scan not found."));
        SecurityGraphSnapshotEntity snap = snapshotRepository
                .findFirstByScanIdAndOrganizationIdOrderByGeneratedAtDesc(scanId, organizationId)
                .orElse(null);
        if (snap == null) {
            return emptyResponse(scan.getProject().getId(), scanId);
        }
        return loadSnapshotResponse(snap, maxNodes);
    }

    @Transactional(readOnly = true)
    public GraphDtos.SecurityGraphResponseDto getSnapshotById(UUID organizationId, UUID graphId, int maxNodes) {
        SecurityGraphSnapshotEntity snap = snapshotRepository.findByIdAndOrganizationId(graphId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Security graph snapshot not found."));
        return loadSnapshotResponse(snap, maxNodes);
    }

    @Transactional(readOnly = true)
    public List<GraphDtos.SecurityGraphSnapshotSummaryDto> listProjectSnapshots(UUID organizationId, UUID projectId) {
        requireProject(projectId, organizationId);
        return snapshotRepository.findAllByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(projectId, organizationId).stream()
                .map(s -> toSummaryDto(s, runRepository.findById(s.getRunId()).orElse(null)))
                .toList();
    }

    @Transactional(readOnly = true)
    public GraphDtos.NodeDetailResponseDto getNodeDetail(UUID organizationId, UUID graphId, UUID nodeId) {
        snapshotRepository.findByIdAndOrganizationId(graphId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Security graph snapshot not found."));
        SecurityGraphNodeEntity node = nodeRepository.findByIdAndSnapshotIdAndOrganizationId(nodeId, graphId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Graph node not found."));
        List<SecurityGraphEdgeEntity> allEdges = edgeRepository.findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(graphId);
        List<GraphDtos.SecurityGraphEdgeDto> inc = allEdges.stream()
                .filter(e -> e.getTargetNodeId().equals(nodeId)).map(this::toEdgeDto).toList();
        List<GraphDtos.SecurityGraphEdgeDto> out = allEdges.stream()
                .filter(e -> e.getSourceNodeId().equals(nodeId)).map(this::toEdgeDto).toList();
        List<GraphDtos.GraphEvidenceDto> ev = evidenceRepository.findAllBySnapshotIdAndNodeId(graphId, nodeId).stream()
                .map(this::toEvidenceDto).toList();
        return new GraphDtos.NodeDetailResponseDto(toNodeDto(node), inc, out, ev);
    }

    @Transactional(readOnly = true)
    public GraphDtos.EdgeDetailResponseDto getEdgeDetail(UUID organizationId, UUID graphId, UUID edgeId) {
        snapshotRepository.findByIdAndOrganizationId(graphId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Security graph snapshot not found."));
        SecurityGraphEdgeEntity edge = edgeRepository.findByIdAndSnapshotIdAndOrganizationId(edgeId, graphId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Graph edge not found."));
        SecurityGraphNodeEntity src = nodeRepository.findByIdAndSnapshotIdAndOrganizationId(edge.getSourceNodeId(), graphId, organizationId)
                .orElse(null);
        SecurityGraphNodeEntity tgt = nodeRepository.findByIdAndSnapshotIdAndOrganizationId(edge.getTargetNodeId(), graphId, organizationId)
                .orElse(null);
        List<GraphDtos.GraphEvidenceDto> ev = evidenceRepository.findAllBySnapshotIdAndEdgeId(graphId, edgeId).stream()
                .map(this::toEvidenceDto).toList();
        return new GraphDtos.EdgeDetailResponseDto(toEdgeDto(edge), src != null ? toNodeDto(src) : null, tgt != null ? toNodeDto(tgt) : null, ev);
    }

    @Transactional(readOnly = true)
    public List<GraphDtos.PotentialSecurityPathDto> listPaths(UUID organizationId, UUID graphId, String minTier, int page, int size) {
        snapshotRepository.findByIdAndOrganizationId(graphId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Security graph snapshot not found."));
        List<SecurityGraphNodeEntity> nodes = nodeRepository.findAllBySnapshotIdOrderByNodeTypeAscDisplayLabelAsc(graphId);
        List<SecurityGraphEdgeEntity> edges = edgeRepository.findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(graphId);
        List<PotentialSecurityPathEntity> paths = pathRepository.findAllBySnapshotId(graphId);
        List<UUID> pathIds = paths.stream().map(PotentialSecurityPathEntity::getId).toList();
        List<PotentialSecurityPathStepEntity> steps = pathIds.isEmpty() ? List.of() : stepRepository.findAllByPathIdInOrderByPathIdAscStepOrderAsc(pathIds);
        List<PathRiskAssessmentEntity> assessments = pathRiskRepository.findAllBySnapshotIdOrderByPriorityScoreDesc(graphId);

        List<GraphDtos.PotentialSecurityPathDto> dtos = assemblePaths(nodes, edges, paths, steps, assessments);
        if (minTier != null && !minTier.isBlank()) {
            dtos = dtos.stream().filter(p -> p.priorityTier().equalsIgnoreCase(minTier.trim())).toList();
        }
        int safePage = Math.max(0, page);
        int safeSize = Math.max(1, Math.min(size, 100));
        int from = Math.min(dtos.size(), safePage * safeSize);
        int to = Math.min(dtos.size(), from + safeSize);
        return dtos.subList(from, to);
    }

    @Transactional(readOnly = true)
    public GraphDtos.PotentialSecurityPathDto getPathDetail(UUID organizationId, UUID graphId, UUID pathId) {
        snapshotRepository.findByIdAndOrganizationId(graphId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Security graph snapshot not found."));
        PotentialSecurityPathEntity path = pathRepository.findByIdAndSnapshotIdAndOrganizationId(pathId, graphId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Potential security path not found."));
        List<SecurityGraphNodeEntity> nodes = nodeRepository.findAllBySnapshotIdOrderByNodeTypeAscDisplayLabelAsc(graphId);
        List<SecurityGraphEdgeEntity> edges = edgeRepository.findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(graphId);
        List<PotentialSecurityPathStepEntity> steps = stepRepository.findAllByPathIdOrderByStepOrderAsc(pathId);
        PathRiskAssessmentEntity assessment = pathRiskRepository.findByPathId(pathId).orElse(null);
        return assemblePaths(nodes, edges, List.of(path), steps, assessment != null ? List.of(assessment) : List.of()).get(0);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getLegacyGraphDto(UUID organizationId, UUID projectId) {
        GraphDtos.SecurityGraphResponseDto latest = getLatestProjectGraph(organizationId, projectId, 250);
        List<Map<String, Object>> nodes = new ArrayList<>();
        for (var n : latest.nodes()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", n.id());
            m.put("label", n.label());
            m.put("type", n.legacyType());
            m.put("risk", n.riskLevel().toLowerCase());
            m.put("detail", n.sourceReference() != null ? n.sourceReference() : n.nodeType());
            nodes.add(m);
        }
        List<Map<String, Object>> edges = new ArrayList<>();
        for (var e : latest.edges()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", e.id());
            m.put("source", e.source());
            m.put("target", e.target());
            m.put("type", e.relationshipType().toLowerCase());
            edges.add(m);
        }
        return Map.of("nodes", nodes, "edges", edges);
    }

    private GraphDtos.SecurityGraphResponseDto loadSnapshotResponse(SecurityGraphSnapshotEntity snap, int maxNodes) {
        GraphGenerationRunEntity run = runRepository.findById(snap.getRunId()).orElse(null);
        List<SecurityGraphNodeEntity> nodes = nodeRepository.findAllBySnapshotIdOrderByNodeTypeAscDisplayLabelAsc(snap.getId());
        List<SecurityGraphEdgeEntity> edges = edgeRepository.findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(snap.getId());
        List<PotentialSecurityPathEntity> paths = pathRepository.findAllBySnapshotId(snap.getId());
        List<UUID> pathIds = paths.stream().map(PotentialSecurityPathEntity::getId).toList();
        List<PotentialSecurityPathStepEntity> steps = pathIds.isEmpty() ? List.of() : stepRepository.findAllByPathIdInOrderByPathIdAscStepOrderAsc(pathIds);
        List<PathRiskAssessmentEntity> assessments = pathRiskRepository.findAllBySnapshotIdOrderByPriorityScoreDesc(snap.getId());
        return assembleGraphResponse(snap, run, nodes, edges, paths, steps, assessments, maxNodes);
    }

    private GraphDtos.SecurityGraphResponseDto assembleGraphResponse(
            SecurityGraphSnapshotEntity snap,
            GraphGenerationRunEntity run,
            List<SecurityGraphNodeEntity> allNodes,
            List<SecurityGraphEdgeEntity> allEdges,
            List<PotentialSecurityPathEntity> paths,
            List<PotentialSecurityPathStepEntity> steps,
            List<PathRiskAssessmentEntity> assessments,
            int maxNodes
    ) {
        int limit = Math.max(25, Math.min(maxNodes, 1000));
        boolean truncated = allNodes.size() > limit;
        List<SecurityGraphNodeEntity> slicedNodes = truncated ? allNodes.subList(0, limit) : allNodes;
        Map<UUID, SecurityGraphNodeEntity> keptIds = new HashMap<>();
        for (var n : slicedNodes) keptIds.put(n.getId(), n);

        List<GraphDtos.SecurityGraphEdgeDto> edgeDtos = allEdges.stream()
                .filter(e -> keptIds.containsKey(e.getSourceNodeId()) && keptIds.containsKey(e.getTargetNodeId()))
                .map(this::toEdgeDto)
                .toList();

        List<GraphDtos.SecurityGraphNodeDto> nodeDtos = slicedNodes.stream().map(this::toNodeDto).toList();
        List<GraphDtos.PotentialSecurityPathDto> pathDtos = assemblePaths(allNodes, allEdges, paths, steps, assessments);

        return new GraphDtos.SecurityGraphResponseDto(
                toSummaryDto(snap, run), nodeDtos, edgeDtos, pathDtos,
                truncated, allNodes.size(), allEdges.size()
        );
    }

    private List<GraphDtos.PotentialSecurityPathDto> assemblePaths(
            List<SecurityGraphNodeEntity> nodes,
            List<SecurityGraphEdgeEntity> edges,
            List<PotentialSecurityPathEntity> paths,
            List<PotentialSecurityPathStepEntity> steps,
            List<PathRiskAssessmentEntity> assessments
    ) {
        Map<UUID, SecurityGraphNodeEntity> nodeMap = new HashMap<>();
        for (var n : nodes) nodeMap.put(n.getId(), n);
        Map<UUID, SecurityGraphEdgeEntity> edgeMap = new HashMap<>();
        for (var e : edges) edgeMap.put(e.getId(), e);
        Map<UUID, List<PotentialSecurityPathStepEntity>> stepMap = new HashMap<>();
        for (var st : steps) stepMap.computeIfAbsent(st.getPathId(), k -> new ArrayList<>()).add(st);
        Map<UUID, PathRiskAssessmentEntity> riskMap = new HashMap<>();
        for (var a : assessments) riskMap.put(a.getPathId(), a);

        List<GraphDtos.PotentialSecurityPathDto> result = new ArrayList<>();
        for (PotentialSecurityPathEntity p : paths) {
            PathRiskAssessmentEntity a = riskMap.get(p.getId());
            List<GraphDtos.PathStepDto> stepDtos = stepMap.getOrDefault(p.getId(), List.of()).stream()
                    .map(st -> {
                        var n = nodeMap.get(st.getNodeId());
                        var e = st.getEdgeId() != null ? edgeMap.get(st.getEdgeId()) : null;
                        return new GraphDtos.PathStepDto(
                                st.getStepOrder(),
                                st.getNodeId().toString(),
                                n != null ? n.getDisplayLabel() : st.getNodeId().toString(),
                                n != null ? n.getNodeType().name() : "UNKNOWN_CONTEXT",
                                st.getEdgeId() != null ? st.getEdgeId().toString() : null,
                                e != null ? e.getRelationshipType().name() : null,
                                e != null ? e.getEvidenceCertainty() : null,
                                st.getStepSummary()
                        );
                    })
                    .toList();

            result.add(new GraphDtos.PotentialSecurityPathDto(
                    p.getId().toString(), p.getSnapshotId().toString(),
                    p.getProjectId().toString(), p.getScanId().toString(),
                    p.getTitle(), p.getStartNodeId().toString(), p.getTargetNodeId().toString(),
                    p.getHopCount(),
                    a != null ? a.getPriorityScore() : BigDecimal.ZERO,
                    a != null ? a.getPriorityTier().name() : "INSUFFICIENT_CONTEXT",
                    a != null ? a.getMaxUniqueFindingDcrs() : null,
                    a != null ? a.getUniqueFindingCount() : 0,
                    a != null ? a.getKevFindingCount() : 0,
                    a != null && a.isHasExposureEvidence(),
                    a != null && a.isHasPrivilegeEvidence(),
                    a != null ? a.getAssetCriticalityTier() : null,
                    a != null ? a.getRelationshipCoveragePercent() : BigDecimal.ZERO,
                    p.getOverallCertainty(),
                    parseList(p.getMissingContextJson()),
                    p.getLimitationsNote(),
                    p.getExplanation(),
                    a != null ? a.getPriorityRationale() : "Pending assessment",
                    a != null ? a.getAlgorithmVersion() : PathPriorityService.PATH_ALGORITHM_VERSION,
                    stepDtos
            ));
        }

        result.sort((a, b) -> {
            int cmp = b.priorityScore().compareTo(a.priorityScore());
            if (cmp != 0) return cmp;
            cmp = Integer.compare(b.kevFindingCount(), a.kevFindingCount());
            if (cmp != 0) return cmp;
            return a.id().compareTo(b.id());
        });
        return result;
    }

    private GraphDtos.SecurityGraphSnapshotSummaryDto toSummaryDto(SecurityGraphSnapshotEntity s, GraphGenerationRunEntity run) {
        return new GraphDtos.SecurityGraphSnapshotSummaryDto(
                s.getId().toString(), s.getRunId().toString(), s.getProjectId().toString(), s.getScanId().toString(),
                s.getRiskRunId() != null ? s.getRiskRunId().toString() : null,
                s.getSourceRevision(), run != null ? run.getTriggerType() : "INITIAL_SCAN",
                run != null ? run.getStatus() : "COMPLETED", s.getCompletenessStatus().name(),
                s.getEvidenceCoveragePercent(), s.getNodeCount(), s.getEdgeCount(), s.getPotentialPathCount(),
                s.getAmbiguousEdgeCount(), s.isTruncatedTraversal(), parseList(s.getMissingContextSummaryJson()),
                s.getFailureReason(), s.getAlgorithmVersion(), s.getPathAlgorithmVersion(),
                run != null ? run.getDurationMs() : null, s.getGeneratedAt().toString()
        );
    }

    private GraphDtos.SecurityGraphNodeDto toNodeDto(SecurityGraphNodeEntity n) {
        return new GraphDtos.SecurityGraphNodeDto(
                n.getId().toString(), n.getStableKey(), n.getNodeType().name(), mapLegacyType(n.getNodeType()),
                n.getDisplayLabel(), n.getSourceReference(), n.getEvidenceState().name(), n.getRiskLevel(),
                n.getFindingId() != null ? n.getFindingId().toString() : null,
                n.getAssessmentId() != null ? n.getAssessmentId().toString() : null,
                n.getOriginalSeverity(), n.getContextualRiskScore(), n.getLowerBoundScore(), n.getUpperBoundScore(),
                n.getEvidenceCoveragePercent(), n.getProfileVersionLabel(), n.getDcrsAlgorithmVersion(),
                n.getAssessedAt() != null ? n.getAssessedAt().toString() : null,
                parseMap(n.getMetadataJson())
        );
    }

    private GraphDtos.SecurityGraphEdgeDto toEdgeDto(SecurityGraphEdgeEntity e) {
        return new GraphDtos.SecurityGraphEdgeDto(
                e.getId().toString(), e.getSourceNodeId().toString(), e.getTargetNodeId().toString(),
                e.getRelationshipType().name(), e.isTraversable(), e.getEvidenceReference(),
                e.getEvidenceCertainty(), e.getEvidenceTimestamp().toString(),
                e.getDerivationMethod(), e.getAlgorithmVersion(), e.getExplanation()
        );
    }

    private GraphDtos.GraphEvidenceDto toEvidenceDto(SecurityGraphEvidenceEntity ev) {
        return new GraphDtos.GraphEvidenceDto(
                ev.getId().toString(),
                ev.getNodeId() != null ? ev.getNodeId().toString() : null,
                ev.getEdgeId() != null ? ev.getEdgeId().toString() : null,
                ev.getSourceFile(), ev.getLineStart(), ev.getEvidenceKind(),
                ev.getCertainty(), ev.getSummary(), ev.getRecordedAt().toString()
        );
    }

    private GraphDtos.SecurityGraphResponseDto emptyResponse(UUID projectId, UUID scanId) {
        return new GraphDtos.SecurityGraphResponseDto(
                new GraphDtos.SecurityGraphSnapshotSummaryDto(
                        null, null, projectId.toString(), scanId != null ? scanId.toString() : null,
                        null, null, "NONE", "NONE", GraphCompletenessStatus.INSUFFICIENT_CONTEXT.name(),
                        BigDecimal.ZERO, 0, 0, 0, 0, false,
                        List.of("No completed scan or generated security graph snapshot exists yet for this project."),
                        null, GraphEdgeFactory.GRAPH_ALGORITHM_VERSION, PathPriorityService.PATH_ALGORITHM_VERSION, null, null
                ),
                List.of(), List.of(), List.of(), false, 0, 0
        );
    }

    private static String mapLegacyType(GraphNodeType t) {
        return switch (t) {
            case INGRESS, POTENTIAL_EXPOSURE -> "internet";
            case SERVICE, NETWORK_BOUNDARY -> "service";
            case DEPLOYMENT_WORKLOAD, CONTAINER, CONTAINER_IMAGE -> "container";
            case SOFTWARE_COMPONENT -> "dependency";
            case SECRET_FINDING -> "secret";
            case PRIVILEGE_CONTEXT -> "identity";
            case HOST_RESOURCE -> "database";
            case VULNERABILITY, CONFIGURATION_FINDING -> "finding";
            default -> "file";
        };
    }

    private Project requireProject(UUID projectId, UUID organizationId) {
        return projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
    }

    private static String normalizeTrigger(String raw) {
        if (raw == null || raw.isBlank()) return "INITIAL_SCAN";
        return switch (raw.trim().toUpperCase()) {
            case "INITIAL_SCAN", "MANUAL_REGENERATE", "RISK_REASSESS", "ASSET_CONTEXT_UPDATE" -> raw.trim().toUpperCase();
            case "MANUAL_REASSESS", "INTELLIGENCE_UPDATE" -> "RISK_REASSESS";
            default -> "MANUAL_REGENERATE";
        };
    }

    private String toJson(Object obj) {
        try {
            return objectMapper.writeValueAsString(obj);
        } catch (Exception ex) {
            return "[]";
        }
    }

    private List<String> parseList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }

    private Map<String, Object> parseMap(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception ex) {
            return Map.of();
        }
    }
}

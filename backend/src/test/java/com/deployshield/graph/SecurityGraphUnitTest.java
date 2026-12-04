package com.deployshield.graph;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.deployshield.common.BadRequestException;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import com.deployshield.risk.RiskClassification;
import com.deployshield.risk.RiskEvidenceState;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

class SecurityGraphUnitTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void deduplicatesNodesByStableKeyAndEdgesByCanonicalKeyPreservingHighestRisk() {
        UUID snapId = UUID.randomUUID();
        UUID orgId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();
        GraphNodeFactory nf = new GraphNodeFactory(snapId, orgId, projId, mapper);
        GraphEdgeFactory ef = new GraphEdgeFactory(snapId, orgId, projId);

        SecurityGraphNodeEntity n1 = nf.getOrCreate("k:svc", GraphNodeType.SERVICE, "api", "k8s.yaml",
                RiskEvidenceState.KNOWN, "LOW", Map.of());
        SecurityGraphNodeEntity n2 = nf.getOrCreate("k:svc", GraphNodeType.SERVICE, "api", "k8s.yaml",
                RiskEvidenceState.KNOWN, "CRITICAL", Map.of());
        assertThat(n1).isSameAs(n2);
        assertThat(n1.getRiskLevel()).isEqualTo("CRITICAL");
        assertThat(nf.getNodesByStableKey()).hasSize(1);

        SecurityGraphNodeEntity target = nf.getOrCreate("k:wl", GraphNodeType.DEPLOYMENT_WORKLOAD, "wl", "k8s.yaml",
                RiskEvidenceState.KNOWN, "HIGH", Map.of());
        Instant now = Instant.now();
        SecurityGraphEdgeEntity e1 = ef.addEdge(n1, target, GraphEdgeType.ROUTES_TO, true, "k8s.yaml", "CONFIRMED", now, "M", "exp");
        SecurityGraphEdgeEntity e2 = ef.addEdge(n1, target, GraphEdgeType.ROUTES_TO, true, "k8s.yaml", "CONFIRMED", now, "M", "exp");
        assertThat(e1).isSameAs(e2);
        assertThat(ef.getEdgesByCanonical()).hasSize(1);
    }

    @Test
    void handlesCyclesDeterministicallyAndEnforcesMaxDepthAndPathCountBounds() {
        UUID snapId = UUID.randomUUID();
        UUID orgId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();
        UUID scanId = UUID.randomUUID();
        GraphNodeFactory nf = new GraphNodeFactory(snapId, orgId, projId, mapper);
        GraphEdgeFactory ef = new GraphEdgeFactory(snapId, orgId, projId);
        Instant now = Instant.now();

        SecurityGraphNodeEntity ingress = nf.getOrCreate("ing", GraphNodeType.INGRESS, "ing", "k8s.yaml", RiskEvidenceState.KNOWN, "HIGH", Map.of());
        SecurityGraphNodeEntity a = nf.getOrCreate("wl:a", GraphNodeType.DEPLOYMENT_WORKLOAD, "A", "k8s.yaml", RiskEvidenceState.KNOWN, "MEDIUM", Map.of());
        SecurityGraphNodeEntity b = nf.getOrCreate("wl:b", GraphNodeType.DEPLOYMENT_WORKLOAD, "B", "k8s.yaml", RiskEvidenceState.KNOWN, "MEDIUM", Map.of());
        SecurityGraphNodeEntity c = nf.getOrCreate("wl:c", GraphNodeType.DEPLOYMENT_WORKLOAD, "C", "k8s.yaml", RiskEvidenceState.KNOWN, "MEDIUM", Map.of());
        UUID vulnFid = UUID.randomUUID();
        FindingRiskAssessmentEntity ra = new FindingRiskAssessmentEntity(
                UUID.randomUUID(), orgId, projId, scanId, vulnFid,
                "dcrs-v1.0", "balanced-v1.0", now, now, now,
                "CRITICAL", "VULNERABILITY", new BigDecimal("88.50"), new BigDecimal("82.00"),
                new BigDecimal("94.00"), RiskClassification.CRITICAL, "82.00-94.00",
                new BigDecimal("92.00"), false, true, new BigDecimal("0.750000000"), null,
                "[]", "[]", "[]", "[]", "[]", "Cycle test finding");
        SecurityGraphNodeEntity v = nf.getOrCreateFindingNode(
                "vuln:1", GraphNodeType.VULNERABILITY, "CVE-2026-0001", "pom.xml",
                vulnFid, "CRITICAL", ra, Map.of());

        // Cyclic triangle A -> B -> C -> A should never loop forever
        ef.addEdge(ingress, a, GraphEdgeType.ROUTES_TO, true, "k8s.yaml", "CONFIRMED", now, "K8S", "Ingress->A");
        ef.addEdge(a, b, GraphEdgeType.DEPENDS_ON, true, "compose.yml", "CONFIRMED", now, "COMPOSE", "A->B");
        ef.addEdge(b, c, GraphEdgeType.DEPENDS_ON, true, "compose.yml", "CONFIRMED", now, "COMPOSE", "B->C");
        ef.addEdge(c, a, GraphEdgeType.DEPENDS_ON, true, "compose.yml", "CONFIRMED", now, "COMPOSE", "Cycle C->A");
        ef.addEdge(c, v, GraphEdgeType.AFFECTED_BY, true, "sbom.json", "CONFIRMED", now, "SBOM", "C->V");

        PotentialPathAnalysisService pathService = new PotentialPathAnalysisService(
                new PathPriorityService(), new PathExplanationService(), mapper);
        PotentialPathAnalysisService.AnalyzedPaths analyzed = pathService.analyze(
                snapId, orgId, projId, scanId,
                new ArrayList<>(nf.getNodesByStableKey().values()),
                new ArrayList<>(ef.getEdgesByCanonical().values()),
                "CRITICAL");

        assertThat(analyzed.paths()).isNotEmpty();
        assertThat(analyzed.paths().size()).isLessThanOrEqualTo(PotentialPathAnalysisService.MAX_PATHS);
        assertThat(analyzed.paths()).allSatisfy(p -> assertThat(p.getHopCount()).isLessThanOrEqualTo(PotentialPathAnalysisService.MAX_DEPTH));
    }

    @Test
    void pathPriorityDoesNotDoubleCountMultipleDcrsFindingsAndAbstainsOnMissingPointScore() {
        PathPriorityService svc = new PathPriorityService();
        UUID snapId = UUID.randomUUID();
        UUID orgId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();

        SecurityGraphNodeEntity f1 = new SecurityGraphNodeEntity(
                snapId, orgId, projId, "f1", GraphNodeType.VULNERABILITY, "CVE-2026-1001", "pom.xml",
                RiskEvidenceState.KNOWN, "HIGH", UUID.randomUUID(), UUID.randomUUID(), "HIGH",
                new BigDecimal("74.00"), new BigDecimal("68.00"), new BigDecimal("80.00"),
                new BigDecimal("85.00"), "balanced", "dcrs-v1.0", Instant.now(), "{}");
        f1.setId(UUID.randomUUID());

        SecurityGraphNodeEntity f2 = new SecurityGraphNodeEntity(
                snapId, orgId, projId, "f2", GraphNodeType.VULNERABILITY, "CVE-2026-1002", "pom.xml",
                RiskEvidenceState.KNOWN, "MEDIUM", UUID.randomUUID(), UUID.randomUUID(), "MEDIUM",
                new BigDecimal("52.00"), new BigDecimal("45.00"), new BigDecimal("59.00"),
                new BigDecimal("85.00"), "balanced", "dcrs-v1.0", Instant.now(), "{}");
        f2.setId(UUID.randomUUID());

        SecurityGraphEdgeEntity e1 = new SecurityGraphEdgeEntity(
                snapId, orgId, projId, f1.getId(), f2.getId(), GraphEdgeType.AFFECTED_BY,
                true, "pom.xml", "CONFIRMED", Instant.now(), "SBOM", "sg-v1.0", "Confirmed link", "k1");
        e1.setId(UUID.randomUUID());

        PathPriorityService.PathPriorityOutcome singleOut = svc.evaluatePath("p1", List.of(f1), List.of(e1), "HIGH");
        PathPriorityService.PathPriorityOutcome twoOut = svc.evaluatePath("p2", List.of(f1, f2), List.of(e1), "HIGH");

        // Adding a lower-DCRS finding must NOT inflate the anchored priorityScore beyond 74.00
        assertThat(singleOut.priorityScore()).isEqualByComparingTo("74.00");
        assertThat(twoOut.priorityScore()).isEqualByComparingTo("74.00");
        assertThat(twoOut.priorityTier()).isEqualTo(RiskClassification.HIGH);

        SecurityGraphNodeEntity unknownFinding = new SecurityGraphNodeEntity(
                snapId, orgId, projId, "f3", GraphNodeType.VULNERABILITY, "CVE-2026-9999", "pom.xml",
                RiskEvidenceState.UNKNOWN, "MEDIUM", UUID.randomUUID(), UUID.randomUUID(), "MEDIUM",
                null, new BigDecimal("20.00"), new BigDecimal("60.00"),
                new BigDecimal("15.00"), "balanced", "dcrs-v1.0", Instant.now(), "{}");
        unknownFinding.setId(UUID.randomUUID());

        PathPriorityService.PathPriorityOutcome unknownOut = svc.evaluatePath("p3", List.of(unknownFinding), List.of(e1), "UNKNOWN");
        assertThat(unknownOut.priorityTier()).isEqualTo(RiskClassification.INSUFFICIENT_CONTEXT);
    }

    @Test
    void graphComparisonDetectsAddedRemovedNodesEdgesAndNoLongerIdentifiedPaths() {
        SecurityGraphSnapshotRepository snapRepo = mock(SecurityGraphSnapshotRepository.class);
        GraphGenerationRunRepository runRepo = mock(GraphGenerationRunRepository.class);
        SecurityGraphNodeRepository nodeRepo = mock(SecurityGraphNodeRepository.class);
        SecurityGraphEdgeRepository edgeRepo = mock(SecurityGraphEdgeRepository.class);
        PotentialSecurityPathRepository pathRepo = mock(PotentialSecurityPathRepository.class);
        PathRiskAssessmentRepository pathRiskRepo = mock(PathRiskAssessmentRepository.class);

        UUID orgId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();
        UUID baseId = UUID.randomUUID();
        UUID tgtId = UUID.randomUUID();

        SecurityGraphSnapshotEntity baseSnap = new SecurityGraphSnapshotEntity(
                UUID.randomUUID(), orgId, projId, UUID.randomUUID(), null, "rev1",
                "sg-v1.0", "pp-v1.0", GraphCompletenessStatus.COMPLETE_WITHIN_SUPPORTED_SCOPE,
                new BigDecimal("90.00"), 2, 1, 1, 0, false, "[]", null, Instant.now());
        baseSnap.setId(baseId);

        SecurityGraphSnapshotEntity tgtSnap = new SecurityGraphSnapshotEntity(
                UUID.randomUUID(), orgId, projId, UUID.randomUUID(), null, "rev2",
                "sg-v1.0", "pp-v1.0", GraphCompletenessStatus.PARTIAL,
                new BigDecimal("60.00"), 2, 1, 0, 1, false, "[\"Incomplete SBOM\"]", null, Instant.now());
        tgtSnap.setId(tgtId);

        when(snapRepo.findByIdAndOrganizationId(baseId, orgId)).thenReturn(Optional.of(baseSnap));
        when(snapRepo.findByIdAndOrganizationId(tgtId, orgId)).thenReturn(Optional.of(tgtSnap));
        when(runRepo.findById(baseSnap.getRunId())).thenReturn(Optional.empty());
        when(runRepo.findById(tgtSnap.getRunId())).thenReturn(Optional.empty());

        SecurityGraphNodeEntity b1 = new SecurityGraphNodeEntity(baseId, orgId, projId, "k:shared", GraphNodeType.SERVICE, "api", "k8s.yaml",
                RiskEvidenceState.KNOWN, "HIGH", null, null, null, null, null, null, null, null, null, null, "{}");
        b1.setId(UUID.randomUUID());
        SecurityGraphNodeEntity bOld = new SecurityGraphNodeEntity(baseId, orgId, projId, "k:removed", GraphNodeType.VULNERABILITY, "CVE-OLD", "pom.xml",
                RiskEvidenceState.KNOWN, "CRITICAL", null, null, null, new BigDecimal("88.00"), null, null, null, null, null, null, "{}");
        bOld.setId(UUID.randomUUID());

        SecurityGraphNodeEntity t1 = new SecurityGraphNodeEntity(tgtId, orgId, projId, "k:shared", GraphNodeType.SERVICE, "api", "k8s.yaml",
                RiskEvidenceState.KNOWN, "LOW", null, null, null, null, null, null, null, null, null, null, "{}");
        t1.setId(UUID.randomUUID());
        SecurityGraphNodeEntity tNew = new SecurityGraphNodeEntity(tgtId, orgId, projId, "k:added", GraphNodeType.SECRET_FINDING, "Secret [REDACTED]", ".env",
                RiskEvidenceState.KNOWN, "HIGH", null, null, null, null, null, null, null, null, null, null, "{}");
        tNew.setId(UUID.randomUUID());

        when(nodeRepo.findAllBySnapshotIdOrderByNodeTypeAscDisplayLabelAsc(baseId)).thenReturn(List.of(b1, bOld));
        when(nodeRepo.findAllBySnapshotIdOrderByNodeTypeAscDisplayLabelAsc(tgtId)).thenReturn(List.of(t1, tNew));
        when(edgeRepo.findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(baseId)).thenReturn(List.of());
        when(edgeRepo.findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(tgtId)).thenReturn(List.of());

        PotentialSecurityPathEntity oldPath = new PotentialSecurityPathEntity(
                baseId, orgId, projId, baseSnap.getScanId(), "canon-1", "Ingress -> CVE-OLD",
                b1.getId(), bOld.getId(), 2, "CONFIRMED", "[]", "note", "exp");
        oldPath.setId(UUID.randomUUID());
        when(pathRepo.findAllBySnapshotId(baseId)).thenReturn(List.of(oldPath));
        when(pathRepo.findAllBySnapshotId(tgtId)).thenReturn(List.of());
        when(pathRiskRepo.findAllBySnapshotIdOrderByPriorityScoreDesc(baseId)).thenReturn(List.of());
        when(pathRiskRepo.findAllBySnapshotIdOrderByPriorityScoreDesc(tgtId)).thenReturn(List.of());

        GraphComparisonService cmpService = new GraphComparisonService(
                snapRepo, runRepo, nodeRepo, edgeRepo, pathRepo, pathRiskRepo);

        assertThatThrownBy(() -> cmpService.compare(orgId, projId, baseId, baseId))
                .isInstanceOf(BadRequestException.class);

        GraphDtos.GraphComparisonDto diff = cmpService.compare(orgId, projId, baseId, tgtId);
        assertThat(diff.comparisonWarning()).isTrue();
        assertThat(diff.addedNodesCount()).isEqualTo(1);
        assertThat(diff.removedNodesCount()).isEqualTo(1);
        assertThat(diff.changedNodesCount()).isEqualTo(1);
        assertThat(diff.removedPathsCount()).isEqualTo(1);
        assertThat(diff.pathChanges()).anySatisfy(p -> assertThat(p.changeType()).isEqualTo("NO_LONGER_IDENTIFIED"));
    }
}

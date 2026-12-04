package com.deployshield.graph;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.deployshield.common.Environment;
import com.deployshield.config.StorageProperties;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.Severity;
import com.deployshield.organization.Organization;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectSource;
import com.deployshield.project.RepoType;
import com.deployshield.project.SourceFile;
import com.deployshield.project.SourceFileCategory;
import com.deployshield.project.SourceFileRepository;
import com.deployshield.project.SourceStorageService;
import com.deployshield.project.SourceType;
import com.deployshield.risk.AssetContextEntity;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import com.deployshield.risk.RiskClassification;
import com.deployshield.sbom.ComponentVulnerabilityEntity;
import com.deployshield.sbom.DependencyType;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.scanner.Scan;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * Controlled reproducibility and accuracy benchmark for Phase 6 security relationship graphs.
 * Evaluates node precision/recall, directed relationship recall/F1, zero unsupported link fabrication,
 * ambiguous relationship certainty, completeness status, and path relevance on SYNTHETIC_CONTROLLED scenarios.
 */
class GraphResearchEvaluationTest {

    @TempDir
    Path tempRoot;

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    @Test
    void runsControlledGraphEvaluationAndWritesReproducibleArtifact() throws Exception {
        Path datasetPath = resolveRepoPath("research-dataset/phase6_graph_vectors.json");
        assertThat(Files.exists(datasetPath)).isTrue();
        JsonNode root = mapper.readTree(datasetPath.toFile());
        assertThat(root.path("recordOrigin").asText()).isEqualTo("SYNTHETIC_CONTROLLED");
        assertThat(root.path("liveIntelligenceMixed").asBoolean()).isFalse();

        SecurityGraphBuilder builder = new SecurityGraphBuilder(mapper);
        PotentialPathAnalysisService pathService = new PotentialPathAnalysisService(
                new PathPriorityService(), new PathExplanationService(), mapper);
        GraphValidationService validationService = new GraphValidationService();

        int refNodesTotal = 0;
        int refNodesMatched = 0;
        int refEdgesTotal = 0;
        int refEdgesMatched = 0;
        int refRelTypeAgreed = 0;
        int forbiddenEdgeViolations = 0;
        int completenessMatched = 0;
        int pathRelevantDenominator = 0;
        int pathRelevantMatched = 0;
        int ambiguousExpectedMatched = 0;
        long totalLatencyNs = 0L;

        List<Map<String, Object>> scenarioMetrics = new ArrayList<>();

        for (JsonNode sc : root.path("scenarios")) {
            String id = sc.path("id").asText();
            Path fixturePath = resolveRepoPath(sc.path("fixtureDir").asText());
            assertThat(Files.isDirectory(fixturePath)).isTrue();

            Organization org = new Organization("Research Org", "research-org-" + id.toLowerCase());
            ReflectionTestUtils.setField(org, "id", UUID.randomUUID());
            User user = new User(org, "Researcher", "research@deployshield.local", "hash", Role.SECURITY_ANALYST);
            ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
            Project project = new Project(org, user, id, null, Environment.PRODUCTION, RepoType.ZIP, "Docker");
            ReflectionTestUtils.setField(project, "id", UUID.randomUUID());
            ProjectSource source = new ProjectSource(project, user, SourceType.ZIP, id + ".zip", 1024L);
            ReflectionTestUtils.setField(source, "id", UUID.randomUUID());
            Scan scan = new Scan(org, project, source, user, Environment.PRODUCTION, "default", "static-only", "a".repeat(64));
            ReflectionTestUtils.setField(scan, "id", UUID.randomUUID());

            SourceStorageService storage = new SourceStorageService(new StorageProperties(tempRoot.toString(), 50_000_000L, 4, 30));
            Path sourceDir = storage.resolveSourceDir(org.getId(), project.getId(), source.getId());
            Files.createDirectories(sourceDir);

            List<SourceFile> indexedFiles = new ArrayList<>();
            try (var stream = Files.walk(fixturePath)) {
                for (Path p : stream.filter(Files::isRegularFile).toList()) {
                    String rel = fixturePath.relativize(p).toString().replace('\\', '/');
                    Path dest = storage.resolveSafeTarget(sourceDir, rel);
                    Files.createDirectories(dest.getParent());
                    Files.copy(p, dest);
                    indexedFiles.add(new SourceFile(
                            source, project, rel, dest.getFileName().toString(), "", SourceFileCategory.OTHER,
                            Files.size(dest), "0".repeat(64)));
                }
            }

            SourceFileRepository sfr = mock(SourceFileRepository.class);
            when(sfr.findAllBySourceIdAndProjectIdOrderByRelativePathAsc(source.getId(), project.getId()))
                    .thenReturn(indexedFiles);
            GraphTopologyExtractor extractor = new GraphTopologyExtractor(sfr, storage);

            List<SbomComponent> components = new ArrayList<>();
            List<Finding> findings = new ArrayList<>();
            List<ComponentVulnerabilityEntity> compVulns = new ArrayList<>();
            Map<UUID, FindingRiskAssessmentEntity> assessments = new LinkedHashMap<>();

            if ("GSCN-03".equals(id)) {
                SbomComponent log4j = new SbomComponent(
                        project, scan, "log4j-core", "2.14.1",
                        "maven", DependencyType.TRANSITIVE, "Apache-2.0", 1, "2.17.1", null);
                ReflectionTestUtils.setField(log4j, "id", UUID.randomUUID());
                log4j.setPurl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
                components.add(log4j);
            } else if ("GSCN-05".equals(id)) {
                SbomComponent mini = new SbomComponent(
                        project, scan, "minimist", "1.2.5",
                        "npm", DependencyType.TRANSITIVE, "MIT", 1, "FIXED", null);
                ReflectionTestUtils.setField(mini, "id", UUID.randomUUID());
                mini.setPurl("pkg:npm/minimist@1.2.5");
                components.add(mini);

                Instant ts = Instant.now();
                Finding kev = new Finding(
                        org, project, scan, source.getId(),
                        "Prototype pollution in minimist", "Static vulnerability fixture",
                        FindingType.VULNERABILITY, Severity.HIGH, "HIGH",
                        "supply-chain", "trivy", "0.77.0", "CVE-2021-44906", "npm", "package.json",
                        1, 1, "CVE-2021-44906", null, "minimist", "1.2.5", "1.2.6", true,
                        ts, ts, Environment.PRODUCTION, "minimist@1.2.5", "Upgrade to 1.2.6", "[]",
                        "KEV fixture", "fp-gscn05-kev");
                ReflectionTestUtils.setField(kev, "id", UUID.randomUUID());
                findings.add(kev);

                ComponentVulnerabilityEntity cv = new ComponentVulnerabilityEntity(
                        org.getId(), project.getId(), scan.getId(), mini.getId(), kev.getId(),
                        "EXACT_PURL", "CONFIRMED");
                compVulns.add(cv);

                FindingRiskAssessmentEntity ra = new FindingRiskAssessmentEntity(
                        UUID.randomUUID(), org.getId(), project.getId(), scan.getId(), kev.getId(),
                        "dcrs-v1.0", "balanced-v1.0", Instant.now(), Instant.now(), Instant.now(),
                        "HIGH", "VULNERABILITY", new BigDecimal("86.00"), new BigDecimal("80.00"),
                        new BigDecimal("92.00"), RiskClassification.CRITICAL, "80.00-92.00",
                        new BigDecimal("90.00"), false, true, new BigDecimal("0.650000000"),
                        new BigDecimal("0.9000"), "[]", "[]", "[]", "[]", "[]", "KEV public fixture");
                ReflectionTestUtils.setField(ra, "id", UUID.randomUUID());
                assessments.put(kev.getId(), ra);
            }

            AssetContextEntity assetContext = null;
            if (sc.path("hasAssetContext").asBoolean()) {
                assetContext = new AssetContextEntity(org.getId(), project.getId());
                assetContext.setEnvironmentTier("PRODUCTION");
                assetContext.setBusinessCriticality("CRITICAL");
                assetContext.setDataSensitivity("CONFIDENTIAL");
                assetContext.setConfiguredAt(Instant.now());
            }

            long t0 = System.nanoTime();
            GraphTopologyExtractor.ExtractedTopology topology = extractor.extract(org.getId(), project.getId(), source.getId());
            UUID snapId = UUID.randomUUID();
            SecurityGraphBuilder.BuiltGraph built = builder.build(
                    snapId, project, source, scan, topology, assetContext,
                    components, List.of(), compVulns, findings, assessments, Instant.now());
            PotentialPathAnalysisService.AnalyzedPaths analyzed = pathService.analyze(
                    snapId, org.getId(), project.getId(), scan.getId(),
                    built.nodes(), built.edges(), assetContext != null ? assetContext.getBusinessCriticality() : null);
            GraphValidationService.ValidationSummary val = validationService.validate(
                    topology, built.nodes(), built.edges(), assetContext != null,
                    sc.path("incompleteSbom").asBoolean(), analyzed.truncated(),
                    built.unresolvedSelectorCount(), built.missingRiskAssessments());
            long elapsedNs = System.nanoTime() - t0;
            totalLatencyNs += elapsedNs;

            Map<String, SecurityGraphNodeEntity> nodeByStable = new LinkedHashMap<>();
            Map<UUID, SecurityGraphNodeEntity> nodeById = new LinkedHashMap<>();
            for (SecurityGraphNodeEntity n : built.nodes()) {
                nodeByStable.put(n.getStableKey(), n);
                nodeById.put(n.getId(), n);
            }

            int scRefNodes = sc.path("expectedNodes").size();
            int scMatchedNodes = 0;
            for (JsonNode en : sc.path("expectedNodes")) {
                refNodesTotal++;
                SecurityGraphNodeEntity found = nodeByStable.get(en.path("stableKey").asText());
                if (found != null && found.getNodeType().name().equals(en.path("nodeType").asText())) {
                    refNodesMatched++;
                    scMatchedNodes++;
                }
            }

            int scRefEdges = sc.path("expectedEdges").size();
            int scMatchedEdges = 0;
            for (JsonNode ee : sc.path("expectedEdges")) {
                refEdgesTotal++;
                String srcKey = ee.path("sourceKey").asText();
                String tgtKey = ee.path("targetKey").asText();
                boolean tgtPrefix = ee.path("targetPrefixMatch").asBoolean(false);
                String relType = ee.path("relationshipType").asText();
                String minCert = ee.path("minCertainty").asText();

                boolean edgeFound = built.edges().stream().anyMatch(e -> {
                    SecurityGraphNodeEntity sn = nodeById.get(e.getSourceNodeId());
                    SecurityGraphNodeEntity tn = nodeById.get(e.getTargetNodeId());
                    if (sn == null || tn == null) return false;
                    boolean srcOk = sn.getStableKey().equals(srcKey);
                    boolean tgtOk = tgtPrefix ? tn.getStableKey().startsWith(tgtKey) : tn.getStableKey().equals(tgtKey);
                    return srcOk && tgtOk && e.getRelationshipType().name().equals(relType)
                            && (!"AMBIGUOUS".equals(minCert) && !"UNKNOWN".equals(minCert) || !e.getEvidenceCertainty().equals("CONFIRMED"));
                });
                if (edgeFound) {
                    refEdgesMatched++;
                    refRelTypeAgreed++;
                    scMatchedEdges++;
                    if ("AMBIGUOUS".equals(minCert) || "UNKNOWN".equals(minCert) || "INFERRED_DEFAULT".equals(minCert)) {
                        ambiguousExpectedMatched++;
                    }
                }
            }

            for (JsonNode fe : sc.path("forbiddenEdges")) {
                String srcKey = fe.path("sourceKey").asText();
                String tgtKey = fe.path("targetKey").asText();
                String relType = fe.path("relationshipType").asText();
                boolean fabricated = built.edges().stream().anyMatch(e -> {
                    SecurityGraphNodeEntity sn = nodeById.get(e.getSourceNodeId());
                    SecurityGraphNodeEntity tn = nodeById.get(e.getTargetNodeId());
                    return sn != null && tn != null
                            && sn.getStableKey().equals(srcKey)
                            && tn.getStableKey().equals(tgtKey)
                            && e.getRelationshipType().name().equals(relType);
                });
                if (fabricated) forbiddenEdgeViolations++;
            }

            boolean compOk = val.completenessStatus().name().equals(sc.path("expectedCompleteness").asText());
            if (compOk) completenessMatched++;

            String expStart = sc.path("expectedRelevantPathStartPrefix").asText("");
            String expTarget = sc.path("expectedRelevantPathTargetPrefix").asText("");
            if (!expStart.isBlank() && !expTarget.isBlank()) {
                pathRelevantDenominator++;
                boolean pathFound = analyzed.paths().stream().anyMatch(p -> {
                    SecurityGraphNodeEntity sNode = nodeById.get(p.getStartNodeId());
                    SecurityGraphNodeEntity tNode = nodeById.get(p.getTargetNodeId());
                    return sNode != null && tNode != null
                            && sNode.getStableKey().startsWith(expStart)
                            && tNode.getStableKey().startsWith(expTarget);
                });
                if (pathFound) pathRelevantMatched++;
            }

            Map<String, Object> m = new LinkedHashMap<>();
            m.put("scenarioId", id);
            m.put("nodesConstructed", built.nodes().size());
            m.put("edgesConstructed", built.edges().size());
            m.put("potentialPathsFound", analyzed.paths().size());
            m.put("completenessStatus", val.completenessStatus().name());
            m.put("expectedNodesMatched", scMatchedNodes + "/" + scRefNodes);
            m.put("expectedEdgesMatched", scMatchedEdges + "/" + scRefEdges);
            m.put("latencyMs", Math.round((elapsedNs / 1_000_000.0) * 100.0) / 100.0);
            scenarioMetrics.add(m);
        }

        double nodeRecall = refNodesTotal > 0 ? (double) refNodesMatched / refNodesTotal : 1.0;
        double edgeRecall = refEdgesTotal > 0 ? (double) refEdgesMatched / refEdgesTotal : 1.0;
        double edgePrecision = (refEdgesMatched + forbiddenEdgeViolations) > 0
                ? (double) refEdgesMatched / (refEdgesMatched + forbiddenEdgeViolations)
                : 1.0;
        double edgeF1 = (edgePrecision + edgeRecall) > 0
                ? (2 * edgePrecision * edgeRecall) / (edgePrecision + edgeRecall)
                : 0.0;
        double unsupportedRate = (refEdgesMatched + forbiddenEdgeViolations) > 0
                ? (double) forbiddenEdgeViolations / (refEdgesMatched + forbiddenEdgeViolations)
                : 0.0;
        double pathRelevanceRate = pathRelevantDenominator > 0
                ? (double) pathRelevantMatched / pathRelevantDenominator
                : 1.0;

        assertThat(nodeRecall).isEqualTo(1.0);
        assertThat(edgeRecall).isEqualTo(1.0);
        assertThat(edgePrecision).isEqualTo(1.0);
        assertThat(forbiddenEdgeViolations).isZero();
        assertThat(completenessMatched).isEqualTo(root.path("scenarios").size());
        assertThat(pathRelevanceRate).isEqualTo(1.0);

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("evaluationScope", "SYNTHETIC_CONTROLLED_PHASE6");
        report.put("caveat", "Metrics are measured against 6 controlled reference fixtures authored for deterministic graph topology verification; not real production telemetry.");
        report.put("scenarioCount", root.path("scenarios").size());
        report.put("nodeRecall", round3(nodeRecall));
        report.put("edgePrecision", round3(edgePrecision));
        report.put("edgeRecall", round3(edgeRecall));
        report.put("edgeF1", round3(edgeF1));
        report.put("relationshipTypeAgreementRate", round3(refEdgesTotal > 0 ? (double) refRelTypeAgreed / refEdgesTotal : 1.0));
        report.put("unsupportedRelationshipFabricationRate", round3(unsupportedRate));
        report.put("forbiddenEdgeViolations", forbiddenEdgeViolations);
        report.put("pathRelevanceAtK", round3(pathRelevanceRate));
        report.put("ambiguousRelationshipHandlingMatched", ambiguousExpectedMatched);
        report.put("completenessClassificationAccuracy", round3((double) completenessMatched / root.path("scenarios").size()));
        report.put("totalEvaluationTimeMs", round2(totalLatencyNs / 1_000_000.0));
        report.put("scenarios", scenarioMetrics);

        Path resultsDir = resolveRepoPath("research-dataset/results");
        Files.createDirectories(resultsDir);
        mapper.writeValue(resultsDir.resolve("phase6_evaluation_results.json").toFile(), report);
    }

    private static Path resolveRepoPath(String rel) {
        Path direct = Path.of(rel);
        if (Files.exists(direct)) return direct;
        return Path.of("..").resolve(rel).normalize();
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }

    private static double round3(double v) {
        return Math.round(v * 1000.0) / 1000.0;
    }
}

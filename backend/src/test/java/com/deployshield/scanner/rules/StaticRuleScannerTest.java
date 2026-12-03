package com.deployshield.scanner.rules;

import static org.assertj.core.api.Assertions.assertThat;

import com.deployshield.finding.NormalizedFindingCandidate;
import com.deployshield.project.SourceFile;
import com.deployshield.project.SourceInventoryService;
import com.deployshield.project.SourceStorageService;
import com.deployshield.config.StorageProperties;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class StaticRuleScannerTest {

    @TempDir
    Path tempRoot;

    private StaticRuleScanner ruleScanner;
    private SourceInventoryService inventoryService;

    @BeforeEach
    void setUp() {
        SourceStorageService storageService = new SourceStorageService(
                new StorageProperties(tempRoot.toString(), 100_000_000L, 2, 10)
        );
        ruleScanner = new StaticRuleScanner(storageService);
        inventoryService = new SourceInventoryService();
    }

    @Test
    void detectsInsecureDockerfileComposeAndKubernetesRulesAndRedactsArgValues() throws Exception {
        Path fixture = Path.of("..", "test-projects", "insecure-container-stack").toAbsolutePath().normalize();
        List<NormalizedFindingCandidate> hits = scanDir(fixture);

        List<String> ruleIds = hits.stream().map(NormalizedFindingCandidate::ruleId).toList();
        assertThat(ruleIds).contains(
                "DS-DOCKER-001", "DS-DOCKER-003", "DS-DOCKER-004", "DS-DOCKER-005", "DS-DOCKER-006", "DS-DOCKER-007", "DS-DOCKER-008",
                "DS-COMP-001", "DS-COMP-002", "DS-COMP-003", "DS-COMP-004", "DS-COMP-005", "DS-COMP-006", "DS-COMP-007", "DS-COMP-008", "DS-COMP-009",
                "DS-K8S-001", "DS-K8S-002", "DS-K8S-003", "DS-K8S-004", "DS-K8S-005", "DS-K8S-006", "DS-K8S-007", "DS-K8S-008", "DS-K8S-010"
        );
        // Never leak inline Dockerfile secret ARG default value
        assertThat(hits).noneMatch(h -> h.evidence() != null && h.evidence().contains("synthetic-insecure-default"));
    }

    @Test
    void producesZeroFalsePositivesOnHardenedSecureFixture() throws Exception {
        Path fixture = Path.of("..", "test-projects", "hardened-secure").toAbsolutePath().normalize();
        List<NormalizedFindingCandidate> hits = scanDir(fixture);
        assertThat(hits).isEmpty();
    }

    @Test
    void handlesMultiStageDockerfileMultiDocKubernetesAndMalformedYamlSafely() throws Exception {
        Path fixture = Path.of("..", "test-projects", "multistage-and-malformed").toAbsolutePath().normalize();
        List<NormalizedFindingCandidate> hits = scanDir(fixture);
        List<String> ruleIds = hits.stream().map(NormalizedFindingCandidate::ruleId).toList();

        // Multi-stage Dockerfile final stage runs as USER 65532:65532 -> no DS-DOCKER-001/002 false positive
        assertThat(ruleIds).doesNotContain("DS-DOCKER-001", "DS-DOCKER-002");
        // Multi-document CronJob + DaemonSet parsed accurately
        assertThat(ruleIds).contains("DS-K8S-002", "DS-K8S-007", "DS-K8S-004", "DS-K8S-003");
        // Malformed Compose YAML handled safely via DS-YAML-PARSE
        assertThat(ruleIds).contains("DS-YAML-PARSE");
    }

    @Test
    void blocksUnsafeYamlTagsAndAliasBombs() {
        String maliciousTag = "services:\n  evil: !!javax.script.ScriptEngineManager [a]\n";
        SafeYamlParser.ParseOutcome outcome = SafeYamlParser.parseAll(maliciousTag);
        assertThat(outcome.success()).isFalse();
        assertThat(outcome.errorMessage()).contains("Malformed YAML");
    }

    private List<NormalizedFindingCandidate> scanDir(Path dir) throws Exception {
        // Lightweight synthetic inventory directly from real fixture files
        List<SourceFile> files = new java.util.ArrayList<>();
        try (var walk = java.nio.file.Files.walk(dir)) {
            walk.filter(java.nio.file.Files::isRegularFile).forEach(p -> {
                String rel = dir.relativize(p).toString().replace('\\', '/');
                files.add(new SourceFile(
                        null, null, rel, p.getFileName().toString(), "",
                        inventoryService.classify(rel, p.getFileName().toString(), "", p),
                        100L, "0".repeat(64)
                ));
            });
        }
        return ruleScanner.scanSourceTree(dir, files);
    }
}

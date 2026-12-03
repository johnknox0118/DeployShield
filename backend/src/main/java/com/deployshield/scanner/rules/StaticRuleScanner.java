package com.deployshield.scanner.rules;

import com.deployshield.finding.NormalizedFindingCandidate;
import com.deployshield.project.SourceFile;
import com.deployshield.project.SourceStorageService;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Service;

/**
 * Executes DeployShield's built-in non-executing static security rules across Dockerfiles,
 * Docker Compose files, and Kubernetes manifests stored in an isolated READY source directory.
 */
@Service
public class StaticRuleScanner {

    private static final long MAX_RULE_FILE_BYTES = 2L * 1024L * 1024L;

    private final SourceStorageService storageService;

    public StaticRuleScanner(SourceStorageService storageService) {
        this.storageService = storageService;
    }

    public List<NormalizedFindingCandidate> scanSourceTree(Path sourceRoot, List<SourceFile> inventory) throws IOException {
        List<NormalizedFindingCandidate> all = new ArrayList<>();
        for (SourceFile sf : inventory) {
            String rel = sf.getRelativePath();
            String lowerName = sf.getFileName().toLowerCase(Locale.ROOT);
            boolean dockerfile = isDockerfile(lowerName);
            boolean compose = isComposeFile(lowerName);
            boolean yaml = lowerName.endsWith(".yml") || lowerName.endsWith(".yaml");
            if (!dockerfile && !compose && !yaml) {
                continue;
            }

            Path filePath = storageService.resolveSafeTarget(sourceRoot, rel);
            if (!Files.isRegularFile(filePath, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            if (Files.size(filePath) > MAX_RULE_FILE_BYTES) {
                continue;
            }
            String content = Files.readString(filePath, StandardCharsets.UTF_8);

            if (dockerfile) {
                all.addAll(DockerfileRuleDetector.analyze(rel, content));
            } else if (compose) {
                all.addAll(DockerComposeRuleDetector.analyze(rel, content));
            } else if (isKubernetesYaml(content)) {
                all.addAll(KubernetesRuleDetector.analyze(rel, content));
            }
        }
        return all;
    }

    private static boolean isDockerfile(String lowerName) {
        return "dockerfile".equals(lowerName)
                || lowerName.startsWith("dockerfile.")
                || lowerName.endsWith(".dockerfile");
    }

    private static boolean isComposeFile(String lowerName) {
        return lowerName.equals("docker-compose.yml")
                || lowerName.equals("docker-compose.yaml")
                || lowerName.equals("compose.yml")
                || lowerName.equals("compose.yaml")
                || lowerName.endsWith("-compose.yml")
                || lowerName.endsWith("-compose.yaml");
    }

    private static boolean isKubernetesYaml(String content) {
        return content.contains("apiVersion:") && content.contains("kind:");
    }
}

package com.deployshield.project;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Stream;
import org.springframework.stereotype.Service;

/**
 * Static source file inventory and classification service.
 * Inspects filenames and bounded headers without executing files or using unsafe XML/YAML deserialization.
 */
@Service
public class SourceInventoryService {

    private static final int HEADER_INSPECT_BYTES = 8192;

    private static final Set<String> DEPENDENCY_FILENAMES = Set.of(
            "package.json",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "requirements.txt",
            "pyproject.toml",
            "pipfile.lock",
            "go.mod",
            "go.sum",
            "cargo.toml",
            "cargo.lock",
            "gemfile.lock",
            "composer.lock"
    );

    private static final Set<String> COMPOSE_FILENAMES = Set.of(
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml"
    );

    private static final Set<String> KUSTOMIZE_FILENAMES = Set.of(
            "kustomization.yaml",
            "kustomization.yml",
            "chart.yaml",
            "chart.yml",
            "values.yaml",
            "values.yml"
    );

    public List<SourceFile> buildInventory(ProjectSource source, Path sourceRoot) throws IOException {
        Path normalizedRoot = sourceRoot.toAbsolutePath().normalize();
        List<Path> files = new ArrayList<>();
        try (Stream<Path> walk = Files.walk(normalizedRoot)) {
            walk.filter(p -> Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS))
                    .sorted(Comparator.comparing(p -> normalizedRoot.relativize(p).toString().replace('\\', '/')))
                    .forEach(files::add);
        }

        List<SourceFile> inventory = new ArrayList<>(files.size());
        for (Path file : files) {
            String relPath = normalizedRoot.relativize(file).toString().replace('\\', '/');
            String fileName = file.getFileName().toString();
            String extension = extractExtension(fileName);
            long size = Files.size(file);
            String digest = SourceStorageService.sha256Hex(file);
            SourceFileCategory category = classify(relPath, fileName, extension, file);

            inventory.add(new SourceFile(
                    source,
                    source.getProject(),
                    relPath,
                    fileName,
                    extension,
                    category,
                    size,
                    digest
            ));
        }
        return inventory;
    }

    public SourceFileCategory classify(String relativePath, String fileName, String extension, Path file) {
        String lowerPath = relativePath.toLowerCase(Locale.ROOT);
        String lowerName = fileName.toLowerCase(Locale.ROOT);

        if (isSbomFile(lowerName, file)) {
            return SourceFileCategory.SBOM;
        }
        if (isContainerFile(lowerPath, lowerName, extension, file)) {
            return SourceFileCategory.CONTAINER;
        }
        if (DEPENDENCY_FILENAMES.contains(lowerName)) {
            return SourceFileCategory.DEPENDENCY;
        }
        if (isCiCdFile(lowerPath, lowerName)) {
            return SourceFileCategory.CI_CD;
        }
        if (isIacFile(lowerName, extension)) {
            return SourceFileCategory.IAC;
        }
        if (isEnvConfigFile(lowerName)) {
            return SourceFileCategory.ENV_CONFIG;
        }
        return SourceFileCategory.OTHER;
    }

    private boolean isSbomFile(String lowerName, Path file) {
        if (lowerName.equals("bom.json") || lowerName.equals("bom.xml")
                || lowerName.endsWith(".cdx.json") || lowerName.endsWith(".spdx.json")
                || lowerName.contains("sbom")) {
            if (lowerName.endsWith(".json") || lowerName.endsWith(".xml")) {
                String head = readBoundedHeader(file);
                if (head.contains("CycloneDX") || head.contains("spdxVersion") || lowerName.contains("sbom") || lowerName.startsWith("bom.")) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean isContainerFile(String lowerPath, String lowerName, String extension, Path file) {
        if (lowerName.equals("dockerfile")
                || lowerName.startsWith("dockerfile.")
                || lowerName.endsWith(".dockerfile")
                || lowerName.equals("containerfile")
                || lowerName.startsWith("containerfile.")) {
            return true;
        }
        if (COMPOSE_FILENAMES.contains(lowerName)
                || (lowerName.startsWith("docker-compose.") && (lowerName.endsWith(".yml") || lowerName.endsWith(".yaml")))) {
            return true;
        }
        if (KUSTOMIZE_FILENAMES.contains(lowerName)) {
            return true;
        }
        if ("yml".equals(extension) || "yaml".equals(extension)) {
            if (lowerPath.contains("/templates/") && (lowerPath.contains("helm") || lowerPath.contains("chart"))) {
                return true;
            }
            String head = readBoundedHeader(file);
            return head.contains("apiVersion:") && head.contains("kind:");
        }
        return false;
    }

    private boolean isCiCdFile(String lowerPath, String lowerName) {
        if ((lowerPath.startsWith(".github/workflows/") || lowerPath.contains("/.github/workflows/"))
                && (lowerName.endsWith(".yml") || lowerName.endsWith(".yaml"))) {
            return true;
        }
        return lowerName.equals(".gitlab-ci.yml")
                || lowerName.equals("jenkinsfile")
                || lowerName.startsWith("jenkinsfile.");
    }

    private boolean isIacFile(String lowerName, String extension) {
        return "tf".equals(extension)
                || "tfvars".equals(extension)
                || lowerName.endsWith(".tf.json");
    }

    private boolean isEnvConfigFile(String lowerName) {
        return lowerName.equals(".env")
                || lowerName.startsWith(".env.")
                || lowerName.equals("application.yml")
                || lowerName.equals("application.yaml")
                || lowerName.equals("application.properties")
                || (lowerName.startsWith("application-")
                        && (lowerName.endsWith(".yml") || lowerName.endsWith(".yaml") || lowerName.endsWith(".properties")));
    }

    private String readBoundedHeader(Path file) {
        if (file == null) {
            return "";
        }
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buf = in.readNBytes(HEADER_INSPECT_BYTES);
            return new String(buf, StandardCharsets.UTF_8);
        } catch (IOException ex) {
            return "";
        }
    }

    public static String extractExtension(String fileName) {
        int lastDot = fileName.lastIndexOf('.');
        if (lastDot <= 0 || lastDot == fileName.length() - 1) {
            return null;
        }
        String ext = fileName.substring(lastDot + 1).toLowerCase(Locale.ROOT);
        return ext.length() <= 32 ? ext : ext.substring(0, 32);
    }
}

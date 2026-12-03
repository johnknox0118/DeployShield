package com.deployshield.sbom;

import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingType;
import com.deployshield.project.Project;
import com.deployshield.project.SourceStorageService;
import com.deployshield.scanner.Scan;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class SbomService {

    private final SbomArtifactRepository artifactRepository;
    private final SbomComponentRepository componentRepository;
    private final SourceStorageService storageService;
    private final ObjectMapper objectMapper;

    public SbomService(
            SbomArtifactRepository artifactRepository,
            SbomComponentRepository componentRepository,
            SourceStorageService storageService,
            ObjectMapper objectMapper
    ) {
        this.artifactRepository = artifactRepository;
        this.componentRepository = componentRepository;
        this.storageService = storageService;
        this.objectMapper = objectMapper;
    }

    @Transactional(readOnly = true)
    public SbomDto getLatestProjectSbom(DeployShieldPrincipal principal, UUID projectId) {
        Optional<SbomArtifact> artifactOpt = artifactRepository
                .findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(projectId, principal.getOrganizationId());
        if (artifactOpt.isEmpty()) {
            return new SbomDto("CycloneDX", null, null, 0, null, null, null, List.of());
        }
        SbomArtifact artifact = artifactOpt.get();
        List<SbomComponentDto> components = componentRepository.findAllByScanIdOrderByNameAsc(artifact.getScanId())
                .stream()
                .map(SbomComponentDto::from)
                .toList();
        return new SbomDto(
                artifact.getFormat(),
                artifact.getSpecVersion(),
                artifact.getGeneratedAt().toString(),
                artifact.getComponentCount(),
                artifact.getSha256Digest(),
                artifact.getScanId().toString(),
                artifact.getScannerVersion(),
                components
        );
    }

    public SbomArtifact validateStoreAndExtractComponents(
            Project project,
            Scan scan,
            byte[] rawCycloneDxJson,
            String scannerVersion,
            List<Finding> scanFindings,
            List<SbomComponent> extractedComponentsOut
    ) throws IOException {
        JsonNode root;
        try {
            root = objectMapper.readTree(rawCycloneDxJson);
        } catch (IOException ex) {
            throw new BadRequestException("INVALID_SBOM_JSON", "Generated SBOM is not valid JSON.");
        }
        if (root == null || !root.isObject() || !"CycloneDX".equalsIgnoreCase(root.path("bomFormat").asText())) {
            throw new BadRequestException("INVALID_SBOM_FORMAT", "Generated SBOM missing required CycloneDX bomFormat.");
        }
        String specVersion = root.path("specVersion").asText("1.6");
        if (specVersion.isBlank()) {
            specVersion = "1.6";
        }

        // Index actual detected vulnerability findings by normalized package+version
        Map<String, List<Finding>> vulnsByPkgVer = new HashMap<>();
        for (Finding f : scanFindings) {
            if (f.getType() == FindingType.VULNERABILITY && f.getPackageName() != null) {
                String k = pkgKey(f.getPackageName(), f.getInstalledVersion());
                vulnsByPkgVer.computeIfAbsent(k, ignored -> new ArrayList<>()).add(f);
            }
        }

        Map<String, ComponentInfo> byBomRef = new LinkedHashMap<>();
        JsonNode componentsNode = root.path("components");
        if (componentsNode.isArray()) {
            for (JsonNode comp : componentsNode) {
                String type = comp.path("type").asText("");
                if ("application".equalsIgnoreCase(type)) {
                    continue;
                }
                String name = comp.path("name").asText("").trim();
                if (name.isEmpty()) {
                    continue;
                }
                String version = nonBlankOr(comp.path("version").asText(""), "unknown");
                String bomRef = comp.path("bom-ref").asText("");
                String purl = comp.path("purl").asText("");
                String ecosystem = extractEcosystem(purl, type);
                String license = extractLicense(comp.path("licenses"));
                ComponentInfo info = new ComponentInfo(bomRef, name, version, ecosystem, license);
                if (!bomRef.isBlank()) {
                    byBomRef.put(bomRef, info);
                } else {
                    byBomRef.put(name + "@" + version, info);
                }
            }
        }

        // Parse CycloneDX dependency graph conservatively without fabricating edges
        Map<String, String> parentNameByChildRef = new HashMap<>();
        Set<String> rootDependsRefs = new HashSet<>();
        String rootComponentRef = root.path("metadata").path("component").path("bom-ref").asText("");
        JsonNode depsNode = root.path("dependencies");
        if (depsNode.isArray()) {
            for (JsonNode dep : depsNode) {
                String ref = dep.path("ref").asText("");
                JsonNode dependsOn = dep.path("dependsOn");
                if (!dependsOn.isArray()) {
                    continue;
                }
                if (!rootComponentRef.isBlank() && ref.equals(rootComponentRef)) {
                    for (JsonNode child : dependsOn) {
                        rootDependsRefs.add(child.asText(""));
                    }
                } else {
                    ComponentInfo parentInfo = byBomRef.get(ref);
                    if (parentInfo != null) {
                        for (JsonNode child : dependsOn) {
                            String childRef = child.asText("");
                            if (!childRef.equals(ref)) {
                                parentNameByChildRef.putIfAbsent(childRef, parentInfo.name());
                            }
                        }
                    }
                }
            }
        }

        Set<String> seenPkg = new HashSet<>();
        for (Map.Entry<String, ComponentInfo> entry : byBomRef.entrySet()) {
            ComponentInfo c = entry.getValue();
            String dedupKey = c.name().toLowerCase(Locale.ROOT) + "@" + c.version().toLowerCase(Locale.ROOT);
            if (!seenPkg.add(dedupKey)) {
                continue;
            }
            String ref = entry.getKey();
            String parentName = parentNameByChildRef.get(ref);
            DependencyType depType = (parentName != null && !rootDependsRefs.contains(ref))
                    ? DependencyType.TRANSITIVE
                    : DependencyType.DIRECT;

            List<Finding> matchedVulns = vulnsByPkgVer.getOrDefault(pkgKey(c.name(), c.version()), List.of());
            int vulnCount = matchedVulns.size();
            String fixStatus;
            if (vulnCount == 0) {
                fixStatus = "Not affected";
            } else if (matchedVulns.stream().anyMatch(Finding::isFixAvailable)) {
                fixStatus = "Fix available";
            } else {
                fixStatus = "No fix";
            }

            extractedComponentsOut.add(new SbomComponent(
                    project,
                    scan,
                    truncate(c.name(), 255),
                    truncate(c.version(), 120),
                    truncate(c.ecosystem(), 64),
                    depType,
                    truncate(c.license(), 255),
                    vulnCount,
                    fixStatus,
                    truncate(depType == DependencyType.TRANSITIVE ? parentName : null, 255)
            ));
        }

        byte[] canonicalBytes = objectMapper.writeValueAsBytes(root);
        String sha256 = SourceStorageService.sha256Hex(canonicalBytes);
        Path targetFile = storageService.resolveSbomFile(project.getOrganization().getId(), project.getId(), scan.getId());
        Files.createDirectories(targetFile.getParent());
        Files.write(targetFile, canonicalBytes);

        return new SbomArtifact(
                project.getOrganization().getId(),
                project.getId(),
                scan.getId(),
                "CycloneDX",
                truncate(specVersion, 24),
                extractedComponentsOut.size(),
                sha256,
                truncate(scannerVersion, 80),
                storageService.buildSbomStorageKey(project.getOrganization().getId(), project.getId(), scan.getId()),
                Instant.now()
        );
    }

    private static String pkgKey(String name, String version) {
        String n = name != null ? name.trim().toLowerCase(Locale.ROOT) : "";
        String v = version != null ? version.trim().toLowerCase(Locale.ROOT) : "";
        return n + "|" + v;
    }

    private static String extractEcosystem(String purl, String fallbackType) {
        if (purl != null && purl.startsWith("pkg:")) {
            int slash = purl.indexOf('/', 4);
            if (slash > 4) {
                return purl.substring(4, slash).toLowerCase(Locale.ROOT);
            }
        }
        return nonBlankOr(fallbackType, "library").toLowerCase(Locale.ROOT);
    }

    private static String extractLicense(JsonNode licensesNode) {
        if (!licensesNode.isArray() || licensesNode.isEmpty()) {
            return "Unknown";
        }
        List<String> names = new ArrayList<>();
        for (JsonNode item : licensesNode) {
            String expr = item.path("expression").asText("");
            if (!expr.isBlank()) {
                names.add(expr);
                continue;
            }
            JsonNode lic = item.path("license");
            String id = lic.path("id").asText("");
            String name = lic.path("name").asText("");
            if (!id.isBlank()) {
                names.add(id);
            } else if (!name.isBlank()) {
                names.add(name);
            }
        }
        return names.isEmpty() ? "Unknown" : String.join(", ", names);
    }

    private static String nonBlankOr(String v, String fallback) {
        return v != null && !v.isBlank() ? v.trim() : fallback;
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    private record ComponentInfo(String bomRef, String name, String version, String ecosystem, String license) {}
}

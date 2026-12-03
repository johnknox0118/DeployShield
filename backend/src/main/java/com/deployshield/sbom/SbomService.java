package com.deployshield.sbom;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.PagedResult;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingRepository;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.project.SourceStorageService;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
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

    private static final TypeReference<List<String>> LIST_TYPE = new TypeReference<>() {};
    private static final String LICENSE_DISCLAIMER =
            "License metadata is extracted verbatim from SBOM manifests; DeployShield does not infer legal compatibility or non-compliance without an organizational policy.";

    private final SbomArtifactRepository artifactRepository;
    private final SbomComponentRepository componentRepository;
    private final SbomDependencyEdgeRepository edgeRepository;
    private final ComponentVulnerabilityRepository compVulnRepository;
    private final PackageIdentityService packageIdentityService;
    private final VulnerabilityCorrelationService correlationService;
    private final DependencyGraphService dependencyGraphService;
    private final ProjectRepository projectRepository;
    private final FindingRepository findingRepository;
    private final ScanRepository scanRepository;
    private final SourceStorageService storageService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public SbomService(
            SbomArtifactRepository artifactRepository,
            SbomComponentRepository componentRepository,
            SbomDependencyEdgeRepository edgeRepository,
            ComponentVulnerabilityRepository compVulnRepository,
            PackageIdentityService packageIdentityService,
            VulnerabilityCorrelationService correlationService,
            DependencyGraphService dependencyGraphService,
            ProjectRepository projectRepository,
            FindingRepository findingRepository,
            ScanRepository scanRepository,
            SourceStorageService storageService,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.artifactRepository = artifactRepository;
        this.componentRepository = componentRepository;
        this.edgeRepository = edgeRepository;
        this.compVulnRepository = compVulnRepository;
        this.packageIdentityService = packageIdentityService;
        this.correlationService = correlationService;
        this.dependencyGraphService = dependencyGraphService;
        this.projectRepository = projectRepository;
        this.findingRepository = findingRepository;
        this.scanRepository = scanRepository;
        this.storageService = storageService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public SbomDto getLatestProjectSbom(DeployShieldPrincipal principal, UUID projectId) {
        Optional<SbomArtifact> artifactOpt = artifactRepository
                .findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(projectId, principal.getOrganizationId());
        if (artifactOpt.isEmpty()) {
            return new SbomDto("CycloneDX", null, null, 0, null, null, null, List.of());
        }
        SbomArtifact artifact = ensureBackfilled(artifactOpt.get());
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
                artifact.getId().toString(),
                artifact.getSerialNumber(),
                artifact.getToolMetadataJson(),
                artifact.getDependencyEdgesCount(),
                artifact.isIncompleteGraph(),
                countUnmatchedVulnerabilityFindings(artifact.getScanId()),
                components
        );
    }

    @Transactional
    public List<ComponentExplorerDtos.SbomArtifactSummaryDto> listProjectArtifacts(
            DeployShieldPrincipal principal,
            UUID projectId
    ) {
        return artifactRepository.findAllByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(
                        projectId, principal.getOrganizationId())
                .stream()
                .map(this::ensureBackfilled)
                .map(a -> new ComponentExplorerDtos.SbomArtifactSummaryDto(
                        a.getId().toString(),
                        a.getProjectId().toString(),
                        a.getScanId().toString(),
                        a.getFormat(),
                        a.getSpecVersion(),
                        a.getSerialNumber(),
                        a.getToolMetadataJson(),
                        a.getComponentCount(),
                        a.getDependencyEdgesCount(),
                        a.isIncompleteGraph(),
                        a.getSha256Digest(),
                        a.getScannerVersion(),
                        a.getGeneratedAt().toString()
                ))
                .toList();
    }

    @Transactional
    public DownloadedArtifact downloadArtifact(
            DeployShieldPrincipal principal,
            UUID projectId,
            UUID artifactId,
            String clientIp
    ) throws IOException {
        SbomArtifact artifact = artifactRepository.findByIdAndOrganizationId(artifactId, principal.getOrganizationId())
                .filter(a -> a.getProjectId().equals(projectId))
                .orElseThrow(() -> new ResourceNotFoundException("SBOM artifact not found."));
        Path file = storageService.resolveSbomFile(artifact.getOrganizationId(), artifact.getProjectId(), artifact.getScanId());
        if (!Files.isRegularFile(file)) {
            throw new ResourceNotFoundException("SBOM artifact file is missing from storage.");
        }
        byte[] content = Files.readAllBytes(file);
        auditService.record(
                principal.getOrganizationId(),
                principal.getUserId(),
                principal.getEmail(),
                artifact.getId(),
                "SBOM_ARTIFACT_DOWNLOADED",
                "/api/v1/projects/" + projectId + "/sbom/artifacts/" + artifactId + "/download",
                projectId.toString(),
                AuditResult.SUCCESS,
                clientIp,
                Map.of("scanId", artifact.getScanId().toString(), "sha256", artifact.getSha256Digest())
        );
        return new DownloadedArtifact("deployshield-sbom-" + artifact.getScanId() + ".cdx.json", content);
    }

    @Transactional
    public PagedResult<SbomComponentDto> listComponents(
            DeployShieldPrincipal principal,
            UUID projectId,
            String search,
            String ecosystem,
            String version,
            Boolean vulnerableOnly,
            String license,
            String dependencyType,
            Integer page,
            Integer size
    ) {
        SbomArtifact latest = artifactRepository
                .findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(projectId, principal.getOrganizationId())
                .map(this::ensureBackfilled)
                .orElse(null);
        if (latest == null) {
            return new PagedResult<>(List.of(), 0);
        }
        String q = (search != null && !search.isBlank()) ? search.trim().toLowerCase(Locale.ROOT) : null;
        String eco = (ecosystem != null && !ecosystem.isBlank() && !"All".equalsIgnoreCase(ecosystem))
                ? PackageIdentityService.normalizeEcosystem(ecosystem) : null;
        String ver = (version != null && !version.isBlank()) ? version.trim().toLowerCase(Locale.ROOT) : null;
        String lic = (license != null && !license.isBlank() && !"All".equalsIgnoreCase(license))
                ? license.trim().toLowerCase(Locale.ROOT) : null;
        String dt = (dependencyType != null && !dependencyType.isBlank() && !"All".equalsIgnoreCase(dependencyType))
                ? dependencyType.trim().toLowerCase(Locale.ROOT) : null;

        List<SbomComponent> filtered = componentRepository.findAllByScanIdOrderByNameAsc(latest.getScanId()).stream()
                .filter(c -> q == null
                        || c.getName().toLowerCase(Locale.ROOT).contains(q)
                        || (c.getPurl() != null && c.getPurl().toLowerCase(Locale.ROOT).contains(q)))
                .filter(c -> eco == null || c.getEcosystem().equalsIgnoreCase(eco))
                .filter(c -> ver == null || c.getVersion().toLowerCase(Locale.ROOT).contains(ver))
                .filter(c -> vulnerableOnly == null || !vulnerableOnly || c.getVulnerabilitiesCount() > 0)
                .filter(c -> lic == null || c.getLicense().toLowerCase(Locale.ROOT).contains(lic))
                .filter(c -> dt == null || c.getDependencyType().getLabel().equalsIgnoreCase(dt))
                .toList();

        long total = filtered.size();
        int p = (page != null && page >= 0) ? page : 0;
        int sz = (size != null && size > 0) ? Math.min(size, 250) : 100;
        int from = Math.min(p * sz, filtered.size());
        int to = Math.min(from + sz, filtered.size());
        List<SbomComponentDto> items = filtered.subList(from, to).stream().map(SbomComponentDto::from).toList();
        return new PagedResult<>(items, total);
    }

    @Transactional
    public ComponentExplorerDtos.SbomComponentDetailDto getComponentDetail(
            DeployShieldPrincipal principal,
            UUID projectId,
            UUID componentId
    ) {
        SbomComponent comp = componentRepository
                .findByIdAndProjectIdAndOrganizationId(componentId, projectId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("SBOM component not found."));
        Project project = projectRepository.findByIdAndOrganizationId(projectId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));

        List<ComponentVulnerabilityEntity> links = compVulnRepository.findAllBySbomComponentId(comp.getId());
        Map<UUID, Finding> findingMap = new HashMap<>();
        if (!links.isEmpty()) {
            findingRepository.findAllById(links.stream().map(ComponentVulnerabilityEntity::getFindingId).toList())
                    .forEach(f -> findingMap.put(f.getId(), f));
        }

        List<ComponentExplorerDtos.ComponentFixSummaryDto> vulns = links.stream()
                .map(link -> {
                    Finding f = findingMap.get(link.getFindingId());
                    if (f == null) return null;
                    return new ComponentExplorerDtos.ComponentFixSummaryDto(
                            f.getId().toString(),
                            f.getCve(),
                            f.getTitle(),
                            f.getSeverity().name(),
                            f.getInstalledVersion(),
                            f.getFixedVersion(),
                            f.getFixState(),
                            f.getAdvisoryStatus(),
                            link.getMatchMethod(),
                            link.getMatchConfidence(),
                            f.getFilePath()
                    );
                })
                .filter(x -> x != null)
                .toList();

        DependencyGraphDto graph = dependencyGraphService.buildGraph(
                principal.getOrganizationId(), projectId, project.getName(), false, comp.getName(), 200);
        List<String> shortestPath = graph.nodes().stream()
                .filter(n -> comp.getBomRef() != null && comp.getBomRef().equals(n.bomRef())
                        || n.name().equalsIgnoreCase(comp.getName()) && n.version().equalsIgnoreCase(comp.getVersion()))
                .findFirst()
                .map(DependencyGraphDto.DependencyNodeDto::shortestPathFromRoot)
                .orElse(List.of());

        return new ComponentExplorerDtos.SbomComponentDetailDto(
                comp.getId().toString(),
                comp.getName(),
                comp.getVersion(),
                comp.getEcosystem(),
                comp.getGroupName(),
                comp.getPurl(),
                comp.getBomRef(),
                comp.getCpe(),
                comp.getComponentType(),
                comp.getSupplier(),
                comp.getDependencyType().getLabel(),
                comp.getRelationshipConfidence(),
                comp.getDependencyDepth(),
                comp.getParentComponent(),
                comp.getLicense(),
                comp.getLicenseSource(),
                comp.getFixStatus(),
                parseStringList(comp.getHashesJson()),
                parseStringList(comp.getExternalRefsJson()),
                shortestPath,
                vulns
        );
    }

    @Transactional
    public DependencyGraphDto getDependencyGraph(
            DeployShieldPrincipal principal,
            UUID projectId,
            boolean onlyVulnerable,
            String search,
            int maxNodes
    ) {
        Project project = projectRepository.findByIdAndOrganizationId(projectId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        artifactRepository.findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(projectId, principal.getOrganizationId())
                .ifPresent(this::ensureBackfilled);
        return dependencyGraphService.buildGraph(
                principal.getOrganizationId(), projectId, project.getName(), onlyVulnerable, search, maxNodes);
    }

    @Transactional
    public ComponentExplorerDtos.LicenseInventoryDto getLicenseInventory(
            DeployShieldPrincipal principal,
            UUID projectId,
            String licenseFilter
    ) {
        SbomArtifact latest = artifactRepository
                .findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(projectId, principal.getOrganizationId())
                .map(this::ensureBackfilled)
                .orElse(null);
        if (latest == null) {
            return new ComponentExplorerDtos.LicenseInventoryDto(
                    null, 0, 0, LICENSE_DISCLAIMER, List.of(), List.of());
        }
        List<SbomComponent> comps = componentRepository.findAllByScanIdOrderByNameAsc(latest.getScanId());
        Map<String, ComponentExplorerDtos.LicenseDistributionDto> distMap = new LinkedHashMap<>();
        int unknownCount = 0;

        for (SbomComponent c : comps) {
            boolean unknown = "Unknown".equalsIgnoreCase(c.getLicense());
            if (unknown) unknownCount++;
            String src = c.getLicenseSource() != null ? c.getLicenseSource() : (unknown ? "UNKNOWN" : "DECLARED");
            distMap.merge(
                    c.getLicense(),
                    new ComponentExplorerDtos.LicenseDistributionDto(c.getLicense(), src, 1L, unknown),
                    (a, b) -> new ComponentExplorerDtos.LicenseDistributionDto(
                            a.license(), a.licenseSource(), a.componentCount() + b.componentCount(), a.unknownLicense())
            );
        }

        List<ComponentExplorerDtos.LicenseDistributionDto> dist = distMap.values().stream()
                .sorted(Comparator.comparingLong(ComponentExplorerDtos.LicenseDistributionDto::componentCount).reversed())
                .toList();

        String filter = (licenseFilter != null && !licenseFilter.isBlank() && !"All".equalsIgnoreCase(licenseFilter))
                ? licenseFilter.trim() : null;
        List<SbomComponentDto> filteredComps = comps.stream()
                .filter(c -> filter == null || c.getLicense().equalsIgnoreCase(filter))
                .map(SbomComponentDto::from)
                .toList();

        return new ComponentExplorerDtos.LicenseInventoryDto(
                latest.getScanId().toString(),
                comps.size(),
                unknownCount,
                LICENSE_DISCLAIMER,
                dist,
                filteredComps
        );
    }

    @Transactional
    public SbomArtifact validateStoreAndPersistAll(
            Project project,
            Scan scan,
            byte[] rawCycloneDxJson,
            String scannerVersion,
            List<Finding> scanFindings
    ) throws IOException {
        JsonNode root = parseAndValidateCycloneDx(rawCycloneDxJson);
        ParsedCycloneDx parsed = parseComponentsAndEdges(project, scan, root);

        byte[] canonicalBytes = objectMapper.writeValueAsBytes(root);
        String sha256 = SourceStorageService.sha256Hex(canonicalBytes);
        Path targetFile = storageService.resolveSbomFile(project.getOrganization().getId(), project.getId(), scan.getId());
        Files.createDirectories(targetFile.getParent());
        Files.write(targetFile, canonicalBytes);

        SbomArtifact artifact = new SbomArtifact(
                project.getOrganization().getId(),
                project.getId(),
                scan.getId(),
                "CycloneDX",
                truncate(parsed.specVersion(), 24),
                parsed.components().size(),
                sha256,
                truncate(scannerVersion, 80),
                storageService.buildSbomStorageKey(project.getOrganization().getId(), project.getId(), scan.getId()),
                Instant.now()
        );
        artifact.setSerialNumber(truncate(parsed.serialNumber(), 120));
        artifact.setToolMetadataJson(parsed.toolSummary());
        artifact.setDependencyEdgesCount(parsed.edges().size());
        artifact.setIncompleteGraph(parsed.incompleteGraph());
        artifact.setMetadataBackfilledAt(Instant.now());
        artifact = artifactRepository.saveAndFlush(artifact);

        List<SbomComponent> savedComponents = componentRepository.saveAll(parsed.components());
        if (!parsed.edges().isEmpty()) {
            edgeRepository.saveAll(parsed.edges());
        }
        correlationService.correlateAndPersist(
                project.getOrganization().getId(), project.getId(), scan.getId(), savedComponents, scanFindings);
        componentRepository.saveAll(savedComponents);

        return artifact;
    }

    private SbomArtifact ensureBackfilled(SbomArtifact artifact) {
        if (artifact.getMetadataBackfilledAt() != null) {
            return artifact;
        }
        Path file = storageService.resolveSbomFile(
                artifact.getOrganizationId(), artifact.getProjectId(), artifact.getScanId());
        if (!Files.isRegularFile(file)) {
            return artifact;
        }
        try {
            byte[] bytes = Files.readAllBytes(file);
            JsonNode root = parseAndValidateCycloneDx(bytes);
            Project project = projectRepository.findById(artifact.getProjectId()).orElse(null);
            Scan scan = scanRepository.findById(artifact.getScanId()).orElse(null);
            if (project == null || scan == null) {
                return artifact;
            }
            ParsedCycloneDx parsed = parseComponentsAndEdges(project, scan, root);

            compVulnRepository.deleteByScanId(scan.getId());
            edgeRepository.deleteByScanId(scan.getId());
            componentRepository.deleteByScanId(scan.getId());

            List<SbomComponent> saved = componentRepository.saveAll(parsed.components());
            if (!parsed.edges().isEmpty()) {
                edgeRepository.saveAll(parsed.edges());
            }
            List<Finding> findings = findingRepository.findAllByScanIdOrderByCreatedAtAsc(scan.getId());
            correlationService.correlateAndPersist(
                    project.getOrganization().getId(), project.getId(), scan.getId(), saved, findings);
            componentRepository.saveAll(saved);

            artifact.setSerialNumber(truncate(parsed.serialNumber(), 120));
            artifact.setToolMetadataJson(parsed.toolSummary());
            artifact.setDependencyEdgesCount(parsed.edges().size());
            artifact.setIncompleteGraph(parsed.incompleteGraph());
            artifact.setMetadataBackfilledAt(Instant.now());
            return artifactRepository.saveAndFlush(artifact);
        } catch (Exception ex) {
            return artifact;
        }
    }

    private JsonNode parseAndValidateCycloneDx(byte[] rawCycloneDxJson) {
        JsonNode root;
        try {
            root = objectMapper.readTree(rawCycloneDxJson);
        } catch (IOException ex) {
            throw new BadRequestException("INVALID_SBOM_JSON", "Generated SBOM is not valid JSON.");
        }
        if (root == null || !root.isObject() || !"CycloneDX".equalsIgnoreCase(root.path("bomFormat").asText())) {
            throw new BadRequestException("INVALID_SBOM_FORMAT", "Generated SBOM missing required CycloneDX bomFormat.");
        }
        return root;
    }

    private ParsedCycloneDx parseComponentsAndEdges(Project project, Scan scan, JsonNode root) {
        String specVersion = nonBlankOr(root.path("specVersion").asText(""), "1.6");
        String serialNumber = textOrNull(root, "serialNumber");
        String toolSummary = extractToolSummary(root.path("metadata").path("tools"));

        Map<String, RawComponent> byBomRef = new LinkedHashMap<>();
        JsonNode componentsNode = root.path("components");
        if (componentsNode.isArray()) {
            for (JsonNode comp : componentsNode) {
                String compType = comp.path("type").asText("");
                if ("application".equalsIgnoreCase(compType)) {
                    continue;
                }
                String name = comp.path("name").asText("").trim();
                if (name.isEmpty()) continue;
                String version = nonBlankOr(comp.path("version").asText(""), "unknown");
                String bomRef = nonBlankOr(comp.path("bom-ref").asText(""), name + "@" + version);
                String purl = textOrNull(comp, "purl");
                String cpe = textOrNull(comp, "cpe");
                String groupName = textOrNull(comp, "group");
                String supplier = textOrNull(comp.path("supplier"), "name");
                var coord = packageIdentityService.normalize(
                        purl,
                        purl != null ? PackageIdentityService.extractEcosystemFromPurl(purl) : compType,
                        groupName, name, version);
                PackageIdentityEntity identity = packageIdentityService.resolveOrCreate(coord);
                LicenseExtract lic = extractLicenseWithSource(comp.path("licenses"));
                List<String> hashes = extractHashes(comp.path("hashes"));
                List<String> extRefs = extractExternalRefs(comp.path("externalReferences"));

                byBomRef.putIfAbsent(bomRef, new RawComponent(
                        bomRef, compType, groupName, name, version,
                        coord.purl() != null ? coord.purl() : purl,
                        cpe, supplier, coord.ecosystem(), identity,
                        lic, hashes, extRefs
                ));
            }
        }

        List<SbomDependencyEdgeEntity> edges = new ArrayList<>();
        Set<String> seenEdges = new HashSet<>();
        Set<String> rootDirectRefs = new HashSet<>();
        Map<String, String> parentNameByChildRef = new HashMap<>();

        String rootRef = root.path("metadata").path("component").path("bom-ref").asText("");
        JsonNode depsNode = root.path("dependencies");
        if (depsNode.isArray()) {
            for (JsonNode dep : depsNode) {
                String ref = dep.path("ref").asText("");
                JsonNode dependsOn = dep.path("dependsOn");
                if (!dependsOn.isArray()) continue;

                boolean isRoot = !rootRef.isBlank() && ref.equals(rootRef);
                RawComponent parentComp = byBomRef.get(ref);
                if (!isRoot && parentComp == null) {
                    continue;
                }
                for (JsonNode childNode : dependsOn) {
                    String childRef = childNode.asText("");
                    if (childRef.isBlank() || childRef.equals(ref) || !byBomRef.containsKey(childRef)) {
                        continue;
                    }
                    String srcRef = isRoot ? DependencyGraphService.ROOT_VERTEX : ref;
                    String edgeKey = srcRef + "->" + childRef;
                    if (seenEdges.add(edgeKey)) {
                        edges.add(new SbomDependencyEdgeEntity(
                                project.getOrganization().getId(),
                                project.getId(),
                                scan.getId(),
                                truncate(srcRef, 512),
                                truncate(childRef, 512),
                                isRoot ? "ROOT_DEPENDS_ON" : "DEPENDS_ON"
                        ));
                    }
                    if (isRoot) {
                        rootDirectRefs.add(childRef);
                    } else {
                        parentNameByChildRef.putIfAbsent(childRef, parentComp.name());
                    }
                }
            }
        }

        List<SbomComponent> components = new ArrayList<>();
        boolean incompleteGraph = edges.isEmpty() && !byBomRef.isEmpty();

        for (RawComponent rc : byBomRef.values()) {
            DependencyType depType;
            String confidence;
            Integer depth = null;
            String parentName = null;

            if (rootDirectRefs.contains(rc.bomRef())) {
                depType = DependencyType.DIRECT;
                confidence = "DIRECT_EVIDENCE";
                depth = 1;
            } else if (parentNameByChildRef.containsKey(rc.bomRef())) {
                depType = DependencyType.TRANSITIVE;
                confidence = "TRANSITIVE_EVIDENCE";
                parentName = parentNameByChildRef.get(rc.bomRef());
            } else {
                depType = DependencyType.UNKNOWN;
                confidence = "UNKNOWN";
                incompleteGraph = true;
            }

            SbomComponent sc = new SbomComponent(
                    project,
                    scan,
                    truncate(rc.name(), 255),
                    truncate(rc.version(), 120),
                    truncate(rc.ecosystem(), 64),
                    depType,
                    truncate(rc.license().label(), 255),
                    0,
                    "Not affected",
                    truncate(parentName, 255)
            );
            sc.setPackageIdentity(rc.identity());
            sc.setBomRef(truncate(rc.bomRef(), 512));
            sc.setPurl(truncate(rc.purl(), 512));
            sc.setCpe(truncate(rc.cpe(), 255));
            sc.setComponentType(truncate(rc.componentType(), 40));
            sc.setGroupName(truncate(rc.groupName(), 180));
            sc.setSupplier(truncate(rc.supplier(), 180));
            sc.setHashesJson(serializeStrings(rc.hashes()));
            sc.setExternalRefsJson(serializeStrings(rc.externalRefs()));
            sc.setLicenseExpression(truncate(rc.license().label(), 255));
            sc.setLicenseSource(rc.license().source());
            sc.setRelationshipConfidence(confidence);
            sc.setDependencyDepth(depth);
            components.add(sc);
        }

        return new ParsedCycloneDx(specVersion, serialNumber, toolSummary, components, edges, incompleteGraph);
    }

    private int countUnmatchedVulnerabilityFindings(UUID scanId) {
        List<Finding> scanFindings = findingRepository.findAllByScanIdOrderByCreatedAtAsc(scanId);
        Set<UUID> matchedFindingIds = new HashSet<>();
        for (ComponentVulnerabilityEntity link : compVulnRepository.findAllByScanId(scanId)) {
            matchedFindingIds.add(link.getFindingId());
        }
        return (int) scanFindings.stream()
                .filter(f -> f.getType() == com.deployshield.finding.FindingType.VULNERABILITY)
                .filter(f -> !matchedFindingIds.contains(f.getId()))
                .count();
    }

    private String extractToolSummary(JsonNode toolsNode) {
        List<String> tools = new ArrayList<>();
        if (toolsNode.isArray()) {
            for (JsonNode t : toolsNode) {
                String n = t.path("name").asText("");
                String v = t.path("version").asText("");
                if (!n.isBlank()) tools.add(n + (v.isBlank() ? "" : " " + v));
            }
        } else if (toolsNode.isObject() && toolsNode.path("components").isArray()) {
            for (JsonNode t : toolsNode.path("components")) {
                String n = t.path("name").asText("");
                String v = t.path("version").asText("");
                if (!n.isBlank()) tools.add(n + (v.isBlank() ? "" : " " + v));
            }
        }
        return tools.isEmpty() ? null : truncate(String.join(", ", tools), 255);
    }

    private static List<String> extractHashes(JsonNode hashesNode) {
        List<String> out = new ArrayList<>();
        if (hashesNode.isArray()) {
            for (JsonNode h : hashesNode) {
                String alg = h.path("alg").asText("");
                String content = h.path("content").asText("");
                if (!alg.isBlank() && !content.isBlank()) out.add(alg + ":" + content);
            }
        }
        return out;
    }

    private static List<String> extractExternalRefs(JsonNode refsNode) {
        List<String> out = new ArrayList<>();
        if (refsNode.isArray()) {
            for (JsonNode r : refsNode) {
                String url = r.path("url").asText("");
                if (url.startsWith("https://") || url.startsWith("http://")) {
                    out.add(url);
                    if (out.size() >= 8) break;
                }
            }
        }
        return out;
    }

    private static LicenseExtract extractLicenseWithSource(JsonNode licensesNode) {
        if (!licensesNode.isArray() || licensesNode.isEmpty()) {
            return new LicenseExtract("Unknown", "UNKNOWN");
        }
        List<String> names = new ArrayList<>();
        String source = "DECLARED_NAME";
        for (JsonNode item : licensesNode) {
            String expr = item.path("expression").asText("");
            if (!expr.isBlank()) {
                names.add(expr.trim());
                source = "SPDX_EXPRESSION";
                continue;
            }
            JsonNode lic = item.path("license");
            String id = lic.path("id").asText("");
            String name = lic.path("name").asText("");
            if (!id.isBlank()) {
                names.add(id.trim());
                if (!"SPDX_EXPRESSION".equals(source)) source = "SPDX_ID";
            } else if (!name.isBlank()) {
                names.add(name.trim());
            }
        }
        if (names.isEmpty()) {
            return new LicenseExtract("Unknown", "UNKNOWN");
        }
        return new LicenseExtract(String.join(", ", names), source);
    }

    private String serializeStrings(List<String> values) {
        if (values == null || values.isEmpty()) return null;
        try { return objectMapper.writeValueAsString(values); } catch (Exception ex) { return null; }
    }

    private List<String> parseStringList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try { return objectMapper.readValue(json, LIST_TYPE); } catch (Exception ex) { return List.of(); }
    }

    private static String textOrNull(JsonNode node, String field) {
        String s = node.path(field).asText(null);
        return (s != null && !s.isBlank()) ? s.trim() : null;
    }

    private static String nonBlankOr(String v, String fallback) {
        return v != null && !v.isBlank() ? v.trim() : fallback;
    }

    private static String truncate(String value, int max) {
        if (value == null) return null;
        return value.length() <= max ? value : value.substring(0, max);
    }

    public record DownloadedArtifact(String filename, byte[] content) {}
    private record LicenseExtract(String label, String source) {}
    private record RawComponent(
            String bomRef, String componentType, String groupName, String name, String version,
            String purl, String cpe, String supplier, String ecosystem, PackageIdentityEntity identity,
            LicenseExtract license, List<String> hashes, List<String> externalRefs
    ) {}
    private record ParsedCycloneDx(
            String specVersion, String serialNumber, String toolSummary,
            List<SbomComponent> components, List<SbomDependencyEdgeEntity> edges, boolean incompleteGraph
    ) {}
}

package com.deployshield.graph;

import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectSource;
import com.deployshield.risk.AssetContextEntity;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import com.deployshield.risk.RiskEvidenceState;
import com.deployshield.sbom.ComponentVulnerabilityEntity;
import com.deployshield.sbom.SbomComponent;
import com.deployshield.sbom.SbomDependencyEdgeEntity;
import com.deployshield.scanner.Scan;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Constructs an evidence-grounded Phase 6 Security Relationship Graph without inventing unverified links.
 */
@Component
public class SecurityGraphBuilder {

    private final ObjectMapper objectMapper;

    public SecurityGraphBuilder(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public record BuiltGraph(
            List<SecurityGraphNodeEntity> nodes,
            List<SecurityGraphEdgeEntity> edges,
            List<SecurityGraphEvidenceEntity> evidence,
            int unresolvedSelectorCount,
            boolean missingRiskAssessments
    ) {}

    public BuiltGraph build(
            UUID snapshotId,
            Project project,
            ProjectSource source,
            Scan scan,
            GraphTopologyExtractor.ExtractedTopology topology,
            AssetContextEntity assetContext,
            List<SbomComponent> sbomComponents,
            List<SbomDependencyEdgeEntity> sbomEdges,
            List<ComponentVulnerabilityEntity> componentVulns,
            List<Finding> findings,
            Map<UUID, FindingRiskAssessmentEntity> latestAssessmentsByFinding,
            Instant timestamp
    ) {
        UUID orgId = project.getOrganization().getId();
        UUID projId = project.getId();
        GraphNodeFactory nodeFactory = new GraphNodeFactory(snapshotId, orgId, projId, objectMapper);
        GraphEdgeFactory edgeFactory = new GraphEdgeFactory(snapshotId, orgId, projId);
        List<SecurityGraphEvidenceEntity> evidenceList = new ArrayList<>();

        // 1. Project & Source Revision anchors
        SecurityGraphNodeEntity projectNode = nodeFactory.getOrCreate(
                "project:" + projId, GraphNodeType.PROJECT, project.getName(),
                null, RiskEvidenceState.KNOWN, "NONE",
                Map.of("technology", project.getTechnology() != null ? project.getTechnology() : "Unknown")
        );

        SecurityGraphNodeEntity sourceNode = null;
        if (source != null) {
            String srcName = source.getOriginalFilename() != null && !source.getOriginalFilename().isBlank()
                    ? source.getOriginalFilename() : source.getLabel();
            sourceNode = nodeFactory.getOrCreate(
                    "source:" + source.getId(), GraphNodeType.SOURCE_REVISION,
                    srcName + " (" + source.getType() + ")",
                    srcName, RiskEvidenceState.KNOWN, "NONE",
                    Map.of("sha256", source.getSha256Digest() != null ? source.getSha256Digest() : "")
            );
            edgeFactory.addEdge(projectNode, sourceNode, GraphEdgeType.CONTAINS, false,
                    srcName, "CONFIRMED", timestamp, "PROJECT_SOURCE",
                    "Project owns scanned immutable source revision");
        }

        // 2. Authorized Asset Context node
        SecurityGraphNodeEntity assetNode = null;
        if (assetContext != null && assetContext.getConfiguredAt() != null) {
            String label = (assetContext.getEnvironmentTier() != null ? assetContext.getEnvironmentTier() : "UNKNOWN")
                    + " / " + (assetContext.getBusinessCriticality() != null ? assetContext.getBusinessCriticality() : "UNKNOWN");
            assetNode = nodeFactory.getOrCreate(
                    "asset-context:" + projId, GraphNodeType.ASSET_CONTEXT, "Asset: " + label,
                    "authorized-owner-config", RiskEvidenceState.KNOWN,
                    "CRITICAL".equals(assetContext.getBusinessCriticality()) ? "HIGH" : "MEDIUM",
                    Map.of(
                            "environmentTier", String.valueOf(assetContext.getEnvironmentTier()),
                            "businessCriticality", String.valueOf(assetContext.getBusinessCriticality()),
                            "dataSensitivity", String.valueOf(assetContext.getDataSensitivity())
                    )
            );
            edgeFactory.addEdge(projectNode, assetNode, GraphEdgeType.HAS_ASSET_CONTEXT, false,
                    "authorized-owner-config", "CONFIRMED", assetContext.getConfiguredAt(),
                    "ASSET_CONTEXT_REGISTRY", "Owner-declared business criticality and sensitivity context");
        }

        // 3. Workloads, Containers, Images, Privileges, Host Resources, Compose Exposures
        Map<String, SecurityGraphNodeEntity> workloadNodesByStable = new LinkedHashMap<>();
        Map<String, SecurityGraphNodeEntity> workloadNodesByServiceName = new LinkedHashMap<>();
        List<WorkloadEntry> workloadEntries = new ArrayList<>();

        for (GraphTopologyExtractor.WorkloadDecl w : topology.workloads()) {
            SecurityGraphNodeEntity wNode = nodeFactory.getOrCreate(
                    "workload:" + w.stableName(), GraphNodeType.DEPLOYMENT_WORKLOAD,
                    w.stableName(), w.filePath(),
                    w.hasTemplates() ? RiskEvidenceState.STALE : RiskEvidenceState.KNOWN,
                    "NONE",
                    Map.of("kind", w.kind(), "labels", w.labels(), "hasTemplates", w.hasTemplates())
            );
            workloadNodesByStable.put(w.stableName(), wNode);
            workloadEntries.add(new WorkloadEntry(w, wNode));
            if (w.labels().containsKey("service")) {
                workloadNodesByServiceName.put(w.labels().get("service").toLowerCase(Locale.ROOT), wNode);
            }
            if (w.labels().containsKey("app")) {
                workloadNodesByServiceName.putIfAbsent(w.labels().get("app").toLowerCase(Locale.ROOT), wNode);
            }
            if (sourceNode != null) {
                edgeFactory.addEdge(sourceNode, wNode, GraphEdgeType.CONTAINS, false,
                        w.filePath(), "CONFIRMED", timestamp, "STATIC_MANIFEST_PARSE",
                        "Source revision declares workload in " + w.filePath());
            }

            if (w.hostNetwork() || w.hostPid()) {
                SecurityGraphNodeEntity privHost = nodeFactory.getOrCreate(
                        "privilege:" + w.stableName() + ":hostns", GraphNodeType.PRIVILEGE_CONTEXT,
                        "Host Namespace (" + (w.hostNetwork() ? "hostNetwork " : "") + (w.hostPid() ? "hostPID" : "") + ")",
                        w.filePath(), RiskEvidenceState.KNOWN, "HIGH", Map.of()
                );
                edgeFactory.addEdge(wNode, privHost, GraphEdgeType.HAS_PRIVILEGE_CONTEXT, true,
                        w.filePath(), "CONFIRMED", timestamp, "STATIC_POD_SPEC",
                        "Workload declares hostNetwork/hostPID sharing host kernel namespaces");
            }

            for (String net : w.networks()) {
                SecurityGraphNodeEntity netNode = nodeFactory.getOrCreate(
                        "network:" + net, GraphNodeType.NETWORK_BOUNDARY, "Compose Network: " + net,
                        w.filePath(), RiskEvidenceState.KNOWN, "LOW", Map.of()
                );
                edgeFactory.addEdge(wNode, netNode, GraphEdgeType.ASSOCIATED_WITH, true,
                        w.filePath(), "CONFIRMED", timestamp, "COMPOSE_NETWORK",
                        "Service attached to Compose network '" + net + "'");
            }

            for (String port : w.declaredPorts()) {
                boolean publicBind = !port.startsWith("127.0.0.1:") && !port.startsWith("localhost:");
                SecurityGraphNodeEntity expNode = nodeFactory.getOrCreate(
                        "exposure:compose:" + w.stableName() + ":" + port, GraphNodeType.POTENTIAL_EXPOSURE,
                        "Published Port " + port, w.filePath(), RiskEvidenceState.KNOWN,
                        publicBind ? "HIGH" : "LOW", Map.of("port", port, "publicBind", publicBind)
                );
                SecurityGraphEdgeEntity edge = edgeFactory.addEdge(
                        expNode, wNode, GraphEdgeType.EXPOSES_SERVICE, true,
                        w.filePath(), "CONFIRMED", timestamp, "COMPOSE_PORT_PUBLISH",
                        publicBind
                                ? "Docker Compose publishes host port " + port + " directly to workload"
                                : "Docker Compose binds localhost-only port " + port
                );
                if (edge != null) {
                    evidenceList.add(new SecurityGraphEvidenceEntity(
                            snapshotId, orgId, expNode.getId(), edge.getId(), w.filePath(), null,
                            "COMPOSE_PORT", "CONFIRMED", edge.getExplanation(), timestamp));
                }
            }

            for (String exPort : w.exposedPorts()) {
                SecurityGraphNodeEntity expNode = nodeFactory.getOrCreate(
                        "exposure:decl:" + w.stableName() + ":" + exPort, GraphNodeType.POTENTIAL_EXPOSURE,
                        "Declared Listener Port " + exPort, w.filePath(), RiskEvidenceState.KNOWN,
                        "MEDIUM", Map.of("port", exPort, "staticOnly", true)
                );
                edgeFactory.addEdge(expNode, wNode, GraphEdgeType.POTENTIALLY_REACHABLE, true,
                        w.filePath(), "POTENTIAL", timestamp, "DOCKERFILE_EXPOSE_OR_COMPOSE",
                        "Manifest declares container port " + exPort + " (static metadata; external routing not verified)");
            }

            for (GraphTopologyExtractor.ContainerDecl c : w.containers()) {
                SecurityGraphNodeEntity cNode = nodeFactory.getOrCreate(
                        "container:" + w.stableName() + ":" + c.name(), GraphNodeType.CONTAINER,
                        "Container: " + c.name(), c.filePath(), RiskEvidenceState.KNOWN, "NONE",
                        Map.of("user", c.user() != null ? c.user() : "default(root)")
                );
                edgeFactory.addEdge(wNode, cNode, GraphEdgeType.DECLARES, true,
                        c.filePath(), "CONFIRMED", timestamp, "WORKLOAD_CONTAINER",
                        "Workload runs container '" + c.name() + "'");

                if (c.image() != null && !c.image().isBlank()) {
                    SecurityGraphNodeEntity imgNode = nodeFactory.getOrCreate(
                            "image:" + c.image(), GraphNodeType.CONTAINER_IMAGE, c.image(),
                            c.filePath(), c.image().contains("${") ? RiskEvidenceState.UNKNOWN : RiskEvidenceState.KNOWN,
                            c.image().endsWith(":latest") ? "MEDIUM" : "NONE", Map.of("image", c.image())
                    );
                    edgeFactory.addEdge(cNode, imgNode, GraphEdgeType.DEPENDS_ON, true,
                            c.filePath(), c.image().contains("${") ? "UNKNOWN" : "CONFIRMED", timestamp,
                            "CONTAINER_IMAGE_REF", "Container instantiates image '" + c.image() + "'");
                }

                if (c.privileged() || (c.user() != null && (c.user().equalsIgnoreCase("root") || c.user().equals("0"))) || c.implicitRoot() || !c.addedCaps().isEmpty()) {
                    String pLabel = c.privileged() ? "Privileged Container (privileged: true)"
                            : (c.implicitRoot() ? "Implicit Default UID 0 (root)" : "Root / Elevated Capabilities " + c.addedCaps());
                    String certainty = c.implicitRoot() && !c.privileged() ? "INFERRED_DEFAULT" : "CONFIRMED";
                    SecurityGraphNodeEntity pNode = nodeFactory.getOrCreate(
                            "priv:" + w.stableName() + ":" + c.name(), GraphNodeType.PRIVILEGE_CONTEXT,
                            pLabel, c.filePath(), RiskEvidenceState.KNOWN,
                            c.privileged() ? "CRITICAL" : "HIGH", Map.of()
                    );
                    edgeFactory.addEdge(cNode, pNode, GraphEdgeType.HAS_PRIVILEGE_CONTEXT, true,
                            c.filePath(), certainty, timestamp, "CONTAINER_SECURITY_CONTEXT",
                            "Container security configuration yields " + pLabel);
                }

                if (c.readOnlyRootFs() || c.dropAllCaps() || (!c.privileged() && !c.implicitRoot() && !c.allowPrivilegeEscalation())) {
                    SecurityGraphNodeEntity ctrlNode = nodeFactory.getOrCreate(
                            "ctrl:" + w.stableName() + ":" + c.name(), GraphNodeType.SECURITY_CONTROL,
                            "Container Hardening (non-root / read-only / cap-drop)", c.filePath(),
                            RiskEvidenceState.KNOWN, "NONE", Map.of()
                    );
                    edgeFactory.addEdge(cNode, ctrlNode, GraphEdgeType.DECLARES_CONTROL, false,
                            c.filePath(), "CONFIRMED", timestamp, "STATIC_SECURITY_CONTROL",
                            "Container configures defensive runtime hardening controls");
                }

                for (String mount : c.volumeMounts()) {
                    boolean sensitiveHost = mount.contains("/var/run/docker.sock") || mount.contains("/etc") || mount.contains("hostPath:");
                    SecurityGraphNodeEntity hostNode = nodeFactory.getOrCreate(
                            "host-res:" + mount, GraphNodeType.HOST_RESOURCE, "Mount: " + mount,
                            c.filePath(), RiskEvidenceState.KNOWN, sensitiveHost ? "HIGH" : "LOW", Map.of("mount", mount)
                    );
                    edgeFactory.addEdge(cNode, hostNode, GraphEdgeType.MOUNTS_RESOURCE, true,
                            c.filePath(), "CONFIRMED", timestamp, "STATIC_VOLUME_MOUNT",
                            "Container declares host/volume mount: " + mount);
                }
            }
        }

        // Compose service depends_on edges
        for (GraphTopologyExtractor.WorkloadDecl w : topology.workloads()) {
            SecurityGraphNodeEntity fromW = workloadNodesByStable.get(w.stableName());
            for (String dep : w.dependsOn()) {
                SecurityGraphNodeEntity toW = workloadNodesByServiceName.get(dep.toLowerCase(Locale.ROOT));
                if (fromW != null && toW != null) {
                    edgeFactory.addEdge(fromW, toW, GraphEdgeType.DEPENDS_ON, true,
                            w.filePath(), "CONFIRMED", timestamp, "COMPOSE_DEPENDS_ON",
                            "Compose workload declares depends_on -> '" + dep + "'");
                }
            }
        }

        // 4. Kubernetes Services & Label Selector Matching + Ingress + NetworkPolicies
        Map<String, SecurityGraphNodeEntity> serviceNodesByName = new LinkedHashMap<>();
        int unresolvedSelectorCount = 0;

        for (GraphTopologyExtractor.ServiceDecl s : topology.services()) {
            boolean externalSvc = "LoadBalancer".equalsIgnoreCase(s.serviceType()) || "NodePort".equalsIgnoreCase(s.serviceType());
            SecurityGraphNodeEntity sNode = nodeFactory.getOrCreate(
                    "k8s-service:" + s.name(), GraphNodeType.SERVICE,
                    s.name() + " (" + s.serviceType() + ")", s.filePath(),
                    RiskEvidenceState.KNOWN, externalSvc ? "HIGH" : "LOW",
                    Map.of("serviceType", s.serviceType(), "ports", s.ports(), "selector", s.selector())
            );
            serviceNodesByName.put(s.name().toLowerCase(Locale.ROOT), sNode);

            if (externalSvc) {
                SecurityGraphNodeEntity extNode = nodeFactory.getOrCreate(
                        "exposure:k8s-svc:" + s.name(), GraphNodeType.POTENTIAL_EXPOSURE,
                        "Service Exposure: " + s.serviceType() + " (" + s.name() + ")", s.filePath(),
                        RiskEvidenceState.KNOWN, "HIGH", Map.of()
                );
                edgeFactory.addEdge(extNode, sNode, GraphEdgeType.EXPOSES_SERVICE, true,
                        s.filePath(), "CONFIRMED", timestamp, "K8S_SERVICE_TYPE",
                        "Kubernetes Service '" + s.name() + "' has external type " + s.serviceType());
            }

            List<WorkloadEntry> matchedWorkloads = matchSelector(s.selector(), workloadEntries);
            if (matchedWorkloads.isEmpty()) {
                unresolvedSelectorCount++;
                SecurityGraphNodeEntity unkNode = nodeFactory.getOrCreate(
                        "unknown:selector:" + s.name(), GraphNodeType.UNKNOWN_CONTEXT,
                        "Unresolved Selector for Service '" + s.name() + "'", s.filePath(),
                        RiskEvidenceState.UNKNOWN, "MEDIUM", Map.of("selector", s.selector())
                );
                edgeFactory.addEdge(sNode, unkNode, GraphEdgeType.AMBIGUOUS_ASSOCIATION, false,
                        s.filePath(), "UNKNOWN", timestamp, "UNRESOLVED_SELECTOR",
                        "Service selector matched zero parsed workloads in scanned manifests");
            } else {
                for (WorkloadEntry we : matchedWorkloads) {
                    edgeFactory.addEdge(sNode, we.node(), GraphEdgeType.ROUTES_TO, true,
                            s.filePath(), "CONFIRMED", timestamp, "K8S_SELECTOR_MATCH",
                            "Service selector " + s.selector() + " matches workload labels on " + we.decl().stableName());
                }
            }
        }

        for (GraphTopologyExtractor.IngressDecl ing : topology.ingresses()) {
            SecurityGraphNodeEntity ingNode = nodeFactory.getOrCreate(
                    "k8s-ingress:" + ing.name(), GraphNodeType.INGRESS,
                    "Ingress: " + ing.name() + (ing.hosts().isEmpty() ? "" : " [" + String.join(", ", ing.hosts()) + "]"),
                    ing.filePath(), RiskEvidenceState.KNOWN, ing.internal() ? "MEDIUM" : "CRITICAL",
                    Map.of("internal", ing.internal(), "hosts", ing.hosts())
            );
            for (String backend : ing.backendServices()) {
                SecurityGraphNodeEntity svcNode = serviceNodesByName.get(backend.toLowerCase(Locale.ROOT));
                if (svcNode != null) {
                    edgeFactory.addEdge(ingNode, svcNode, GraphEdgeType.ROUTES_TO, true,
                            ing.filePath(), "CONFIRMED", timestamp, "K8S_INGRESS_BACKEND",
                            "Kubernetes Ingress routes traffic to backend Service '" + backend + "'");
                }
            }
        }

        for (GraphTopologyExtractor.NetworkPolicyDecl np : topology.networkPolicies()) {
            SecurityGraphNodeEntity npNode = nodeFactory.getOrCreate(
                    "k8s-netpol:" + np.name(), GraphNodeType.SECURITY_CONTROL,
                    "NetworkPolicy: " + np.name(), np.filePath(), RiskEvidenceState.KNOWN, "NONE",
                    Map.of("podSelector", np.podSelector())
            );
            List<WorkloadEntry> targets = np.podSelector().isEmpty() ? workloadEntries : matchSelector(np.podSelector(), workloadEntries);
            if (targets.isEmpty()) {
                unresolvedSelectorCount++;
            } else {
                for (WorkloadEntry we : targets) {
                    edgeFactory.addEdge(npNode, we.node(), GraphEdgeType.POTENTIALLY_MITIGATES, false,
                            np.filePath(), "CONFIRMED", timestamp, "K8S_NETWORK_POLICY",
                            "NetworkPolicy declares ingress/egress segmentation rules for " + we.decl().stableName());
                }
            }
        }

        // 5. Software Components & SBOM Supply Chain Integration
        Map<String, SecurityGraphNodeEntity> compNodeByBomRef = new LinkedHashMap<>();
        Map<UUID, SecurityGraphNodeEntity> compNodeById = new LinkedHashMap<>();
        Map<String, SecurityGraphNodeEntity> compNodeByNameLower = new LinkedHashMap<>();
        int distinctWorkloads = workloadEntries.size();

        for (SbomComponent comp : sbomComponents) {
            SecurityGraphNodeEntity cNode = nodeFactory.getOrCreate(
                    "component:" + comp.getEcosystem() + ":" + comp.getName() + ":" + comp.getVersion(),
                    GraphNodeType.SOFTWARE_COMPONENT,
                    comp.getName() + "@" + comp.getVersion() + " (" + comp.getEcosystem() + ")",
                    comp.getPurl(), RiskEvidenceState.KNOWN,
                    comp.getVulnerabilitiesCount() > 0 ? "MEDIUM" : "NONE",
                    Map.of("ecosystem", comp.getEcosystem(), "dependencyType", comp.getDependencyType().name(), "license", comp.getLicense())
            );
            if (comp.getBomRef() != null) compNodeByBomRef.put(comp.getBomRef(), cNode);
            compNodeById.put(comp.getId(), cNode);
            compNodeByNameLower.putIfAbsent(comp.getName().toLowerCase(Locale.ROOT), cNode);

            // Only associate components with workloads when evidence supports it
            if (distinctWorkloads == 1) {
                edgeFactory.addEdge(workloadEntries.get(0).node(), cNode, GraphEdgeType.ASSOCIATED_WITH, true,
                        comp.getPurl(), "INFERRED_DEFAULT", timestamp, "SINGLE_WORKLOAD_SBOM",
                        "Project contains a single scanned workload associated with SBOM component " + comp.getName());
            } else if (distinctWorkloads > 1) {
                for (WorkloadEntry we : workloadEntries) {
                    edgeFactory.addEdge(we.node(), cNode, GraphEdgeType.AMBIGUOUS_ASSOCIATION, true,
                            comp.getPurl(), "AMBIGUOUS", timestamp, "MULTI_WORKLOAD_UNATTRIBUTED",
                            "Multiple workloads exist without verified binary-to-container SBOM attribution");
                }
            } else if (sourceNode != null) {
                edgeFactory.addEdge(sourceNode, cNode, GraphEdgeType.CONTAINS, true,
                        comp.getPurl(), "CONFIRMED", timestamp, "SOURCE_SBOM",
                        "Source SBOM inventories package " + comp.getName());
            }
        }

        for (SbomDependencyEdgeEntity edge : sbomEdges) {
            SecurityGraphNodeEntity targetNode = compNodeByBomRef.get(edge.getTargetRef());
            if (targetNode == null) continue;
            if ("ROOT_DEPENDS_ON".equals(edge.getRelationshipType())) {
                if (distinctWorkloads == 1) {
                    edgeFactory.addEdge(workloadEntries.get(0).node(), targetNode, GraphEdgeType.DEPENDS_ON, true,
                            "cyclonedx-dependencies", "CONFIRMED", timestamp, "CYCLONEDX_ROOT_DEP",
                            "CycloneDX declares root dependency on " + targetNode.getDisplayLabel());
                } else if (sourceNode != null) {
                    edgeFactory.addEdge(sourceNode, targetNode, GraphEdgeType.DEPENDS_ON, true,
                            "cyclonedx-dependencies", "CONFIRMED", timestamp, "CYCLONEDX_ROOT_DEP",
                            "CycloneDX declares direct dependency on " + targetNode.getDisplayLabel());
                }
            } else {
                SecurityGraphNodeEntity srcNode = compNodeByBomRef.get(edge.getSourceRef());
                if (srcNode != null && !srcNode.getId().equals(targetNode.getId())) {
                    edgeFactory.addEdge(srcNode, targetNode, GraphEdgeType.DEPENDS_ON, true,
                            "cyclonedx-dependencies", "CONFIRMED", timestamp, "CYCLONEDX_EDGE",
                            "CycloneDX dependency edge between packages");
                }
            }
        }

        // 6. Findings & Phase 5 DCRS Snapshot Linkage (never exposing raw secrets!)
        Map<UUID, List<UUID>> componentIdsByFinding = new HashMap<>();
        for (ComponentVulnerabilityEntity cv : componentVulns) {
            componentIdsByFinding.computeIfAbsent(cv.getFindingId(), k -> new ArrayList<>()).add(cv.getSbomComponentId());
        }

        boolean missingRiskAssessments = false;
        for (Finding f : findings) {
            FindingRiskAssessmentEntity assessment = latestAssessmentsByFinding.get(f.getId());
            if (assessment == null) missingRiskAssessments = true;

            GraphNodeType fType = switch (f.getType()) {
                case VULNERABILITY -> GraphNodeType.VULNERABILITY;
                case SECRET -> GraphNodeType.SECRET_FINDING;
                case MISCONFIGURATION, POLICY, LICENSE -> GraphNodeType.CONFIGURATION_FINDING;
            };

            String safeTitle = f.getType() == FindingType.SECRET
                    ? SecretRedactor.redactText(f.getTitle())
                    : f.getTitle();
            String label = (f.getCve() != null && !f.getCve().isBlank()) ? (f.getCve() + ": " + safeTitle) : safeTitle;

            Map<String, Object> fMeta = new LinkedHashMap<>();
            fMeta.put("status", f.getStatus().name());
            fMeta.put("type", f.getType().name());
            if (f.getRuleId() != null) fMeta.put("ruleId", f.getRuleId());
            if (f.getPackageName() != null) fMeta.put("packageName", f.getPackageName());

            SecurityGraphNodeEntity fNode = nodeFactory.getOrCreateFindingNode(
                    "finding:" + f.getId(), fType, label, f.getFilePath(),
                    f.getId(), f.getSeverity().name(), assessment, fMeta
            );

            boolean attached = false;
            List<UUID> linkedCompIds = componentIdsByFinding.getOrDefault(f.getId(), List.of());
            for (UUID cid : linkedCompIds) {
                SecurityGraphNodeEntity compNode = compNodeById.get(cid);
                if (compNode != null) {
                    edgeFactory.addEdge(compNode, fNode, GraphEdgeType.AFFECTED_BY, true,
                            f.getFilePath(), "CONFIRMED", timestamp, "PHASE4_PURL_CVE_CORRELATION",
                            "Package matched Phase 4 vulnerability correlation for " + (f.getCve() != null ? f.getCve() : f.getRuleId()));
                    attached = true;
                }
            }
            if (!attached && f.getPackageName() != null) {
                SecurityGraphNodeEntity byName = compNodeByNameLower.get(f.getPackageName().toLowerCase(Locale.ROOT));
                if (byName != null) {
                    edgeFactory.addEdge(byName, fNode, GraphEdgeType.AFFECTED_BY, true,
                            f.getFilePath(), "POTENTIAL", timestamp, "PACKAGE_NAME_MATCH",
                            "Finding references package '" + f.getPackageName() + "'");
                    attached = true;
                }
            }

            if (!attached && f.getFilePath() != null) {
                String normPath = f.getFilePath().replace('\\', '/').toLowerCase(Locale.ROOT);
                for (WorkloadEntry we : workloadEntries) {
                    String wp = we.decl().filePath().replace('\\', '/').toLowerCase(Locale.ROOT);
                    String wd = we.decl().directory().toLowerCase(Locale.ROOT);
                    if (normPath.equals(wp) || (!wd.isEmpty() && normPath.startsWith(wd + "/"))) {
                        edgeFactory.addEdge(we.node(), fNode, GraphEdgeType.HAS_FINDING, true,
                                f.getFilePath(), normPath.equals(wp) ? "CONFIRMED" : "POTENTIAL",
                                timestamp, "MANIFEST_PATH_MATCH",
                                "Static rule finding detected in workload manifest " + f.getFilePath());
                        attached = true;
                    }
                }
            }

            if (!attached) {
                SecurityGraphNodeEntity anchor = distinctWorkloads == 1
                        ? workloadEntries.get(0).node()
                        : (sourceNode != null ? sourceNode : projectNode);
                String cert = distinctWorkloads > 1 ? "AMBIGUOUS" : (distinctWorkloads == 1 ? "POTENTIAL" : "CONFIRMED");
                edgeFactory.addEdge(anchor, fNode, GraphEdgeType.HAS_FINDING, true,
                        f.getFilePath(), cert, timestamp, "PROJECT_SCAN_FINDING",
                        "Normalized scan finding recorded against scanned repository target");
            }
        }

        return new BuiltGraph(
                new ArrayList<>(nodeFactory.getNodesByStableKey().values()),
                new ArrayList<>(edgeFactory.getEdgesByCanonical().values()),
                evidenceList,
                unresolvedSelectorCount,
                missingRiskAssessments
        );
    }

    private record WorkloadEntry(GraphTopologyExtractor.WorkloadDecl decl, SecurityGraphNodeEntity node) {}

    private static List<WorkloadEntry> matchSelector(Map<String, String> selector, List<WorkloadEntry> workloads) {
        if (selector == null || selector.isEmpty()) return List.of();
        List<WorkloadEntry> matched = new ArrayList<>();
        for (WorkloadEntry w : workloads) {
            Map<String, String> labels = w.decl().labels();
            if (labels == null || labels.isEmpty()) continue;
            boolean allMatch = true;
            for (Map.Entry<String, String> req : selector.entrySet()) {
                if (!req.getValue().equals(labels.get(req.getKey()))) {
                    allMatch = false;
                    break;
                }
            }
            if (allMatch) matched.add(w);
        }
        return matched;
    }
}

package com.deployshield.risk;

import com.deployshield.project.SourceFile;
import com.deployshield.project.SourceFileRepository;
import com.deployshield.project.SourceStorageService;
import com.deployshield.scanner.rules.SafeYamlParser;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

/**
 * Safely extracts static container, Docker Compose, and Kubernetes deployment context evidence
 * from persisted source files without executing any uploaded code or container builds.
 */
@Component
public class StaticDeploymentContextExtractor {

    private static final long MAX_MANIFEST_BYTES = 512L * 1024L;
    private static final Pattern EXPOSE_PATTERN = Pattern.compile("(?i)^\\s*EXPOSE\\s+(.+)$");
    private static final Pattern USER_PATTERN = Pattern.compile("(?i)^\\s*USER\\s+([^\\s#]+)");

    private final SourceFileRepository sourceFileRepository;
    private final SourceStorageService storageService;

    public StaticDeploymentContextExtractor(
            SourceFileRepository sourceFileRepository,
            SourceStorageService storageService
    ) {
        this.sourceFileRepository = sourceFileRepository;
        this.storageService = storageService;
    }

    public List<DeploymentEvidenceEntity> extractFromSource(
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            UUID sourceId,
            Instant extractedAt
    ) {
        if (sourceId == null) {
            return List.of();
        }
        Path sourceDir = storageService.resolveSourceDir(organizationId, projectId, sourceId);
        if (!Files.isDirectory(sourceDir)) {
            return List.of();
        }
        List<SourceFile> files = sourceFileRepository.findAllBySourceIdAndProjectIdOrderByRelativePathAsc(sourceId, projectId);
        List<DeploymentEvidenceEntity> collected = new ArrayList<>();

        for (SourceFile sf : files) {
            if (sf.getSizeBytes() <= 0 || sf.getSizeBytes() > MAX_MANIFEST_BYTES) {
                continue;
            }
            String pathNorm = sf.getRelativePath().replace('\\', '/');
            String lower = pathNorm.toLowerCase(Locale.ROOT);
            boolean isDockerfile = lower.equals("dockerfile") || lower.endsWith("/dockerfile")
                    || lower.contains("dockerfile.") || lower.endsWith(".dockerfile");
            boolean isYaml = lower.endsWith(".yml") || lower.endsWith(".yaml");
            if (!isDockerfile && !isYaml) {
                continue;
            }

            try {
                Path target = storageService.resolveSafeTarget(sourceDir, pathNorm);
                if (!Files.isRegularFile(target) || Files.isSymbolicLink(target)) {
                    continue;
                }
                String content = Files.readString(target, StandardCharsets.UTF_8);
                if (isDockerfile) {
                    extractDockerfile(organizationId, projectId, scanId, sourceId, pathNorm, content, extractedAt, collected);
                } else {
                    extractYamlManifest(organizationId, projectId, scanId, sourceId, pathNorm, content, extractedAt, collected);
                }
            } catch (Exception ignored) {
                // Skip unreadable or path-rejected manifests cleanly
            }
        }
        return collected;
    }

    private void extractDockerfile(
            UUID orgId, UUID projId, UUID scanId, UUID srcId,
            String path, String content, Instant ts, List<DeploymentEvidenceEntity> out
    ) {
        String[] lines = content.split("\\R");
        boolean foundUser = false;
        String serviceName = inferServiceNameFromPath(path);

        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            int lineNo = i + 1;
            if (line.isEmpty() || line.startsWith("#")) continue;

            Matcher exposeMatcher = EXPOSE_PATTERN.matcher(line);
            if (exposeMatcher.matches()) {
                String ports = exposeMatcher.group(1).trim();
                out.add(new DeploymentEvidenceEntity(
                        orgId, projId, scanId, srcId,
                        "EXPOSURE", serviceName, path, lineNo, lineNo,
                        "Dockerfile", "dockerfile.expose", ports, "POTENTIAL",
                        new BigDecimal("0.4500"),
                        "Dockerfile EXPOSE " + ports + " declares container listener ports (not external ingress)", ts
                ));
            }

            Matcher userMatcher = USER_PATTERN.matcher(line);
            if (userMatcher.matches()) {
                foundUser = true;
                String user = userMatcher.group(1).trim();
                boolean isRoot = user.equalsIgnoreCase("root") || user.equals("0") || user.startsWith("0:");
                out.add(new DeploymentEvidenceEntity(
                        orgId, projId, scanId, srcId,
                        "PRIVILEGE", serviceName, path, lineNo, lineNo,
                        "Dockerfile", "dockerfile.user", user, "CONFIRMED",
                        isRoot ? new BigDecimal("0.9000") : new BigDecimal("0.1500"),
                        isRoot
                                ? "Dockerfile explicitly switches to root USER " + user
                                : "Dockerfile sets non-root runtime USER " + user,
                        ts
                ));
                if (!isRoot) {
                    out.add(new DeploymentEvidenceEntity(
                            orgId, projId, scanId, srcId,
                            "CONTROL", serviceName, path, lineNo, lineNo,
                            "Dockerfile", "control.non_root_user", user, "CONFIRMED",
                            new BigDecimal("0.7000"),
                            "Non-root container execution via USER " + user, ts
                    ));
                }
            }
        }

        if (!foundUser) {
            out.add(new DeploymentEvidenceEntity(
                    orgId, projId, scanId, srcId,
                    "PRIVILEGE", serviceName, path, 1, 1,
                    "Dockerfile", "dockerfile.user.implicit_root", "root (default)", "INFERRED_DEFAULT",
                    new BigDecimal("0.6800"),
                    "No non-root USER instruction in Dockerfile; base container images default to UID 0 (root)", ts
            ));
        }
    }

    @SuppressWarnings("unchecked")
    private void extractYamlManifest(
            UUID orgId, UUID projId, UUID scanId, UUID srcId,
            String path, String content, Instant ts, List<DeploymentEvidenceEntity> out
    ) {
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.contains("compose") && content.contains("services:")) {
            // Static compose parse
        } else if (!content.contains("kind:") && !content.contains("services:")) {
            return;
        }

        SafeYamlParser.ParseOutcome outcome = SafeYamlParser.parseAll(content);
        if (outcome.documents().isEmpty()) {
            return;
        }

        for (Object docObj : outcome.documents()) {
            if (!(docObj instanceof Map<?, ?> rawMap)) continue;
            Map<String, Object> doc = normalizeMap(rawMap);

            // Docker Compose structure
            if (doc.containsKey("services") && doc.get("services") instanceof Map<?, ?> rawServices) {
                Map<String, Object> services = normalizeMap(rawServices);
                for (Map.Entry<String, Object> entry : services.entrySet()) {
                    if (entry.getValue() instanceof Map<?, ?> svcRaw) {
                        extractComposeService(orgId, projId, scanId, srcId, path, entry.getKey(), normalizeMap(svcRaw), ts, out);
                    }
                }
            }

            // Kubernetes resource structure
            String kind = strVal(doc.get("kind"));
            if (kind != null) {
                extractK8sResource(orgId, projId, scanId, srcId, path, kind, doc, ts, out);
            }
        }
    }

    private void extractComposeService(
            UUID orgId, UUID projId, UUID scanId, UUID srcId,
            String path, String svcName, Map<String, Object> svc, Instant ts, List<DeploymentEvidenceEntity> out
    ) {
        if (svc.get("ports") instanceof List<?> ports && !ports.isEmpty()) {
            boolean publicBind = false;
            boolean localhostBind = true;
            StringBuilder summaryPorts = new StringBuilder();
            for (Object p : ports) {
                String ps = String.valueOf(p).trim();
                if (summaryPorts.length() > 0) summaryPorts.append(", ");
                summaryPorts.append(ps);
                if (!ps.startsWith("127.0.0.1:") && !ps.startsWith("localhost:")) {
                    publicBind = true;
                    localhostBind = false;
                }
            }
            out.add(new DeploymentEvidenceEntity(
                    orgId, projId, scanId, srcId,
                    "EXPOSURE", svcName, path, null, null,
                    "ComposeService", "compose.ports", summaryPorts.toString(), "CONFIRMED",
                    publicBind ? new BigDecimal("0.8200") : (localhostBind ? new BigDecimal("0.2200") : new BigDecimal("0.5000")),
                    publicBind
                            ? "Docker Compose service '" + svcName + "' publishes host ports (" + summaryPorts + ")"
                            : "Docker Compose service '" + svcName + "' binds localhost-only ports (" + summaryPorts + ")",
                    ts
            ));
        } else if (svc.get("expose") instanceof List<?> expose && !expose.isEmpty()) {
            out.add(new DeploymentEvidenceEntity(
                    orgId, projId, scanId, srcId,
                    "EXPOSURE", svcName, path, null, null,
                    "ComposeService", "compose.internal_expose", String.valueOf(expose), "CONFIRMED",
                    new BigDecimal("0.2800"),
                    "Docker Compose service '" + svcName + "' uses internal-only expose without host port publishing", ts
            ));
        }

        if (Boolean.TRUE.equals(svc.get("privileged"))) {
            out.add(new DeploymentEvidenceEntity(
                    orgId, projId, scanId, srcId,
                    "PRIVILEGE", svcName, path, null, null,
                    "ComposeService", "compose.privileged", "true", "CONFIRMED",
                    new BigDecimal("0.9800"),
                    "Docker Compose service '" + svcName + "' sets privileged: true", ts
            ));
        }
        if ("host".equalsIgnoreCase(strVal(svc.get("network_mode")))) {
            out.add(new DeploymentEvidenceEntity(
                    orgId, projId, scanId, srcId,
                    "PRIVILEGE", svcName, path, null, null,
                    "ComposeService", "compose.network_mode_host", "host", "CONFIRMED",
                    new BigDecimal("0.8500"),
                    "Docker Compose service '" + svcName + "' shares host network namespace", ts
            ));
        }
        if (svc.get("cap_add") instanceof List<?> caps && !caps.isEmpty()) {
            out.add(new DeploymentEvidenceEntity(
                    orgId, projId, scanId, srcId,
                    "PRIVILEGE", svcName, path, null, null,
                    "ComposeService", "compose.cap_add", String.valueOf(caps), "CONFIRMED",
                    new BigDecimal("0.8200"),
                    "Docker Compose service '" + svcName + "' adds Linux capabilities " + caps, ts
            ));
        }

        // Protective hardening controls in Compose
        boolean readOnly = Boolean.TRUE.equals(svc.get("read_only"));
        boolean dropAll = false;
        if (svc.get("cap_drop") instanceof List<?> drops) {
            for (Object d : drops) {
                if ("ALL".equalsIgnoreCase(String.valueOf(d))) dropAll = true;
            }
        }
        if (readOnly || dropAll) {
            out.add(new DeploymentEvidenceEntity(
                    orgId, projId, scanId, srcId,
                    "CONTROL", svcName, path, null, null,
                    "ComposeService", "control.compose_hardening",
                    (readOnly ? "read_only=true " : "") + (dropAll ? "cap_drop=ALL" : ""), "CONFIRMED",
                    new BigDecimal(readOnly && dropAll ? "0.8500" : "0.6000"),
                    "Compose service '" + svcName + "' configures runtime hardening ("
                            + (readOnly ? "read_only " : "") + (dropAll ? "cap_drop=ALL" : "") + ")",
                    ts
            ));
        }
    }

    private void extractK8sResource(
            UUID orgId, UUID projId, UUID scanId, UUID srcId,
            String path, String kind, Map<String, Object> doc, Instant ts, List<DeploymentEvidenceEntity> out
    ) {
        Map<String, Object> meta = asMap(doc.get("metadata"));
        Map<String, Object> spec = asMap(doc.get("spec"));
        String name = strVal(meta.get("name"));
        if (name == null) name = inferServiceNameFromPath(path);

        if ("Service".equalsIgnoreCase(kind)) {
            String svcType = strVal(spec.get("type"));
            if (svcType == null) svcType = "ClusterIP";
            boolean external = "LoadBalancer".equalsIgnoreCase(svcType) || "NodePort".equalsIgnoreCase(svcType);
            out.add(new DeploymentEvidenceEntity(
                    orgId, projId, scanId, srcId,
                    "EXPOSURE", name, path, null, null,
                    "KubernetesService", "k8s.service.type", svcType, "CONFIRMED",
                    external ? new BigDecimal("0.9200") : new BigDecimal("0.2500"),
                    "Kubernetes Service '" + name + "' type is " + svcType, ts
            ));
        } else if ("Ingress".equalsIgnoreCase(kind)) {
            Map<String, String> annotations = asStringMap(meta.get("annotations"));
            boolean internal = annotations.values().stream().anyMatch(v -> v.toLowerCase(Locale.ROOT).contains("internal"));
            out.add(new DeploymentEvidenceEntity(
                    orgId, projId, scanId, srcId,
                    "EXPOSURE", name, path, null, null,
                    "KubernetesIngress", "k8s.ingress", internal ? "internal" : "external", "CONFIRMED",
                    internal ? new BigDecimal("0.4500") : new BigDecimal("0.9500"),
                    "Kubernetes Ingress '" + name + "' configures " + (internal ? "internal" : "external HTTP(S)") + " routing", ts
            ));
        } else if ("NetworkPolicy".equalsIgnoreCase(kind)) {
            out.add(new DeploymentEvidenceEntity(
                    orgId, projId, scanId, srcId,
                    "CONTROL", name, path, null, null,
                    "KubernetesNetworkPolicy", "control.k8s.network_policy", "present", "CONFIRMED",
                    new BigDecimal("0.8000"),
                    "Kubernetes NetworkPolicy '" + name + "' defines pod network segmentation rules", ts
            ));
        } else if (List.of("Deployment", "StatefulSet", "DaemonSet", "Pod", "Job", "CronJob").contains(kind)) {
            Map<String, Object> podSpec = extractPodSpec(kind, spec);
            if (podSpec != null) {
                extractPodSecurity(orgId, projId, scanId, srcId, path, kind, name, podSpec, ts, out);
            }
        }
    }

    private void extractPodSecurity(
            UUID orgId, UUID projId, UUID scanId, UUID srcId,
            String path, String kind, String workloadName, Map<String, Object> podSpec,
            Instant ts, List<DeploymentEvidenceEntity> out
    ) {
        if (Boolean.TRUE.equals(podSpec.get("hostNetwork")) || Boolean.TRUE.equals(podSpec.get("hostPID"))) {
            out.add(new DeploymentEvidenceEntity(
                    orgId, projId, scanId, srcId,
                    "PRIVILEGE", workloadName, path, null, null,
                    "Kubernetes" + kind, "k8s.host_namespace", "hostNetwork/hostPID", "CONFIRMED",
                    new BigDecimal("0.9000"),
                    "Kubernetes " + kind + " '" + workloadName + "' enables hostNetwork or hostPID", ts
            ));
        }

        if (podSpec.get("containers") instanceof List<?> containers) {
            for (Object cObj : containers) {
                if (!(cObj instanceof Map<?, ?> rawC)) continue;
                Map<String, Object> c = normalizeMap(rawC);
                String cName = strVal(c.get("name")) != null ? strVal(c.get("name")) : workloadName;
                Map<String, Object> sc = asMap(c.get("securityContext"));
                if (sc.isEmpty()) continue;

                if (Boolean.TRUE.equals(sc.get("privileged"))) {
                    out.add(new DeploymentEvidenceEntity(
                            orgId, projId, scanId, srcId,
                            "PRIVILEGE", cName, path, null, null,
                            "Kubernetes" + kind, "k8s.container.privileged", "true", "CONFIRMED",
                            new BigDecimal("0.9800"),
                            "Container '" + cName + "' in " + kind + " '" + workloadName + "' runs privileged: true", ts
                    ));
                }
                if (Boolean.TRUE.equals(sc.get("runAsNonRoot"))
                        || Boolean.FALSE.equals(sc.get("allowPrivilegeEscalation"))
                        || Boolean.TRUE.equals(sc.get("readOnlyRootFilesystem"))) {
                    out.add(new DeploymentEvidenceEntity(
                            orgId, projId, scanId, srcId,
                            "CONTROL", cName, path, null, null,
                            "Kubernetes" + kind, "control.k8s.security_context", "hardened", "CONFIRMED",
                            new BigDecimal("0.8200"),
                            "Container '" + cName + "' enforces Kubernetes securityContext hardening (non-root / read-only / no privilege escalation)", ts
                    ));
                }
            }
        }
    }

    private static Map<String, Object> extractPodSpec(String kind, Map<String, Object> spec) {
        if ("Pod".equalsIgnoreCase(kind)) {
            return spec;
        }
        Map<String, Object> template = asMap(spec.get("template"));
        if (template.isEmpty() && "CronJob".equalsIgnoreCase(kind)) {
            Map<String, Object> jobTemplate = asMap(spec.get("jobTemplate"));
            Map<String, Object> jobSpec = asMap(jobTemplate.get("spec"));
            template = asMap(jobSpec.get("template"));
        }
        return asMap(template.get("spec"));
    }

    private static String inferServiceNameFromPath(String path) {
        String clean = path.replace('\\', '/');
        int slash = clean.lastIndexOf('/');
        if (slash > 0) {
            String dir = clean.substring(0, slash);
            int prev = dir.lastIndexOf('/');
            return prev >= 0 ? dir.substring(prev + 1) : dir;
        }
        return clean;
    }

    private static Map<String, Object> normalizeMap(Map<?, ?> raw) {
        Map<String, Object> out = new LinkedHashMap<>();
        raw.forEach((k, v) -> out.put(String.valueOf(k), v));
        return out;
    }

    private static Map<String, Object> asMap(Object raw) {
        return raw instanceof Map<?, ?> m ? normalizeMap(m) : Map.of();
    }

    private static Map<String, String> asStringMap(Object raw) {
        if (!(raw instanceof Map<?, ?> m)) return Map.of();
        Map<String, String> out = new LinkedHashMap<>();
        m.forEach((k, v) -> out.put(String.valueOf(k), String.valueOf(v)));
        return out;
    }

    private static String strVal(Object o) {
        return o == null ? null : String.valueOf(o).trim();
    }

    public static BigDecimal capUnit(BigDecimal v) {
        if (v == null) return BigDecimal.ZERO.setScale(4, RoundingMode.HALF_UP);
        return v.max(BigDecimal.ZERO).min(BigDecimal.ONE).setScale(4, RoundingMode.HALF_UP);
    }
}

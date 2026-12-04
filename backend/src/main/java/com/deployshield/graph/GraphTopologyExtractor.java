package com.deployshield.graph;

import com.deployshield.project.SourceFile;
import com.deployshield.project.SourceFileRepository;
import com.deployshield.project.SourceStorageService;
import com.deployshield.scanner.rules.SafeYamlParser;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

/**
 * Safely extracts structured static deployment topology (Dockerfile, Compose, Kubernetes)
 * for Phase 6 graph construction without executing manifests, Helm templates, or builds.
 */
@Component
public class GraphTopologyExtractor {

    private static final long MAX_BYTES = 512L * 1024L;
    private static final Pattern FROM_PATTERN = Pattern.compile("(?i)^\\s*FROM\\s+([^\\s]+)(?:\\s+AS\\s+([^\\s]+))?");
    private static final Pattern USER_PATTERN = Pattern.compile("(?i)^\\s*USER\\s+([^\\s#]+)");
    private static final Pattern EXPOSE_PATTERN = Pattern.compile("(?i)^\\s*EXPOSE\\s+(.+)$");
    private static final Pattern TEMPLATE_VAR = Pattern.compile("(\\{\\{[^}]+\\}\\}|\\$\\{[A-Za-z0-9_.:-]+\\})");

    private final SourceFileRepository sourceFileRepository;
    private final SourceStorageService storageService;

    public GraphTopologyExtractor(SourceFileRepository sourceFileRepository, SourceStorageService storageService) {
        this.sourceFileRepository = sourceFileRepository;
        this.storageService = storageService;
    }

    public record ContainerDecl(
            String name,
            String image,
            String user,
            boolean implicitRoot,
            boolean privileged,
            boolean allowPrivilegeEscalation,
            boolean readOnlyRootFs,
            boolean dropAllCaps,
            List<String> addedCaps,
            List<String> volumeMounts,
            String filePath,
            Integer lineNumber
    ) {}

    public record WorkloadDecl(
            String stableName,
            String kind,
            String filePath,
            String directory,
            Map<String, String> labels,
            List<ContainerDecl> containers,
            boolean hostNetwork,
            boolean hostPid,
            List<String> declaredPorts,
            List<String> exposedPorts,
            List<String> dependsOn,
            List<String> networks,
            boolean hasTemplates
    ) {}

    public record ServiceDecl(
            String name,
            String serviceType,
            Map<String, String> selector,
            List<String> ports,
            String filePath
    ) {}

    public record IngressDecl(
            String name,
            boolean internal,
            List<String> hosts,
            List<String> backendServices,
            String filePath
    ) {}

    public record NetworkPolicyDecl(
            String name,
            Map<String, String> podSelector,
            String filePath
    ) {}

    public record ExtractedTopology(
            List<WorkloadDecl> workloads,
            List<ServiceDecl> services,
            List<IngressDecl> ingresses,
            List<NetworkPolicyDecl> networkPolicies,
            List<String> unresolvedTemplates,
            List<String> parseErrors,
            int manifestFilesScanned
    ) {}

    public ExtractedTopology extract(UUID organizationId, UUID projectId, UUID sourceId) {
        List<WorkloadDecl> workloads = new ArrayList<>();
        List<ServiceDecl> services = new ArrayList<>();
        List<IngressDecl> ingresses = new ArrayList<>();
        List<NetworkPolicyDecl> networkPolicies = new ArrayList<>();
        Set<String> unresolvedTemplates = new LinkedHashSet<>();
        List<String> parseErrors = new ArrayList<>();
        int manifestCount = 0;

        if (sourceId == null) {
            return new ExtractedTopology(workloads, services, ingresses, networkPolicies, List.of(), parseErrors, 0);
        }
        Path sourceDir = storageService.resolveSourceDir(organizationId, projectId, sourceId);
        if (!Files.isDirectory(sourceDir)) {
            return new ExtractedTopology(workloads, services, ingresses, networkPolicies, List.of(), parseErrors, 0);
        }

        List<SourceFile> files = sourceFileRepository.findAllBySourceIdAndProjectIdOrderByRelativePathAsc(sourceId, projectId);
        for (SourceFile sf : files) {
            if (sf.getSizeBytes() <= 0 || sf.getSizeBytes() > MAX_BYTES) continue;
            String rel = sf.getRelativePath().replace('\\', '/');
            String lower = rel.toLowerCase(Locale.ROOT);
            boolean isDockerfile = lower.equals("dockerfile") || lower.endsWith("/dockerfile")
                    || lower.contains("dockerfile.") || lower.endsWith(".dockerfile");
            boolean isYaml = lower.endsWith(".yml") || lower.endsWith(".yaml");
            if (!isDockerfile && !isYaml) continue;

            try {
                Path target = storageService.resolveSafeTarget(sourceDir, rel);
                if (!Files.isRegularFile(target) || Files.isSymbolicLink(target)) continue;
                String content = Files.readString(target, StandardCharsets.UTF_8);

                Matcher tv = TEMPLATE_VAR.matcher(content);
                boolean fileHasTemplates = false;
                while (tv.find() && unresolvedTemplates.size() < 25) {
                    fileHasTemplates = true;
                    unresolvedTemplates.add(rel + ": " + tv.group(1));
                }

                if (isDockerfile) {
                    manifestCount++;
                    parseDockerfile(rel, content, fileHasTemplates, workloads);
                } else if (content.contains("kind:") || content.contains("services:")) {
                    manifestCount++;
                    parseYaml(rel, content, fileHasTemplates, workloads, services, ingresses, networkPolicies, parseErrors);
                }
            } catch (Exception ex) {
                parseErrors.add(rel + ": unreadable or invalid YAML");
            }
        }
        return new ExtractedTopology(
                workloads, services, ingresses, networkPolicies,
                new ArrayList<>(unresolvedTemplates), parseErrors, manifestCount
        );
    }

    private void parseDockerfile(String path, String content, boolean hasTemplates, List<WorkloadDecl> workloads) {
        String[] lines = content.split("\\R");
        String image = null;
        String user = null;
        int userLine = 1;
        List<String> exposePorts = new ArrayList<>();

        for (int i = 0; i < lines.length; i++) {
            String trimmed = lines[i].trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
            Matcher mf = FROM_PATTERN.matcher(trimmed);
            if (mf.matches()) {
                image = mf.group(1);
                user = null; // Multi-stage reset
            }
            Matcher mu = USER_PATTERN.matcher(trimmed);
            if (mu.matches()) {
                user = mu.group(1);
                userLine = i + 1;
            }
            Matcher me = EXPOSE_PATTERN.matcher(trimmed);
            if (me.matches()) {
                for (String p : me.group(1).trim().split("\\s+")) {
                    if (!p.isBlank()) exposePorts.add(p.trim());
                }
            }
        }

        String svcName = inferDirName(path);
        boolean implicitRoot = user == null;
        boolean isRoot = implicitRoot || user.equalsIgnoreCase("root") || user.equals("0") || user.startsWith("0:");
        ContainerDecl container = new ContainerDecl(
                svcName + "-container", image, user, implicitRoot, isRoot, false, false, false,
                List.of(), List.of(), path, userLine
        );
        workloads.add(new WorkloadDecl(
                "dockerfile:" + path, "Dockerfile", path, parentDir(path),
                Map.of("app", svcName), List.of(container), false, false, List.of(), exposePorts,
                List.of(), List.of(), hasTemplates
        ));
    }

    private void parseYaml(
            String path,
            String content,
            boolean hasTemplates,
            List<WorkloadDecl> workloads,
            List<ServiceDecl> services,
            List<IngressDecl> ingresses,
            List<NetworkPolicyDecl> policies,
            List<String> parseErrors
    ) {
        SafeYamlParser.ParseOutcome outcome = SafeYamlParser.parseAll(content);
        if (outcome.errorMessage() != null && outcome.documents().isEmpty()) {
            parseErrors.add(path + ": " + outcome.errorMessage());
            return;
        }
        for (Object docObj : outcome.documents()) {
            if (!(docObj instanceof Map<?, ?> rawMap)) continue;
            Map<String, Object> doc = normalizeMap(rawMap);
            if (doc.get("services") instanceof Map<?, ?> rawServices) {
                Map<String, Object> composeServices = normalizeMap(rawServices);
                for (Map.Entry<String, Object> entry : composeServices.entrySet()) {
                    if (entry.getValue() instanceof Map<?, ?> svcRaw) {
                        parseComposeService(path, entry.getKey(), normalizeMap(svcRaw), hasTemplates, workloads);
                    }
                }
            }
            String kind = str(doc.get("kind"));
            if (kind != null) {
                parseK8s(path, kind, doc, hasTemplates, workloads, services, ingresses, policies);
            }
        }
    }

    private void parseComposeService(
            String path, String svcName, Map<String, Object> svc, boolean hasTemplates, List<WorkloadDecl> workloads
    ) {
        String image = str(svc.get("image"));
        boolean priv = Boolean.TRUE.equals(svc.get("privileged"));
        boolean hostNet = "host".equalsIgnoreCase(str(svc.get("network_mode")));
        boolean hostPid = "host".equalsIgnoreCase(str(svc.get("pid")));
        boolean readOnly = Boolean.TRUE.equals(svc.get("read_only"));
        String user = str(svc.get("user"));

        List<String> addCaps = toStringList(svc.get("cap_add"));
        List<String> dropCaps = toStringList(svc.get("cap_drop"));
        boolean dropAll = dropCaps.stream().anyMatch(c -> "ALL".equalsIgnoreCase(c));
        List<String> volumes = toStringList(svc.get("volumes"));
        List<String> ports = toStringList(svc.get("ports"));
        List<String> exposes = toStringList(svc.get("expose"));
        List<String> nets = extractComposeNetworks(svc.get("networks"));
        List<String> depends = extractComposeDepends(svc.get("depends_on"));

        ContainerDecl c = new ContainerDecl(
                svcName, image, user, user == null, priv, priv, readOnly, dropAll,
                addCaps, volumes, path, null
        );
        workloads.add(new WorkloadDecl(
                "compose:" + path + ":" + svcName, "ComposeService", path, parentDir(path),
                Map.of("service", svcName), List.of(c), hostNet, hostPid, ports, exposes,
                depends, nets, hasTemplates
        ));
    }

    private void parseK8s(
            String path, String kind, Map<String, Object> doc, boolean hasTemplates,
            List<WorkloadDecl> workloads, List<ServiceDecl> services,
            List<IngressDecl> ingresses, List<NetworkPolicyDecl> policies
    ) {
        Map<String, Object> meta = asMap(doc.get("metadata"));
        Map<String, Object> spec = asMap(doc.get("spec"));
        String name = str(meta.get("name"));
        if (name == null) name = inferDirName(path);

        if ("Service".equalsIgnoreCase(kind)) {
            String svcType = str(spec.get("type"));
            if (svcType == null) svcType = "ClusterIP";
            Map<String, String> selector = asStringMap(spec.get("selector"));
            List<String> ports = new ArrayList<>();
            if (spec.get("ports") instanceof List<?> pList) {
                for (Object pObj : pList) {
                    if (pObj instanceof Map<?, ?> pm) {
                        ports.add(String.valueOf(pm.get("port")));
                    }
                }
            }
            services.add(new ServiceDecl(name, svcType, selector, ports, path));
        } else if ("Ingress".equalsIgnoreCase(kind)) {
            Map<String, String> ann = asStringMap(meta.get("annotations"));
            boolean internal = ann.values().stream().anyMatch(v -> v.toLowerCase(Locale.ROOT).contains("internal"));
            List<String> hosts = new ArrayList<>();
            List<String> backends = new ArrayList<>();
            if (spec.get("rules") instanceof List<?> rules) {
                for (Object rObj : rules) {
                    if (!(rObj instanceof Map<?, ?> rm)) continue;
                    Map<String, Object> rule = normalizeMap(rm);
                    if (rule.get("host") != null) hosts.add(String.valueOf(rule.get("host")));
                    Map<String, Object> http = asMap(rule.get("http"));
                    if (http.get("paths") instanceof List<?> paths) {
                        for (Object pObj : paths) {
                            if (!(pObj instanceof Map<?, ?> pm)) continue;
                            Map<String, Object> backend = asMap(normalizeMap(pm).get("backend"));
                            Map<String, Object> svc = asMap(backend.get("service"));
                            String bName = str(svc.get("name")) != null ? str(svc.get("name")) : str(backend.get("serviceName"));
                            if (bName != null) backends.add(bName);
                        }
                    }
                }
            }
            ingresses.add(new IngressDecl(name, internal, hosts, backends, path));
        } else if ("NetworkPolicy".equalsIgnoreCase(kind)) {
            Map<String, String> podSelector = asStringMap(asMap(spec.get("podSelector")).get("matchLabels"));
            policies.add(new NetworkPolicyDecl(name, podSelector, path));
        } else if (List.of("Deployment", "StatefulSet", "DaemonSet", "Pod", "Job", "CronJob").contains(kind)) {
            Map<String, Object> template = "Pod".equalsIgnoreCase(kind) ? doc : asMap(spec.get("template"));
            if ("CronJob".equalsIgnoreCase(kind)) {
                template = asMap(asMap(asMap(spec.get("jobTemplate")).get("spec")).get("template"));
            }
            Map<String, Object> tmplMeta = asMap(template.get("metadata"));
            Map<String, Object> podSpec = asMap(template.get("spec"));
            Map<String, String> labels = new LinkedHashMap<>(asStringMap(meta.get("labels")));
            labels.putAll(asStringMap(tmplMeta.get("labels")));

            boolean hostNet = Boolean.TRUE.equals(podSpec.get("hostNetwork"));
            boolean hostPid = Boolean.TRUE.equals(podSpec.get("hostPID"));

            Map<String, String> volumeSources = new LinkedHashMap<>();
            if (podSpec.get("volumes") instanceof List<?> vols) {
                for (Object vObj : vols) {
                    if (!(vObj instanceof Map<?, ?> vm)) continue;
                    Map<String, Object> vMap = normalizeMap(vm);
                    String vName = str(vMap.get("name"));
                    if (vMap.get("hostPath") instanceof Map<?, ?> hp) {
                        String hpPath = str(normalizeMap(hp).get("path"));
                        if (vName != null && hpPath != null) volumeSources.put(vName, "hostPath:" + hpPath);
                    }
                }
            }

            List<ContainerDecl> containers = new ArrayList<>();
            if (podSpec.get("containers") instanceof List<?> cList) {
                for (Object cObj : cList) {
                    if (!(cObj instanceof Map<?, ?> cm)) continue;
                    Map<String, Object> c = normalizeMap(cm);
                    String cName = str(c.get("name")) != null ? str(c.get("name")) : name;
                    String cImg = str(c.get("image"));
                    Map<String, Object> sc = asMap(c.get("securityContext"));
                    boolean priv = Boolean.TRUE.equals(sc.get("privileged"));
                    boolean allowEsc = !Boolean.FALSE.equals(sc.get("allowPrivilegeEscalation"));
                    boolean ro = Boolean.TRUE.equals(sc.get("readOnlyRootFilesystem"));
                    boolean runAsNonRoot = Boolean.TRUE.equals(sc.get("runAsNonRoot"));
                    String runAsUser = sc.get("runAsUser") != null ? String.valueOf(sc.get("runAsUser")) : (runAsNonRoot ? "non-root" : null);
                    Map<String, Object> caps = asMap(sc.get("capabilities"));
                    List<String> addCaps = toStringList(caps.get("add"));
                    boolean dropAll = toStringList(caps.get("drop")).stream().anyMatch(x -> "ALL".equalsIgnoreCase(x));

                    List<String> mounts = new ArrayList<>();
                    if (c.get("volumeMounts") instanceof List<?> vms) {
                        for (Object mObj : vms) {
                            if (mObj instanceof Map<?, ?> mm) {
                                String vn = str(mm.get("name"));
                                String mp = str(mm.get("mountPath"));
                                if (vn != null && volumeSources.containsKey(vn)) {
                                    mounts.add(volumeSources.get(vn) + " -> " + mp);
                                }
                            }
                        }
                    }
                    containers.add(new ContainerDecl(
                            cName, cImg, runAsUser, runAsUser == null && !runAsNonRoot,
                            priv, allowEsc, ro, dropAll, addCaps, mounts, path, null
                    ));
                }
            }
            workloads.add(new WorkloadDecl(
                    "k8s:" + kind + ":" + name, "Kubernetes" + kind, path, parentDir(path),
                    labels, containers, hostNet, hostPid, List.of(), List.of(), List.of(), List.of(), hasTemplates
            ));
        }
    }

    private static List<String> extractComposeNetworks(Object raw) {
        if (raw instanceof List<?> list) return toStringList(list);
        if (raw instanceof Map<?, ?> map) {
            List<String> keys = new ArrayList<>();
            map.keySet().forEach(k -> keys.add(String.valueOf(k)));
            return keys;
        }
        return List.of();
    }

    private static List<String> extractComposeDepends(Object raw) {
        if (raw instanceof List<?> list) return toStringList(list);
        if (raw instanceof Map<?, ?> map) {
            List<String> keys = new ArrayList<>();
            map.keySet().forEach(k -> keys.add(String.valueOf(k)));
            return keys;
        }
        return List.of();
    }

    private static List<String> toStringList(Object raw) {
        if (!(raw instanceof List<?> list)) return List.of();
        List<String> out = new ArrayList<>();
        for (Object item : list) out.add(String.valueOf(item));
        return out;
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

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o).trim();
    }

    private static String parentDir(String path) {
        int i = path.lastIndexOf('/');
        return i > 0 ? path.substring(0, i) : "";
    }

    private static String inferDirName(String path) {
        String p = parentDir(path);
        if (p.isEmpty()) return "root-service";
        int idx = p.lastIndexOf('/');
        return idx >= 0 ? p.substring(idx + 1) : p;
    }
}

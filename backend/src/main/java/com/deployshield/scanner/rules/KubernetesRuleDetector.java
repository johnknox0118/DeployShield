package com.deployshield.scanner.rules;

import com.deployshield.finding.NormalizedFindingCandidate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Multi-document static analyzer for Kubernetes workload manifests.
 */
public final class KubernetesRuleDetector {

    private static final Set<String> WORKLOAD_KINDS = Set.of(
            "Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob"
    );
    private static final Set<String> DANGEROUS_CAPABILITIES = Set.of(
            "ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "DAC_READ_SEARCH"
    );
    private static final Set<String> SENSITIVE_HOST_PATHS = Set.of(
            "/", "/var/run/docker.sock", "/etc", "/root", "/proc", "/sys", "/var/run"
    );

    private KubernetesRuleDetector() {
    }

    public static List<NormalizedFindingCandidate> analyze(String relativePath, String content) {
        SafeYamlParser.ParseOutcome parsed = SafeYamlParser.parseAll(content);
        if (!parsed.success()) {
            return List.of(StaticRuleHelper.malformedYamlObservation(relativePath, parsed.errorMessage()));
        }

        List<NormalizedFindingCandidate> findings = new ArrayList<>();
        for (Object doc : parsed.documents()) {
            if (!(doc instanceof Map<?, ?> root)) {
                continue;
            }
            String kind = StaticRuleHelper.stringValue(root.get("kind"));
            if (kind == null || !WORKLOAD_KINDS.contains(kind)) {
                continue;
            }
            String workloadName = extractMetadataName(root.get("metadata"), kind.toLowerCase(Locale.ROOT));
            Map<?, ?> podSpec = extractPodSpec(kind, root);
            if (podSpec == null) {
                continue;
            }
            analyzePodSpec(relativePath, kind, workloadName, podSpec, findings);
        }
        return findings;
    }

    private static String extractMetadataName(Object metadataObj, String fallback) {
        if (metadataObj instanceof Map<?, ?> meta) {
            String n = StaticRuleHelper.stringValue(meta.get("name"));
            if (n != null && !n.isBlank()) {
                return n;
            }
        }
        return fallback;
    }

    private static Map<?, ?> extractPodSpec(String kind, Map<?, ?> root) {
        if (!(root.get("spec") instanceof Map<?, ?> spec)) {
            return null;
        }
        if ("Pod".equals(kind)) {
            return spec;
        }
        if ("CronJob".equals(kind)) {
            if (spec.get("jobTemplate") instanceof Map<?, ?> jt
                    && jt.get("spec") instanceof Map<?, ?> jSpec
                    && jSpec.get("template") instanceof Map<?, ?> tpl
                    && tpl.get("spec") instanceof Map<?, ?> pSpec) {
                return pSpec;
            }
            return null;
        }
        if (spec.get("template") instanceof Map<?, ?> tpl
                && tpl.get("spec") instanceof Map<?, ?> pSpec) {
            return pSpec;
        }
        return null;
    }

    private static void analyzePodSpec(
            String relativePath,
            String kind,
            String workloadName,
            Map<?, ?> podSpec,
            List<NormalizedFindingCandidate> findings
    ) {
        String baseRes = kind + "/" + workloadName;
        Map<?, ?> podSecCtx = asMap(podSpec.get("securityContext"));

        if (Boolean.TRUE.equals(podSpec.get("hostNetwork"))) {
            findings.add(StaticRuleHelper.candidate(
                    "DS-K8S-004", baseRes + ".hostNetwork", relativePath, null,
                    baseRes + " enables hostNetwork: true."
            ));
        }
        if (Boolean.TRUE.equals(podSpec.get("hostPID"))) {
            findings.add(StaticRuleHelper.candidate(
                    "DS-K8S-004", baseRes + ".hostPID", relativePath, null,
                    baseRes + " enables hostPID: true."
            ));
        }

        checkVolumes(relativePath, baseRes, podSpec.get("volumes"), findings);

        boolean podRootUser = isZeroNumber(podSecCtx.get("runAsUser"));
        if (podRootUser) {
            findings.add(StaticRuleHelper.candidate(
                    "DS-K8S-002", baseRes, relativePath, null,
                    baseRes + " pod securityContext sets runAsUser: 0."
            ));
        }
        boolean podRunAsNonRoot = Boolean.TRUE.equals(podSecCtx.get("runAsNonRoot"))
                || isPositiveUser(podSecCtx.get("runAsUser"));

        analyzeContainerList(relativePath, baseRes, podSecCtx, podRunAsNonRoot, podSpec.get("containers"), findings);
        analyzeContainerList(relativePath, baseRes, podSecCtx, podRunAsNonRoot, podSpec.get("initContainers"), findings);
    }

    private static void analyzeContainerList(
            String relativePath,
            String baseRes,
            Map<?, ?> podSecCtx,
            boolean podRunAsNonRoot,
            Object containersObj,
            List<NormalizedFindingCandidate> findings
    ) {
        if (!(containersObj instanceof List<?> containers)) {
            return;
        }
        for (Object cObj : containers) {
            if (!(cObj instanceof Map<?, ?> container)) {
                continue;
            }
            String cName = StaticRuleHelper.stringValue(container.get("name"));
            if (cName == null || cName.isBlank()) {
                cName = "container";
            }
            String res = baseRes + "/" + cName;
            Map<?, ?> secCtx = asMap(container.get("securityContext"));

            if (Boolean.TRUE.equals(secCtx.get("privileged"))) {
                findings.add(StaticRuleHelper.candidate(
                        "DS-K8S-001", res, relativePath, null,
                        "Container '" + cName + "' in " + baseRes + " sets securityContext.privileged: true."
                ));
            }
            if (isZeroNumber(secCtx.get("runAsUser"))) {
                findings.add(StaticRuleHelper.candidate(
                        "DS-K8S-002", res, relativePath, null,
                        "Container '" + cName + "' in " + baseRes + " sets securityContext.runAsUser: 0."
                ));
            }
            if (Boolean.TRUE.equals(secCtx.get("allowPrivilegeEscalation"))) {
                findings.add(StaticRuleHelper.candidate(
                        "DS-K8S-003", res, relativePath, null,
                        "Container '" + cName + "' in " + baseRes + " sets allowPrivilegeEscalation: true."
                ));
            }

            checkCapabilities(relativePath, res, cName, secCtx.get("capabilities"), findings);

            String image = StaticRuleHelper.stringValue(container.get("image"));
            if (image != null && !image.isBlank() && !image.contains("{{") && !image.contains("$")
                    && isUnpinnedOrLatest(image)) {
                findings.add(StaticRuleHelper.candidate(
                        "DS-K8S-007", res, relativePath, null,
                        "Container '" + cName + "' references unpinned or :latest image '" + image + "'."
                ));
            }

            if (!Boolean.TRUE.equals(secCtx.get("readOnlyRootFilesystem"))) {
                findings.add(StaticRuleHelper.candidate(
                        "DS-K8S-008", res, relativePath, null,
                        "Container '" + cName + "' does not set securityContext.readOnlyRootFilesystem: true."
                ));
            }

            boolean containerNonRoot = Boolean.TRUE.equals(secCtx.get("runAsNonRoot"))
                    || isPositiveUser(secCtx.get("runAsUser"));
            boolean containerExplicitZero = isZeroNumber(secCtx.get("runAsUser")) || isZeroNumber(podSecCtx.get("runAsUser"));
            if (!podRunAsNonRoot && !containerNonRoot && !containerExplicitZero) {
                findings.add(StaticRuleHelper.candidate(
                        "DS-K8S-009", res, relativePath, null,
                        "Container '" + cName + "' lacks runAsNonRoot: true at pod or container level."
                ));
            }

            checkResources(relativePath, res, cName, container.get("resources"), findings);
        }
    }

    private static void checkVolumes(
            String relativePath,
            String baseRes,
            Object volumesObj,
            List<NormalizedFindingCandidate> findings
    ) {
        if (!(volumesObj instanceof List<?> volumes)) {
            return;
        }
        for (Object vObj : volumes) {
            if (!(vObj instanceof Map<?, ?> vol)) {
                continue;
            }
            if (vol.get("hostPath") instanceof Map<?, ?> hp) {
                String path = StaticRuleHelper.stringValue(hp.get("path"));
                if (path != null && isSensitiveHostPath(path)) {
                    findings.add(StaticRuleHelper.candidate(
                            "DS-K8S-005", baseRes, relativePath, null,
                            baseRes + " mounts sensitive hostPath '" + path + "'."
                    ));
                }
            }
        }
    }

    private static void checkCapabilities(
            String relativePath,
            String res,
            String cName,
            Object capsObj,
            List<NormalizedFindingCandidate> findings
    ) {
        if (!(capsObj instanceof Map<?, ?> caps) || !(caps.get("add") instanceof List<?> addList)) {
            return;
        }
        for (Object item : addList) {
            String cap = StaticRuleHelper.stringValue(item);
            if (cap == null) {
                continue;
            }
            String upper = cap.trim().toUpperCase(Locale.ROOT);
            if (upper.startsWith("CAP_")) {
                upper = upper.substring(4);
            }
            if (DANGEROUS_CAPABILITIES.contains(upper)) {
                findings.add(StaticRuleHelper.candidate(
                        "DS-K8S-006", res, relativePath, null,
                        "Container '" + cName + "' adds dangerous Linux capability '" + cap + "'."
                ));
            }
        }
    }

    private static void checkResources(
            String relativePath,
            String res,
            String cName,
            Object resourcesObj,
            List<NormalizedFindingCandidate> findings
    ) {
        if (!(resourcesObj instanceof Map<?, ?> resources)) {
            findings.add(StaticRuleHelper.candidate(
                    "DS-K8S-010", res, relativePath, null,
                    "Container '" + cName + "' omits resources requests and limits."
            ));
            return;
        }
        Map<?, ?> requests = asMap(resources.get("requests"));
        Map<?, ?> limits = asMap(resources.get("limits"));
        if (requests.isEmpty() || limits.isEmpty()) {
            findings.add(StaticRuleHelper.candidate(
                    "DS-K8S-010", res, relativePath, null,
                    "Container '" + cName + "' does not define both resources.requests and resources.limits."
            ));
        }
    }

    private static boolean isSensitiveHostPath(String path) {
        String norm = path.trim().replace('\\', '/');
        for (String s : SENSITIVE_HOST_PATHS) {
            if ("/".equals(s)) {
                if ("/".equals(norm)) {
                    return true;
                }
            } else if (norm.equals(s) || norm.startsWith(s + "/")) {
                return true;
            }
        }
        return false;
    }

    private static boolean isUnpinnedOrLatest(String image) {
        if (image.contains("@sha256:")) {
            return false;
        }
        int lastSlash = image.lastIndexOf('/');
        int colon = image.lastIndexOf(':');
        if (colon <= lastSlash) {
            return true;
        }
        String tag = image.substring(colon + 1).trim().toLowerCase(Locale.ROOT);
        return tag.isEmpty() || "latest".equals(tag);
    }

    private static boolean isZeroNumber(Object val) {
        if (val instanceof Number n) {
            return n.longValue() == 0L;
        }
        return val instanceof String s && "0".equals(s.trim());
    }

    private static boolean isPositiveUser(Object val) {
        if (val instanceof Number n) {
            return n.longValue() > 0L;
        }
        if (val instanceof String s) {
            try {
                return Long.parseLong(s.trim()) > 0L;
            } catch (NumberFormatException ignored) {
                return false;
            }
        }
        return false;
    }

    private static Map<?, ?> asMap(Object obj) {
        return obj instanceof Map<?, ?> m ? m : Map.of();
    }
}

package com.deployshield.scanner.rules;

import com.deployshield.finding.NormalizedFindingCandidate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Static security rule analyzer for Docker Compose YAML manifests.
 */
public final class DockerComposeRuleDetector {

    private static final Set<String> DANGEROUS_CAPABILITIES = Set.of(
            "ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "DAC_READ_SEARCH"
    );
    private static final Set<String> SENSITIVE_HOST_PATHS = Set.of(
            "/", "/etc", "/root", "/proc", "/sys", "/var/run", "/boot", "/dev"
    );

    private DockerComposeRuleDetector() {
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
            Object servicesObj = root.get("services");
            if (!(servicesObj instanceof Map<?, ?> services)) {
                continue;
            }
            for (Map.Entry<?, ?> svcEntry : services.entrySet()) {
                String svcName = String.valueOf(svcEntry.getKey());
                if (!(svcEntry.getValue() instanceof Map<?, ?> svc)) {
                    continue;
                }
                analyzeService(relativePath, svcName, svc, findings);
            }
        }
        return findings;
    }

    private static void analyzeService(
            String relativePath,
            String svcName,
            Map<?, ?> svc,
            List<NormalizedFindingCandidate> findings
    ) {
        String resource = "service/" + svcName;

        if (Boolean.TRUE.equals(svc.get("privileged"))) {
            findings.add(StaticRuleHelper.candidate(
                    "DS-COMP-001", resource, relativePath, null,
                    "Compose service '" + svcName + "' sets privileged: true."
            ));
        }

        checkVolumes(relativePath, svcName, resource, svc.get("volumes"), findings);

        String netMode = StaticRuleHelper.stringValue(svc.get("network_mode"));
        if ("host".equalsIgnoreCase(netMode)) {
            findings.add(StaticRuleHelper.candidate(
                    "DS-COMP-004", resource, relativePath, null,
                    "Compose service '" + svcName + "' sets network_mode: host."
            ));
        }

        String pidMode = StaticRuleHelper.stringValue(svc.get("pid"));
        if ("host".equalsIgnoreCase(pidMode)) {
            findings.add(StaticRuleHelper.candidate(
                    "DS-COMP-005", resource, relativePath, null,
                    "Compose service '" + svcName + "' sets pid: host."
            ));
        }

        checkCaps(relativePath, svcName, resource, svc.get("cap_add"), findings);

        String user = StaticRuleHelper.stringValue(svc.get("user"));
        if (user != null && !user.contains("${") && isRootUser(user)) {
            findings.add(StaticRuleHelper.candidate(
                    "DS-COMP-007", resource, relativePath, null,
                    "Compose service '" + svcName + "' sets user: '" + user + "'."
            ));
        }

        checkPorts(relativePath, svcName, resource, svc.get("ports"), findings);

        if (!hasResourceLimits(svc)) {
            findings.add(StaticRuleHelper.candidate(
                    "DS-COMP-009", resource, relativePath, null,
                    "Compose service '" + svcName + "' omits mem_limit and deploy.resources.limits."
            ));
        }
    }

    private static void checkVolumes(
            String relativePath,
            String svcName,
            String resource,
            Object volumesObj,
            List<NormalizedFindingCandidate> findings
    ) {
        if (!(volumesObj instanceof List<?> volumes)) {
            return;
        }
        for (Object v : volumes) {
            String hostSource = null;
            if (v instanceof String s) {
                hostSource = extractShortVolumeSource(s);
            } else if (v instanceof Map<?, ?> m) {
                String type = StaticRuleHelper.stringValue(m.get("type"));
                if (type == null || "bind".equalsIgnoreCase(type)) {
                    hostSource = StaticRuleHelper.stringValue(m.get("source"));
                }
            }
            if (hostSource == null || hostSource.isBlank() || hostSource.contains("${")) {
                continue;
            }
            String norm = hostSource.trim().replace('\\', '/');
            if (norm.contains("docker.sock")) {
                findings.add(StaticRuleHelper.candidate(
                        "DS-COMP-002", resource, relativePath, null,
                        "Compose service '" + svcName + "' bind-mounts Docker socket (" + norm + ")."
                ));
            } else if (isSensitiveHostPath(norm)) {
                findings.add(StaticRuleHelper.candidate(
                        "DS-COMP-003", resource, relativePath, null,
                        "Compose service '" + svcName + "' mounts sensitive host path '" + norm + "'."
                ));
            }
        }
    }

    private static String extractShortVolumeSource(String spec) {
        String s = spec.trim();
        if (s.startsWith("./") || s.startsWith(".\\") || !s.contains(":")) {
            return null;
        }
        int idx = s.indexOf(':');
        // Distinguish Windows-like C:\ vs named volume or /path:dest
        if (idx == 1 && Character.isLetter(s.charAt(0))) {
            int second = s.indexOf(':', 2);
            return second > 0 ? s.substring(0, second) : s;
        }
        String src = s.substring(0, idx);
        return src.startsWith("/") ? src : null;
    }

    private static boolean isSensitiveHostPath(String normPath) {
        for (String sensitive : SENSITIVE_HOST_PATHS) {
            if ("/".equals(sensitive)) {
                if ("/".equals(normPath)) {
                    return true;
                }
            } else if (normPath.equals(sensitive) || normPath.startsWith(sensitive + "/")) {
                return true;
            }
        }
        return false;
    }

    private static void checkCaps(
            String relativePath,
            String svcName,
            String resource,
            Object capAddObj,
            List<NormalizedFindingCandidate> findings
    ) {
        if (!(capAddObj instanceof List<?> caps)) {
            return;
        }
        for (Object capObj : caps) {
            String cap = StaticRuleHelper.stringValue(capObj);
            if (cap == null) {
                continue;
            }
            String upper = cap.trim().toUpperCase(Locale.ROOT);
            if (upper.startsWith("CAP_")) {
                upper = upper.substring(4);
            }
            if (DANGEROUS_CAPABILITIES.contains(upper)) {
                findings.add(StaticRuleHelper.candidate(
                        "DS-COMP-006", resource, relativePath, null,
                        "Compose service '" + svcName + "' requests Linux capability '" + cap + "'."
                ));
            }
        }
    }

    private static void checkPorts(
            String relativePath,
            String svcName,
            String resource,
            Object portsObj,
            List<NormalizedFindingCandidate> findings
    ) {
        if (!(portsObj instanceof List<?> ports)) {
            return;
        }
        for (Object pObj : ports) {
            if (pObj instanceof String raw) {
                String p = raw.trim();
                if (p.contains("${")) {
                    continue;
                }
                if (p.startsWith("0.0.0.0:") || (!p.startsWith("127.0.0.1:") && !p.startsWith("[::1]:") && p.contains(":"))) {
                    findings.add(StaticRuleHelper.candidate(
                            "DS-COMP-008", resource, relativePath, null,
                            "Compose service '" + svcName + "' exposes port mapping '" + p + "' on all interfaces."
                    ));
                    return;
                }
            } else if (pObj instanceof Map<?, ?> m) {
                String hostIp = StaticRuleHelper.stringValue(m.get("host_ip"));
                if (hostIp == null || "0.0.0.0".equals(hostIp)) {
                    findings.add(StaticRuleHelper.candidate(
                            "DS-COMP-008", resource, relativePath, null,
                            "Compose service '" + svcName + "' publishes container port without loopback host_ip binding."
                    ));
                    return;
                }
            }
        }
    }

    private static boolean hasResourceLimits(Map<?, ?> svc) {
        if (svc.containsKey("mem_limit") || svc.containsKey("cpus")) {
            return true;
        }
        if (svc.get("deploy") instanceof Map<?, ?> deploy
                && deploy.get("resources") instanceof Map<?, ?> resources
                && resources.get("limits") instanceof Map<?, ?> limits
                && !limits.isEmpty()) {
            return true;
        }
        return false;
    }

    private static boolean isRootUser(String user) {
        String u = user.trim().toLowerCase(Locale.ROOT);
        String uid = u.contains(":") ? u.substring(0, u.indexOf(':')).trim() : u;
        return "0".equals(uid) || "root".equals(uid);
    }
}

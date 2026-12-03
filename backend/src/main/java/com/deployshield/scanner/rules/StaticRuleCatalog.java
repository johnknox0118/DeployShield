package com.deployshield.scanner.rules;

import com.deployshield.finding.FindingType;
import com.deployshield.finding.Severity;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

public final class StaticRuleCatalog {

    public static final String ENGINE_NAME = "deployshield-static-rules";
    public static final String ENGINE_VERSION = "1.0.0";

    private static final Map<String, StaticRuleDefinition> RULES;

    static {
        Map<String, StaticRuleDefinition> m = new LinkedHashMap<>();

        // Dockerfile rules
        reg(m, new StaticRuleDefinition(
                "DS-DOCKER-001",
                "Dockerfile final stage runs explicitly as root user",
                "The final runtime stage sets USER root or USER 0, granting container processes root UID privileges.",
                FindingType.MISCONFIGURATION,
                "Dockerfile",
                Severity.HIGH,
                "Final stage USER instruction resolved to root or 0.",
                "Create a dedicated unprivileged user/group and add a non-root USER instruction in the final runtime stage.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 4.1",
                "Does not inspect entrypoint scripts that drop privileges dynamically at container runtime."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-DOCKER-002",
                "Dockerfile final stage lacks an explicit non-root USER instruction",
                "No USER instruction is declared in the final runtime stage; container execution may default to root unless inherited from base image.",
                FindingType.MISCONFIGURATION,
                "Dockerfile",
                Severity.MEDIUM,
                "Absence of USER instruction in the final runtime stage.",
                "Set an explicit non-root USER (e.g. USER 10001:10001) in the final Dockerfile stage.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 4.1",
                "Inherited non-root USER directives inside upstream base images cannot be verified without fetching image config."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-DOCKER-003",
                "Dockerfile FROM uses unpinned or latest image tag",
                "Base image omits a tag, uses :latest, or is not pinned to an immutable SHA-256 digest.",
                FindingType.MISCONFIGURATION,
                "Dockerfile",
                Severity.MEDIUM,
                "FROM instruction referencing unpinned tag or :latest (excluding FROM scratch or named stage alias).",
                "Pin base images to an explicit version tag and preferably a @sha256 immutable digest.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 4.2",
                "Variable tags (${BASE_TAG}) are treated as non-deterministic unless supplied safely during build."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-DOCKER-004",
                "Dockerfile uses ADD with remote URL",
                "ADD fetches remote artifacts over HTTP/HTTPS without built-in checksum verification or cache transparency.",
                FindingType.MISCONFIGURATION,
                "Dockerfile",
                Severity.MEDIUM,
                "ADD instruction whose source argument starts with http:// or https://.",
                "Prefer COPY for local artifacts, or download inside RUN with explicit SHA-256 checksum verification.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 4.9",
                "Local tar extraction via ADD is not flagged as a remote fetch."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-DOCKER-005",
                "Dockerfile final stage misses HEALTHCHECK instruction",
                "Container image defines no HEALTHCHECK directive for orchestrator/runtime liveness monitoring.",
                FindingType.MISCONFIGURATION,
                "Dockerfile",
                Severity.LOW,
                "Absence of HEALTHCHECK instruction in final runtime stage.",
                "Add a lightweight HEALTHCHECK directive or ensure Kubernetes liveness/readiness probes cover the workload.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 4.6",
                "Best-practice hardening observation; Kubernetes workloads typically configure probes via manifests."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-DOCKER-006",
                "Dockerfile grants world-writable permissions via chmod",
                "RUN instruction applies chmod 777 or chmod a+rwx, allowing arbitrary local tampering.",
                FindingType.MISCONFIGURATION,
                "Dockerfile",
                Severity.MEDIUM,
                "RUN command containing chmod 777, 0777, or a+rwx.",
                "Use least-privilege permissions (e.g. chmod 750 or 640) owned by the service user.",
                ENGINE_VERSION,
                "CWE-732",
                "Evaluated statically on RUN instruction text."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-DOCKER-007",
                "Dockerfile declares potentially sensitive ARG or ENV variable",
                "ARG or ENV name matches sensitive credential patterns and may leak secrets into image build layers or history.",
                FindingType.SECRET,
                "Dockerfile",
                Severity.HIGH,
                "ARG/ENV instruction naming PASSWORD, SECRET, TOKEN, PRIVATE_KEY, or API_KEY with inline non-placeholder value.",
                "Pass runtime secrets via orchestrator secret mounts or Docker BuildKit --mount=type=secret instead of ENV/ARG defaults.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 4.10 / CWE-798",
                "Empty declarations without defaults or obvious placeholders may be excluded."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-DOCKER-008",
                "Dockerfile pipes remote download directly into shell",
                "RUN downloads remote script and pipes it directly into sh/bash without signature or hash verification.",
                FindingType.MISCONFIGURATION,
                "Dockerfile",
                Severity.HIGH,
                "RUN instruction matching curl/wget piped to shell interpreter.",
                "Download verified artifacts with pinned checksums before execution.",
                ENGINE_VERSION,
                "CWE-494",
                "Multi-line custom scripts invoked indirectly are outside static shell AST scope."
        ));

        // Docker Compose rules
        reg(m, new StaticRuleDefinition(
                "DS-COMP-001",
                "Compose service enables privileged mode",
                "Service specifies privileged: true, disabling container isolation and granting broad host device/kernel access.",
                FindingType.MISCONFIGURATION,
                "Docker Compose YAML",
                Severity.CRITICAL,
                "services.<name>.privileged == true.",
                "Set privileged: false (or omit) and grant only minimal required capabilities.",
                ENGINE_VERSION,
                "CWE-250",
                "Variable values (${PRIV}) that are not literal true are ignored conservatively."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-COMP-002",
                "Compose service mounts Docker daemon socket",
                "Bind mounting /var/run/docker.sock grants container root-equivalent control over the Docker host.",
                FindingType.MISCONFIGURATION,
                "Docker Compose YAML",
                Severity.CRITICAL,
                "Service volume mounts /var/run/docker.sock or docker.sock.",
                "Remove Docker socket mounts or isolate via a dedicated rootless/remote proxy.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 5.31",
                "Checked on short-syntax strings and long-syntax volume source definitions."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-COMP-003",
                "Compose service mounts sensitive host filesystem path",
                "Service bind-mounts a sensitive host path (/, /etc, /root, /proc, /sys, /var/run).",
                FindingType.MISCONFIGURATION,
                "Docker Compose YAML",
                Severity.HIGH,
                "Service bind mount source matches sensitive host directory.",
                "Use named Docker volumes or narrowly scoped non-sensitive application data directories.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 5.5",
                "Bind paths using unexpanded variables cannot be resolved reliably."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-COMP-004",
                "Compose service shares host network namespace",
                "network_mode: host removes network isolation between the container and host interfaces.",
                FindingType.MISCONFIGURATION,
                "Docker Compose YAML",
                Severity.HIGH,
                "services.<name>.network_mode == host.",
                "Use an isolated user-defined Compose bridge network and publish only required ports.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 5.9",
                "Literal host check only."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-COMP-005",
                "Compose service shares host PID namespace",
                "pid: host exposes host processes to inspection/signaling from inside the container.",
                FindingType.MISCONFIGURATION,
                "Docker Compose YAML",
                Severity.HIGH,
                "services.<name>.pid == host.",
                "Remove pid: host so containers keep isolated PID namespaces.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 5.15",
                "Literal host check only."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-COMP-006",
                "Compose service adds dangerous Linux capabilities",
                "Service grants high-risk capabilities such as ALL, SYS_ADMIN, NET_ADMIN, SYS_PTRACE, or SYS_MODULE.",
                FindingType.MISCONFIGURATION,
                "Docker Compose YAML",
                Severity.HIGH,
                "services.<name>.cap_add contains high-risk Linux capability.",
                "Drop all capabilities via cap_drop: [ALL] and add only strictly required fine-grained capabilities.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 5.3",
                "Evaluated statically on cap_add entries."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-COMP-007",
                "Compose service explicitly runs as root user",
                "Service defines user: '0' or user: 'root'.",
                FindingType.MISCONFIGURATION,
                "Docker Compose YAML",
                Severity.MEDIUM,
                "services.<name>.user resolves to root or UID 0.",
                "Configure a non-root UID/GID (e.g. user: '10001:10001').",
                ENGINE_VERSION,
                "CIS Docker Benchmark 4.1",
                "Unresolved ${VAR} expressions are not flagged as root."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-COMP-008",
                "Compose service binds ports broadly on all interfaces",
                "Published host port binds to 0.0.0.0 or omits a loopback/interface bind IP.",
                FindingType.MISCONFIGURATION,
                "Docker Compose YAML",
                Severity.LOW,
                "Port entry binds on all interfaces (0.0.0.0:port or bare hostPort:containerPort).",
                "Bind local/admin service ports to 127.0.0.1 unless intentionally exposed through a reverse proxy.",
                ENGINE_VERSION,
                "CIS Docker Benchmark 5.13",
                "Intentional public ingress containers still trigger this low-severity review note."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-COMP-009",
                "Compose service omits resource memory/CPU limits",
                "No mem_limit, cpus, or deploy.resources.limits constraint is defined, permitting unbounded host resource consumption.",
                FindingType.MISCONFIGURATION,
                "Docker Compose YAML",
                Severity.LOW,
                "Service defines neither mem_limit nor deploy.resources.limits.",
                "Specify memory and CPU limits under deploy.resources.limits (or mem_limit/cpus).",
                ENGINE_VERSION,
                "CIS Docker Benchmark 5.10 / 5.11",
                "Best-practice hardening recommendation; Compose v2 vs Swarm syntax depends on deployment mode."
        ));

        // Kubernetes rules
        reg(m, new StaticRuleDefinition(
                "DS-K8S-001",
                "Kubernetes container runs in privileged mode",
                "Container securityContext sets privileged: true, bypassing pod sandbox isolation.",
                FindingType.MISCONFIGURATION,
                "Kubernetes YAML",
                Severity.CRITICAL,
                "container.securityContext.privileged == true.",
                "Set securityContext.privileged: false and drop unnecessary capabilities.",
                ENGINE_VERSION,
                "Kubernetes Pod Security Standards (Baseline/Restricted)",
                "Evaluated across Pod/Deployment/DaemonSet/StatefulSet/ReplicaSet/Job/CronJob specs."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-K8S-002",
                "Kubernetes pod or container explicitly runs as root UID 0",
                "securityContext sets runAsUser: 0.",
                FindingType.MISCONFIGURATION,
                "Kubernetes YAML",
                Severity.HIGH,
                "pod or container securityContext.runAsUser == 0.",
                "Set runAsNonRoot: true and specify a non-zero UID >= 10000.",
                ENGINE_VERSION,
                "Kubernetes Pod Security Standards (Restricted)",
                "Evaluated statically on YAML manifests without admission controller defaults."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-K8S-003",
                "Kubernetes container allows privilege escalation",
                "securityContext sets allowPrivilegeEscalation: true.",
                FindingType.MISCONFIGURATION,
                "Kubernetes YAML",
                Severity.HIGH,
                "container.securityContext.allowPrivilegeEscalation == true.",
                "Set allowPrivilegeEscalation: false explicitly on every container.",
                ENGINE_VERSION,
                "Kubernetes Pod Security Standards (Restricted)",
                "Explicit true check."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-K8S-004",
                "Kubernetes pod shares host network or PID namespace",
                "Pod spec enables hostNetwork: true or hostPID: true.",
                FindingType.MISCONFIGURATION,
                "Kubernetes YAML",
                Severity.HIGH,
                "podSpec.hostNetwork == true or podSpec.hostPID == true.",
                "Disable hostNetwork and hostPID to maintain pod network and process isolation.",
                ENGINE_VERSION,
                "Kubernetes Pod Security Standards (Baseline)",
                "Evaluated per host namespace field."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-K8S-005",
                "Kubernetes pod mounts sensitive hostPath volume",
                "Pod volume mounts sensitive host directory (/, /var/run/docker.sock, /etc, /root, /proc, /sys).",
                FindingType.MISCONFIGURATION,
                "Kubernetes YAML",
                Severity.HIGH,
                "volumes[].hostPath.path matches sensitive host path.",
                "Use PersistentVolumeClaims, ConfigMaps, Secrets, or emptyDir instead of hostPath.",
                ENGINE_VERSION,
                "Kubernetes Pod Security Standards (Baseline)",
                "Evaluated on literal hostPath values."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-K8S-006",
                "Kubernetes container adds dangerous Linux capabilities",
                "Container securityContext.capabilities.add includes ALL, SYS_ADMIN, NET_ADMIN, SYS_PTRACE, or SYS_MODULE.",
                FindingType.MISCONFIGURATION,
                "Kubernetes YAML",
                Severity.HIGH,
                "capabilities.add contains high-risk Linux capability.",
                "Drop ALL capabilities (`capabilities: { drop: [\"ALL\"] }`) and add only minimal required capabilities.",
                ENGINE_VERSION,
                "Kubernetes Pod Security Standards (Restricted)",
                "Static capability list inspection."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-K8S-007",
                "Kubernetes container uses unpinned or latest image tag",
                "Container image omits a tag, uses :latest, or is not digest-pinned.",
                FindingType.MISCONFIGURATION,
                "Kubernetes YAML",
                Severity.MEDIUM,
                "container.image lacks an explicit immutable version tag.",
                "Pin container images using an immutable version tag and SHA-256 digest.",
                ENGINE_VERSION,
                "CIS Kubernetes Benchmark 5.4",
                "Helm/Kustomize templates containing unrendered Go/env placeholders are skipped conservatively."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-K8S-008",
                "Kubernetes container lacks readOnlyRootFilesystem",
                "Container securityContext does not enforce readOnlyRootFilesystem: true.",
                FindingType.MISCONFIGURATION,
                "Kubernetes YAML",
                Severity.LOW,
                "container.securityContext.readOnlyRootFilesystem is not true.",
                "Set readOnlyRootFilesystem: true and mount emptyDir for writable temp directories.",
                ENGINE_VERSION,
                "CWE-732 / CIS Kubernetes Benchmark",
                "Hardening best practice; stateful containers may require explicit writable volume mounts."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-K8S-009",
                "Kubernetes container lacks explicit non-root enforcement",
                "Neither pod nor container securityContext sets runAsNonRoot: true (nor non-zero runAsUser).",
                FindingType.MISCONFIGURATION,
                "Kubernetes YAML",
                Severity.MEDIUM,
                "Missing runAsNonRoot: true on both pod and container securityContext.",
                "Set securityContext.runAsNonRoot: true at pod or container level.",
                ENGINE_VERSION,
                "Kubernetes Pod Security Standards (Restricted)",
                "Image-level USER directives are not resolved dynamically."
        ));
        reg(m, new StaticRuleDefinition(
                "DS-K8S-010",
                "Kubernetes container misses resource requests or limits",
                "Container omits resources.requests or resources.limits for CPU/memory.",
                FindingType.MISCONFIGURATION,
                "Kubernetes YAML",
                Severity.LOW,
                "Missing resources.requests or resources.limits in container spec.",
                "Define explicit CPU and memory requests and limits.",
                ENGINE_VERSION,
                "Kubernetes Resource Management Best Practices",
                "Namespace LimitRanges defined externally are not evaluated."
        ));

        RULES = Collections.unmodifiableMap(m);
    }

    private StaticRuleCatalog() {
    }

    private static void reg(Map<String, StaticRuleDefinition> map, StaticRuleDefinition def) {
        map.put(def.ruleId(), def);
    }

    public static StaticRuleDefinition get(String ruleId) {
        StaticRuleDefinition def = RULES.get(ruleId);
        if (def == null) {
            throw new IllegalArgumentException("Unknown static rule ID: " + ruleId);
        }
        return def;
    }

    public static Map<String, StaticRuleDefinition> all() {
        return RULES;
    }
}

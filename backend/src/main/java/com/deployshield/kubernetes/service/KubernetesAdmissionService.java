package com.deployshield.kubernetes.service;

import com.deployshield.artifact.service.ArtifactAuthorizationService;
import com.deployshield.config.KubernetesAdmissionProperties;
import com.deployshield.kubernetes.model.*;
import com.deployshield.kubernetes.repository.ClusterNamespaceBindingRepository;
import com.deployshield.kubernetes.repository.KubernetesAdmissionEventRepository;
import com.deployshield.kubernetes.repository.KubernetesClusterRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Evaluates Kubernetes AdmissionReview v1 payloads cleanly within bounded latency.
 * Inspects Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs,
 * and ephemeralContainers across containers[], initContainers[], and ephemeralContainers[].
 */
@Service
public class KubernetesAdmissionService {

    private static final Set<String> DANGEROUS_CAPABILITIES = Set.of("SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "ALL");
    private static final Set<String> SENSITIVE_HOST_PATHS = Set.of("/", "/etc", "/proc", "/sys", "/var/run", "/var/run/docker.sock", "/root");

    private final ClusterNamespaceBindingRepository bindingRepository;
    private final KubernetesAdmissionEventRepository admissionEventRepository;
    private final KubernetesClusterRepository clusterRepository;
    private final ArtifactAuthorizationService authorizationService;
    private final KubernetesAdmissionProperties admissionProperties;
    private final ObjectMapper objectMapper;

    public KubernetesAdmissionService(
            ClusterNamespaceBindingRepository bindingRepository,
            KubernetesAdmissionEventRepository admissionEventRepository,
            KubernetesClusterRepository clusterRepository,
            ArtifactAuthorizationService authorizationService,
            KubernetesAdmissionProperties admissionProperties,
            ObjectMapper objectMapper
    ) {
        this.bindingRepository = bindingRepository;
        this.admissionEventRepository = admissionEventRepository;
        this.clusterRepository = clusterRepository;
        this.authorizationService = authorizationService;
        this.admissionProperties = admissionProperties;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public ObjectNode review(KubernetesClusterEntity cluster, JsonNode reviewRequest) {
        long startNanos = System.nanoTime();
        JsonNode req = reviewRequest.path("request");
        String uid = req.path("uid").asText("unknown-uid");
        String operation = req.path("operation").asText("CREATE");
        String kind = req.path("kind").path("kind").asText("Pod");
        String namespace = req.path("namespace").asText("default");
        String resourceName = req.path("name").asText(req.path("object").path("metadata").path("name").asText("-"));
        boolean dryRun = req.path("dryRun").asBoolean(false);
        JsonNode obj = req.path("object");

        if (!admissionProperties.enabled()) {
            return buildResponse(uid, false, 503, "DeployShield admission enforcement is disabled by configuration.", List.of());
        }

        // 1. Always permit explicitly exempted system namespaces to keep cluster control plane healthy
        if (isExemptNamespace(cluster, namespace)) {
            long latencyMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
            persistAdmissionEvent(cluster, null, null, null, uid, operation, kind, namespace, resourceName,
                    dryRun, true, cluster.getEnforcementMode().name(), "ALLOWED_SYSTEM_EXEMPT",
                    latencyMs, List.of(), List.of(), "EXEMPT_NAMESPACE");
            return buildResponse(uid, true, 200, "System-exempt namespace allowed.", List.of());
        }

        ClusterNamespaceBindingEntity binding = bindingRepository
                .findByClusterIdAndNamespaceName(cluster.getId(), namespace.toLowerCase(Locale.ROOT))
                .orElse(null);

        ClusterEnforcementMode effectiveMode = resolveMode(cluster, binding);
        String effectiveEnv = binding != null ? binding.getEnvironment() : cluster.getEnvironment();
        UUID boundProjectId = binding != null ? binding.getProjectId() : null;

        List<String> denialReasons = new ArrayList<>();
        List<String> inspectedImages = new ArrayList<>();
        UUID matchedAuthId = null;
        UUID matchedArtifactId = null;
        UUID matchedProjectId = boundProjectId;
        String authStatusSummary = "PENDING";

        if (binding == null && cluster.isProtectUnregisteredNamespaces()) {
            // Protected unregistered namespaces still require valid org ARTIFACT_DEPLOYMENT authorization + security invariants
            authStatusSummary = "PROTECTED_UNBOUND_NAMESPACE";
        }

        JsonNode podSpec = extractPodSpec(kind, obj);
        if (podSpec == null || podSpec.isMissingNode()) {
            denialReasons.add("Unsupported or malformed Kubernetes workload payload (" + kind + ") lacking podSpec.");
        } else {
            inspectPodLevelControls(podSpec, denialReasons);
            List<JsonNode> allContainers = collectAllContainers(podSpec);
            if (allContainers.isEmpty()) {
                denialReasons.add("Workload declares zero containers to inspect.");
            }
            for (JsonNode c : allContainers) {
                String cname = c.path("name").asText("container");
                String imageRef = c.path("image").asText("");
                if (imageRef.isBlank()) {
                    denialReasons.add("Container '" + cname + "' does not declare an image reference.");
                    continue;
                }
                inspectedImages.add(imageRef);
                inspectContainerSecurityContext(cname, c, denialReasons);

                ArtifactAuthorizationService.LiveAdmissionCheck check =
                        authorizationService.checkLiveDeploymentEligibility(
                                cluster.getOrganizationId(),
                                cluster.getId(),
                                boundProjectId,
                                namespace,
                                effectiveEnv,
                                imageRef
                        );
                authStatusSummary = check.statusLabel();
                if (matchedAuthId == null) matchedAuthId = check.authorizationId();
                if (matchedArtifactId == null) matchedArtifactId = check.artifactId();
                if (matchedProjectId == null) matchedProjectId = check.projectId();

                if (!check.allowed()) {
                    for (String r : check.denialReasons()) {
                        denialReasons.add("Container '" + cname + "' (" + imageRef + "): " + r);
                    }
                }
            }
        }

        boolean violationsFound = !denialReasons.isEmpty();
        boolean allowed = !violationsFound || effectiveMode == ClusterEnforcementMode.AUDIT;
        String outcome = !violationsFound
                ? "ALLOWED"
                : (effectiveMode == ClusterEnforcementMode.AUDIT ? "AUDITED_ALLOW_WITH_VIOLATION" : "DENIED");

        long latencyMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
        persistAdmissionEvent(cluster, matchedProjectId, matchedArtifactId, matchedAuthId, uid, operation, kind,
                namespace, resourceName, dryRun, allowed, effectiveMode.name(), outcome, latencyMs,
                inspectedImages, denialReasons, authStatusSummary);

        cluster.setLastAdmissionAt(Instant.now());
        clusterRepository.save(cluster);

        if (!violationsFound) {
            return buildResponse(uid, true, 200, "Authorized by DeployShield ARTIFACT_DEPLOYMENT policy.", List.of());
        }
        if (effectiveMode == ClusterEnforcementMode.AUDIT) {
            return buildResponse(uid, true, 200,
                    "AUDIT mode allowed deployment despite policy findings.", denialReasons);
        }
        return buildResponse(uid, false, 403,
                "DeployShield Admission Denied (" + namespace + "/" + effectiveEnv + "): "
                        + String.join(" | ", denialReasons),
                List.of());
    }

    private void inspectPodLevelControls(JsonNode podSpec, List<String> reasons) {
        if (podSpec.path("hostNetwork").asBoolean(false)) {
            reasons.add("Pod sets hostNetwork=true which bypasses pod network isolation.");
        }
        if (podSpec.path("hostPID").asBoolean(false)) {
            reasons.add("Pod sets hostPID=true.");
        }
        if (podSpec.path("hostIPC").asBoolean(false)) {
            reasons.add("Pod sets hostIPC=true.");
        }
        JsonNode volumes = podSpec.path("volumes");
        if (volumes.isArray()) {
            for (JsonNode vol : volumes) {
                JsonNode hostPath = vol.path("hostPath");
                if (!hostPath.isMissingNode() && hostPath.has("path")) {
                    String path = hostPath.path("path").asText("");
                    for (String bad : SENSITIVE_HOST_PATHS) {
                        if (path.equals(bad) || (bad.length() > 1 && path.startsWith(bad + "/"))
                                || path.contains("docker.sock")) {
                            reasons.add("Prohibited sensitive hostPath volume mount detected: " + path);
                            break;
                        }
                    }
                }
            }
        }
    }

    private void inspectContainerSecurityContext(String cname, JsonNode c, List<String> reasons) {
        JsonNode sc = c.path("securityContext");
        if (sc.isMissingNode()) {
            return;
        }
        if (sc.path("privileged").asBoolean(false)) {
            reasons.add("Container '" + cname + "' requests privileged=true.");
        }
        if (sc.path("allowPrivilegeEscalation").asBoolean(false)) {
            reasons.add("Container '" + cname + "' permits allowPrivilegeEscalation=true.");
        }
        JsonNode addCaps = sc.path("capabilities").path("add");
        if (addCaps.isArray()) {
            for (JsonNode cap : addCaps) {
                String val = cap.asText("").toUpperCase(Locale.ROOT);
                if (DANGEROUS_CAPABILITIES.contains(val)) {
                    reasons.add("Container '" + cname + "' adds dangerous Linux capability " + val + ".");
                }
            }
        }
    }

    private static List<JsonNode> collectAllContainers(JsonNode podSpec) {
        List<JsonNode> list = new ArrayList<>();
        for (String field : List.of("containers", "initContainers", "ephemeralContainers")) {
            JsonNode arr = podSpec.path(field);
            if (arr.isArray()) {
                for (JsonNode item : arr) {
                    list.add(item);
                }
            }
        }
        return list;
    }

    private static JsonNode extractPodSpec(String kind, JsonNode obj) {
        if (obj == null || obj.isMissingNode()) {
            return null;
        }
        return switch (kind) {
            case "Pod" -> obj.path("spec");
            case "CronJob" -> obj.path("spec").path("jobTemplate").path("spec").path("template").path("spec");
            default -> obj.path("spec").has("template") ? obj.path("spec").path("template").path("spec") : obj.path("spec");
        };
    }

    private boolean isExemptNamespace(KubernetesClusterEntity cluster, String namespace) {
        if (namespace == null || namespace.isBlank()) {
            return false;
        }
        String norm = namespace.trim().toLowerCase(Locale.ROOT);
        for (String ex : admissionProperties.systemExemptNamespaces()) {
            if (norm.equals(ex.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        try {
            List<String> configured = objectMapper.readValue(cluster.getExcludedNamespacesJson(), new TypeReference<>() {});
            return configured.stream().anyMatch(s -> norm.equals(s.trim().toLowerCase(Locale.ROOT)));
        } catch (Exception ex) {
            return false;
        }
    }

    private static ClusterEnforcementMode resolveMode(KubernetesClusterEntity cluster, ClusterNamespaceBindingEntity binding) {
        if (binding == null || binding.getEnforcementOverride() == NamespaceEnforcementOverride.INHERIT) {
            return cluster.getEnforcementMode();
        }
        return binding.getEnforcementOverride() == NamespaceEnforcementOverride.AUDIT
                ? ClusterEnforcementMode.AUDIT
                : ClusterEnforcementMode.ENFORCE;
    }

    private void persistAdmissionEvent(
            KubernetesClusterEntity cluster,
            UUID projectId,
            UUID artifactId,
            UUID authorizationId,
            String uid,
            String operation,
            String kind,
            String namespace,
            String resourceName,
            boolean dryRun,
            boolean allowed,
            String mode,
            String outcome,
            long latencyMs,
            List<String> images,
            List<String> reasons,
            String authStatus
    ) {
        KubernetesAdmissionEventEntity ev = new KubernetesAdmissionEventEntity();
        ev.setOrganizationId(cluster.getOrganizationId());
        ev.setClusterId(cluster.getId());
        ev.setProjectId(projectId);
        ev.setArtifactId(artifactId);
        ev.setAuthorizationId(authorizationId);
        ev.setAdmissionUid(uid);
        ev.setOperation(operation);
        ev.setResourceKind(kind);
        ev.setNamespaceName(namespace);
        ev.setResourceName(resourceName != null && !resourceName.isBlank() ? resourceName : "-");
        ev.setDryRun(dryRun);
        ev.setAllowed(allowed);
        ev.setEnforcementMode(mode);
        ev.setDecisionOutcome(outcome);
        ev.setLatencyMs(latencyMs);
        ev.setImagesInspectedJson(serializeJson(images));
        ev.setDenialReasonsJson(serializeJson(reasons));
        ev.setAuthorizationStatus(authStatus);
        admissionEventRepository.save(ev);
    }

    private ObjectNode buildResponse(String uid, boolean allowed, int code, String message, List<String> warnings) {
        ObjectNode root = objectMapper.createObjectNode();
        root.put("apiVersion", "admission.k8s.io/v1");
        root.put("kind", "AdmissionReview");
        ObjectNode resp = root.putObject("response");
        resp.put("uid", uid);
        resp.put("allowed", allowed);
        ObjectNode status = resp.putObject("status");
        status.put("code", code);
        status.put("message", message);
        if (warnings != null && !warnings.isEmpty()) {
            ArrayNode warnArr = resp.putArray("warnings");
            for (String w : warnings) {
                warnArr.add("DeployShield AUDIT: " + w);
            }
        }
        return root;
    }

    private String serializeJson(Object obj) {
        try { return objectMapper.writeValueAsString(obj); } catch (Exception ex) { return "[]"; }
    }
}

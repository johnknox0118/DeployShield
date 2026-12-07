package com.deployshield.kubernetes.service;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.kubernetes.dto.KubernetesDtos;
import com.deployshield.kubernetes.model.*;
import com.deployshield.kubernetes.repository.ClusterNamespaceBindingRepository;
import com.deployshield.kubernetes.repository.KubernetesAdmissionEventRepository;
import com.deployshield.kubernetes.repository.KubernetesClusterRepository;
import com.deployshield.kubernetes.security.ClusterAdmissionAuthFilter;
import com.deployshield.project.ProjectRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.security.SecureRandom;
import java.util.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class KubernetesClusterService {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final List<String> DEFAULT_EXEMPT = List.of("kube-system", "kube-public", "kube-node-lease", "local-path-storage");

    private final KubernetesClusterRepository clusterRepository;
    private final ClusterNamespaceBindingRepository bindingRepository;
    private final KubernetesAdmissionEventRepository admissionEventRepository;
    private final ProjectRepository projectRepository;
    private final ObjectMapper objectMapper;
    private final AuditService auditService;

    public KubernetesClusterService(
            KubernetesClusterRepository clusterRepository,
            ClusterNamespaceBindingRepository bindingRepository,
            KubernetesAdmissionEventRepository admissionEventRepository,
            ProjectRepository projectRepository,
            ObjectMapper objectMapper,
            AuditService auditService
    ) {
        this.clusterRepository = clusterRepository;
        this.bindingRepository = bindingRepository;
        this.admissionEventRepository = admissionEventRepository;
        this.projectRepository = projectRepository;
        this.objectMapper = objectMapper;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public List<KubernetesDtos.ClusterDto> listClusters(UUID organizationId) {
        return clusterRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId)
                .stream().map(KubernetesDtos.ClusterDto::from).toList();
    }

    @Transactional
    public KubernetesDtos.ClusterCreatedResponse registerCluster(
            DeployShieldPrincipal principal,
            KubernetesDtos.CreateClusterRequest req,
            String sourceIp
    ) {
        if (clusterRepository.existsByOrganizationIdAndNameIgnoreCase(principal.getOrganizationId(), req.name().trim())) {
            throw new ConflictException("CLUSTER_NAME_EXISTS", "A cluster with that name is already registered.");
        }
        String env = req.environment().trim().toUpperCase(Locale.ROOT);
        if (!Set.of("DEVELOPMENT", "TESTING", "STAGING", "PRODUCTION").contains(env)) {
            throw new BadRequestException("INVALID_ENVIRONMENT", "Unsupported environment: " + env);
        }

        String rawToken = generateToken();
        List<String> excluded = (req.excludedNamespaces() != null && !req.excludedNamespaces().isEmpty())
                ? req.excludedNamespaces() : DEFAULT_EXEMPT;

        KubernetesClusterEntity entity = new KubernetesClusterEntity();
        entity.setOrganizationId(principal.getOrganizationId());
        entity.setName(req.name().trim());
        entity.setClusterIdentifier(req.clusterIdentifier().trim().toLowerCase(Locale.ROOT));
        entity.setEnvironment(env);
        entity.setEnforcementMode(req.enforcementMode() != null ? req.enforcementMode() : ClusterEnforcementMode.ENFORCE);
        entity.setProtectUnregisteredNamespaces(req.protectUnregisteredNamespaces() == null || req.protectUnregisteredNamespaces());
        entity.setExcludedNamespacesJson(serializeJson(excluded));
        entity.setWebhookTokenHash(ClusterAdmissionAuthFilter.sha256Hex(rawToken));
        entity.setWebhookTokenPrefix(rawToken.substring(0, 12));
        entity.setStatus(ClusterStatus.ACTIVE);
        entity.setFailPolicy("Ignore".equalsIgnoreCase(req.failPolicy()) ? "Ignore" : "Fail");
        entity.setCreatedByEmail(principal.getEmail());
        entity = clusterRepository.saveAndFlush(entity);

        auditService.record(principal.getOrganizationId(), principal.getUserId(), principal.getEmail(),
                entity.getId(), "K8S_CLUSTER_REGISTERED", entity.getClusterIdentifier(), "-",
                AuditResult.SUCCESS, sourceIp, Map.of("mode", entity.getEnforcementMode().name()));
        return new KubernetesDtos.ClusterCreatedResponse(KubernetesDtos.ClusterDto.from(entity), rawToken);
    }

    @Transactional
    public KubernetesDtos.ClusterCreatedResponse rotateToken(
            DeployShieldPrincipal principal,
            UUID clusterId,
            String sourceIp
    ) {
        KubernetesClusterEntity cluster = clusterRepository.findByIdAndOrganizationId(clusterId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Kubernetes cluster not found."));
        String rawToken = generateToken();
        cluster.setWebhookTokenHash(ClusterAdmissionAuthFilter.sha256Hex(rawToken));
        cluster.setWebhookTokenPrefix(rawToken.substring(0, 12));
        cluster = clusterRepository.saveAndFlush(cluster);

        auditService.record(principal.getOrganizationId(), principal.getUserId(), principal.getEmail(),
                cluster.getId(), "K8S_CLUSTER_TOKEN_ROTATED", cluster.getClusterIdentifier(), "-",
                AuditResult.SUCCESS, sourceIp, null);
        return new KubernetesDtos.ClusterCreatedResponse(KubernetesDtos.ClusterDto.from(cluster), rawToken);
    }

    @Transactional
    public KubernetesDtos.ClusterDto updateMode(
            DeployShieldPrincipal principal,
            UUID clusterId,
            KubernetesDtos.UpdateClusterModeRequest req,
            String sourceIp
    ) {
        KubernetesClusterEntity cluster = clusterRepository.findByIdAndOrganizationId(clusterId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Kubernetes cluster not found."));
        cluster.setEnforcementMode(req.enforcementMode());
        if (req.failPolicy() != null) {
            cluster.setFailPolicy("Ignore".equalsIgnoreCase(req.failPolicy()) ? "Ignore" : "Fail");
        }
        if (req.status() != null) {
            cluster.setStatus(req.status());
        }
        cluster = clusterRepository.saveAndFlush(cluster);
        auditService.record(principal.getOrganizationId(), principal.getUserId(), principal.getEmail(),
                cluster.getId(), "K8S_CLUSTER_MODE_UPDATED", cluster.getClusterIdentifier(), "-",
                AuditResult.SUCCESS, sourceIp, Map.of("mode", cluster.getEnforcementMode().name()));
        return KubernetesDtos.ClusterDto.from(cluster);
    }

    @Transactional(readOnly = true)
    public List<KubernetesDtos.NamespaceBindingDto> listBindings(UUID organizationId, UUID clusterId) {
        clusterRepository.findByIdAndOrganizationId(clusterId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Kubernetes cluster not found."));
        return bindingRepository.findAllByClusterIdOrderByNamespaceNameAsc(clusterId)
                .stream().map(KubernetesDtos.NamespaceBindingDto::from).toList();
    }

    @Transactional
    public KubernetesDtos.NamespaceBindingDto upsertBinding(
            DeployShieldPrincipal principal,
            UUID clusterId,
            KubernetesDtos.CreateNamespaceBindingRequest req,
            String sourceIp
    ) {
        KubernetesClusterEntity cluster = clusterRepository.findByIdAndOrganizationId(clusterId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Kubernetes cluster not found."));
        projectRepository.findByIdAndOrganizationId(req.projectId(), principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        String ns = req.namespaceName().trim().toLowerCase(Locale.ROOT);
        String env = req.environment().trim().toUpperCase(Locale.ROOT);

        ClusterNamespaceBindingEntity binding = bindingRepository.findByClusterIdAndNamespaceName(clusterId, ns)
                .orElseGet(ClusterNamespaceBindingEntity::new);
        binding.setOrganizationId(principal.getOrganizationId());
        binding.setClusterId(cluster.getId());
        binding.setProjectId(req.projectId());
        binding.setNamespaceName(ns);
        binding.setEnvironment(env);
        binding.setEnforcementOverride(req.enforcementOverride() != null
                ? req.enforcementOverride() : NamespaceEnforcementOverride.INHERIT);
        binding.setCreatedByEmail(principal.getEmail());
        binding = bindingRepository.saveAndFlush(binding);

        auditService.record(principal.getOrganizationId(), principal.getUserId(), principal.getEmail(),
                binding.getId(), "K8S_NAMESPACE_BOUND", cluster.getClusterIdentifier() + "/" + ns, "-",
                AuditResult.SUCCESS, sourceIp, Map.of("environment", env));
        return KubernetesDtos.NamespaceBindingDto.from(binding);
    }

    @Transactional(readOnly = true)
    public List<KubernetesDtos.AdmissionEventDto> listAdmissionEvents(UUID organizationId, UUID clusterId) {
        if (clusterId != null) {
            clusterRepository.findByIdAndOrganizationId(clusterId, organizationId)
                    .orElseThrow(() -> new ResourceNotFoundException("Kubernetes cluster not found."));
            return admissionEventRepository.findTop100ByClusterIdOrderByEvaluatedAtDesc(clusterId)
                    .stream().map(KubernetesDtos.AdmissionEventDto::from).toList();
        }
        return admissionEventRepository.findTop100ByOrganizationIdOrderByEvaluatedAtDesc(organizationId)
                .stream().map(KubernetesDtos.AdmissionEventDto::from).toList();
    }

    @Transactional(readOnly = true)
    public String generateValidatingWebhookYaml(UUID organizationId, UUID clusterId, String webhookUrl, String caBundleBase64) {
        KubernetesClusterEntity cluster = clusterRepository.findByIdAndOrganizationId(clusterId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Kubernetes cluster not found."));
        String ca = (caBundleBase64 != null && !caBundleBase64.isBlank()) ? caBundleBase64.trim() : "<BASE64_CA_CERT>";
        String clientConfigBlock = (webhookUrl != null && !webhookUrl.isBlank())
                ? "      url: " + webhookUrl.trim() + "\n      caBundle: " + ca
                : "      service:\n"
                + "        name: deployshield-webhook\n"
                + "        namespace: deployshield-system\n"
                + "        path: /validate\n"
                + "        port: 443\n"
                + "      caBundle: " + ca;
        return """
                apiVersion: admissionregistration.k8s.io/v1
                kind: ValidatingWebhookConfiguration
                metadata:
                  name: deployshield-%s
                webhooks:
                  - name: validate.deployshield.io
                    admissionReviewVersions: ["v1"]
                    sideEffects: NoneOnDryRun
                    timeoutSeconds: 5
                    failurePolicy: %s
                    matchPolicy: Equivalent
                    namespaceSelector:
                      matchExpressions:
                        - key: kubernetes.io/metadata.name
                          operator: NotIn
                          values: ["kube-system", "kube-public", "kube-node-lease", "local-path-storage", "deployshield-system"]
                    clientConfig:
                %s
                    rules:
                      - apiGroups: ["", "apps", "batch"]
                        apiVersions: ["v1"]
                        operations: ["CREATE", "UPDATE"]
                        resources: ["pods", "pods/ephemeralcontainers", "deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs"]
                """.formatted(cluster.getClusterIdentifier(), cluster.getFailPolicy(), clientConfigBlock);
    }

    private static String generateToken() {
        byte[] bytes = new byte[24];
        SECURE_RANDOM.nextBytes(bytes);
        return "dsk8s_" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String serializeJson(Object o) {
        try { return objectMapper.writeValueAsString(o); } catch (Exception ex) { return "[]"; }
    }
}

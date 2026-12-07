package com.deployshield.kubernetes.dto;

import com.deployshield.kubernetes.model.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class KubernetesDtos {

    private KubernetesDtos() {}

    public record CreateClusterRequest(
            @NotBlank String name,
            @NotBlank String clusterIdentifier,
            @NotBlank String environment,
            ClusterEnforcementMode enforcementMode,
            Boolean protectUnregisteredNamespaces,
            List<String> excludedNamespaces,
            String failPolicy
    ) {}

    public record ClusterCreatedResponse(
            ClusterDto cluster,
            String webhookBearerToken
    ) {}

    public record ClusterDto(
            UUID id,
            String name,
            String clusterIdentifier,
            String environment,
            ClusterEnforcementMode enforcementMode,
            boolean protectUnregisteredNamespaces,
            String excludedNamespacesJson,
            String webhookTokenPrefix,
            ClusterStatus status,
            String failPolicy,
            Instant lastAdmissionAt,
            String createdByEmail,
            Instant createdAt
    ) {
        public static ClusterDto from(KubernetesClusterEntity e) {
            return new ClusterDto(
                    e.getId(), e.getName(), e.getClusterIdentifier(), e.getEnvironment(),
                    e.getEnforcementMode(), e.isProtectUnregisteredNamespaces(),
                    e.getExcludedNamespacesJson(), e.getWebhookTokenPrefix(),
                    e.getStatus(), e.getFailPolicy(), e.getLastAdmissionAt(),
                    e.getCreatedByEmail(), e.getCreatedAt()
            );
        }
    }

    public record UpdateClusterModeRequest(
            @NotNull ClusterEnforcementMode enforcementMode,
            String failPolicy,
            ClusterStatus status
    ) {}

    public record CreateNamespaceBindingRequest(
            @NotNull UUID projectId,
            @NotBlank String namespaceName,
            @NotBlank String environment,
            NamespaceEnforcementOverride enforcementOverride
    ) {}

    public record NamespaceBindingDto(
            UUID id,
            UUID clusterId,
            UUID projectId,
            String namespaceName,
            String environment,
            NamespaceEnforcementOverride enforcementOverride,
            Instant createdAt
    ) {
        public static NamespaceBindingDto from(ClusterNamespaceBindingEntity e) {
            return new NamespaceBindingDto(
                    e.getId(), e.getClusterId(), e.getProjectId(),
                    e.getNamespaceName(), e.getEnvironment(),
                    e.getEnforcementOverride(), e.getCreatedAt()
            );
        }
    }

    public record AdmissionEventDto(
            UUID id,
            UUID clusterId,
            UUID projectId,
            UUID artifactId,
            UUID authorizationId,
            String admissionUid,
            String operation,
            String resourceKind,
            String namespaceName,
            String resourceName,
            boolean dryRun,
            boolean allowed,
            String enforcementMode,
            String decisionOutcome,
            long latencyMs,
            String imagesInspectedJson,
            String denialReasonsJson,
            String authorizationStatus,
            Instant evaluatedAt
    ) {
        public static AdmissionEventDto from(KubernetesAdmissionEventEntity e) {
            return new AdmissionEventDto(
                    e.getId(), e.getClusterId(), e.getProjectId(), e.getArtifactId(), e.getAuthorizationId(),
                    e.getAdmissionUid(), e.getOperation(), e.getResourceKind(), e.getNamespaceName(),
                    e.getResourceName(), e.isDryRun(), e.isAllowed(), e.getEnforcementMode(),
                    e.getDecisionOutcome(), e.getLatencyMs(), e.getImagesInspectedJson(),
                    e.getDenialReasonsJson(), e.getAuthorizationStatus(), e.getEvaluatedAt()
            );
        }
    }
}

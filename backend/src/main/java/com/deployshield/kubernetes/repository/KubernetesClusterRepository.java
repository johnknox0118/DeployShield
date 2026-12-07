package com.deployshield.kubernetes.repository;

import com.deployshield.kubernetes.model.ClusterStatus;
import com.deployshield.kubernetes.model.KubernetesClusterEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface KubernetesClusterRepository extends JpaRepository<KubernetesClusterEntity, UUID> {
    List<KubernetesClusterEntity> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
    Optional<KubernetesClusterEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    Optional<KubernetesClusterEntity> findByWebhookTokenHashAndStatus(String webhookTokenHash, ClusterStatus status);
    boolean existsByOrganizationIdAndNameIgnoreCase(UUID organizationId, String name);
}

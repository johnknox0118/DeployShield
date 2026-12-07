package com.deployshield.kubernetes.repository;

import com.deployshield.kubernetes.model.ClusterNamespaceBindingEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ClusterNamespaceBindingRepository extends JpaRepository<ClusterNamespaceBindingEntity, UUID> {
    List<ClusterNamespaceBindingEntity> findAllByClusterIdOrderByNamespaceNameAsc(UUID clusterId);
    Optional<ClusterNamespaceBindingEntity> findByClusterIdAndNamespaceName(UUID clusterId, String namespaceName);
    List<ClusterNamespaceBindingEntity> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
}

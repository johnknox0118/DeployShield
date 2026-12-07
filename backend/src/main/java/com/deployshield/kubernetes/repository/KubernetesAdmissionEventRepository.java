package com.deployshield.kubernetes.repository;

import com.deployshield.kubernetes.model.KubernetesAdmissionEventEntity;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface KubernetesAdmissionEventRepository extends JpaRepository<KubernetesAdmissionEventEntity, UUID> {
    List<KubernetesAdmissionEventEntity> findTop100ByOrganizationIdOrderByEvaluatedAtDesc(UUID organizationId);
    List<KubernetesAdmissionEventEntity> findTop100ByClusterIdOrderByEvaluatedAtDesc(UUID clusterId);
}

package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ArtifactTrustPolicyEntity;
import com.deployshield.artifact.model.TrustPolicyStatus;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ArtifactTrustPolicyRepository extends JpaRepository<ArtifactTrustPolicyEntity, UUID> {
    List<ArtifactTrustPolicyEntity> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
    List<ArtifactTrustPolicyEntity> findAllByOrganizationIdAndStatusOrderByCreatedAtDesc(UUID organizationId, TrustPolicyStatus status);
    Optional<ArtifactTrustPolicyEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    boolean existsByOrganizationIdAndNameIgnoreCase(UUID organizationId, String name);
}

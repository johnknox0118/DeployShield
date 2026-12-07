package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ArtifactTrustPolicyVersionEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ArtifactTrustPolicyVersionRepository extends JpaRepository<ArtifactTrustPolicyVersionEntity, UUID> {
    List<ArtifactTrustPolicyVersionEntity> findAllByTrustPolicyIdOrderByVersionNumberDesc(UUID trustPolicyId);
    Optional<ArtifactTrustPolicyVersionEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
}

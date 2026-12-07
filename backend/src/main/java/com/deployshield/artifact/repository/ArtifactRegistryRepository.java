package com.deployshield.artifact.repository;

import com.deployshield.artifact.model.ArtifactRegistryEntity;
import com.deployshield.artifact.model.RegistryStatus;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ArtifactRegistryRepository extends JpaRepository<ArtifactRegistryEntity, UUID> {
    List<ArtifactRegistryEntity> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
    Optional<ArtifactRegistryEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
    Optional<ArtifactRegistryEntity> findFirstByOrganizationIdAndRegistryHostAndStatus(UUID organizationId, String registryHost, RegistryStatus status);
    boolean existsByOrganizationIdAndNameIgnoreCase(UUID organizationId, String name);
}

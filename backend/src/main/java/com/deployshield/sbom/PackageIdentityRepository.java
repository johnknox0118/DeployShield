package com.deployshield.sbom;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface PackageIdentityRepository extends JpaRepository<PackageIdentityEntity, UUID> {
    Optional<PackageIdentityEntity> findByCanonicalKey(String canonicalKey);
}

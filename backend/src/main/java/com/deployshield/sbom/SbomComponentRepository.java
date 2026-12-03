package com.deployshield.sbom;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SbomComponentRepository extends JpaRepository<SbomComponent, UUID> {

    List<SbomComponent> findAllByScanIdOrderByNameAsc(UUID scanId);
}

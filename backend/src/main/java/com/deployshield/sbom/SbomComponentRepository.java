package com.deployshield.sbom;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SbomComponentRepository extends JpaRepository<SbomComponent, UUID> {
}

package com.deployshield.scanner;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ScannerStatusRepository extends JpaRepository<ScannerStatusEntity, UUID> {

    Optional<ScannerStatusEntity> findByScannerKey(String scannerKey);
}

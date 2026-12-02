package com.deployshield.remediation;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationActionRepository extends JpaRepository<RemediationActionEntity, UUID> {
}

package com.deployshield.deployment;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface GateEvaluationRepository extends JpaRepository<GateEvaluationEntity, UUID> {
}

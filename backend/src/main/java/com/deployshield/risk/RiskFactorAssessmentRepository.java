package com.deployshield.risk;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RiskFactorAssessmentRepository extends JpaRepository<RiskFactorAssessmentEntity, UUID> {
    List<RiskFactorAssessmentEntity> findAllByAssessmentIdOrderByFactorKeyAsc(UUID assessmentId);
}

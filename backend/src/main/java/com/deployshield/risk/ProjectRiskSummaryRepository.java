package com.deployshield.risk;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ProjectRiskSummaryRepository extends JpaRepository<ProjectRiskSummaryEntity, UUID> {
    Optional<ProjectRiskSummaryEntity> findFirstByProjectIdAndOrganizationIdOrderByAssessedAtDesc(UUID projectId, UUID organizationId);

    Optional<ProjectRiskSummaryEntity> findByRunIdAndOrganizationId(UUID runId, UUID organizationId);

    List<ProjectRiskSummaryEntity> findAllByProjectIdAndOrganizationIdOrderByAssessedAtDesc(UUID projectId, UUID organizationId);

    List<ProjectRiskSummaryEntity> findAllByOrganizationIdOrderByAssessedAtDesc(UUID organizationId);
}

package com.deployshield.report.repository;

import com.deployshield.report.model.ReportJobEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ReportJobRepository extends JpaRepository<ReportJobEntity, UUID> {
    List<ReportJobEntity> findAllByOrganizationIdOrderByGeneratedAtDesc(UUID organizationId);
    Optional<ReportJobEntity> findByIdAndOrganizationId(UUID id, UUID organizationId);
}

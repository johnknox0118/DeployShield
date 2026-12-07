package com.deployshield.schedule.repository;

import com.deployshield.schedule.model.ReassessmentJobEntity;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ReassessmentJobRepository extends JpaRepository<ReassessmentJobEntity, UUID> {
    List<ReassessmentJobEntity> findTop50ByOrganizationIdOrderByExecutedAtDesc(UUID organizationId);
}
